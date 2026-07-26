"""Browser GUI for DarkBrute.

Serves a web interface at ``http://localhost:8081`` that lets you:

- Manage **free external proxy sources** — add / delete / enable / disable /
  test-fetch each source.
- Manage the **proxy file** (``config/proxies.txt``) — add / remove / clear
  proxies, and live-validate them.
- Build a **unified live proxy pool** that merges external sources + the
  file, validates every proxy concurrently, and keeps only the live &
  working ones.
- **Route requests** through the pool from the UI (a test URL is fetched
  via the pool with automatic failover) so you can confirm routing works.
- View real-time metrics.
- Monitor **live credential bruteforcing** with accepted/rejected counters.
- Track **security findings** with risk scores and posture assessment.
- Write reports **incrementally** (simultaneous, not just at end).

Run with::

    darkbrute gui                       # from the CLI
    python -m darkbrute.gui             # or directly
"""
from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from .proxy_pool import (
    BUILTIN_SOURCES,
    ProxyEntry,
    ProxyFetcher,
    ProxyPool,
    ProxyRouter,
    ProxySource,
    ProxySourceManager,
    ProxyValidator,
)
from .proxy_file import ProxyFileManager, ProxyFilePool
from .brute_api import BruteAPI
from .reporting import write_reports

log = logging.getLogger("darkbrute.gui")

DEFAULT_SOURCES_PATH = "config/proxy_sources.json"
DEFAULT_PROXIES_FILE = "config/proxies.txt"
DEFAULT_POOL_PATH = "config/proxy_pool.json"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8081
DEFAULT_HTML_DIR = "gui"


class CSPProxyGUI:
    """Coordinates all proxy components and exposes them to the HTTP handler."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        html_dir: str = DEFAULT_HTML_DIR,
        sources_path: str = DEFAULT_SOURCES_PATH,
        proxies_file: str = DEFAULT_PROXIES_FILE,
        pool_path: str = DEFAULT_POOL_PATH,
        assets_path: str = "config/assets.yaml",
        credentials_path: str = "config/curated-credentials.txt",
    ) -> None:
        self.host = host
        self.port = port
        self.html_dir = Path(html_dir)

        self.source_manager = ProxySourceManager(sources_path)
        self.fetcher = ProxyFetcher(self.source_manager)
        self.validator = ProxyValidator()
        self.file_manager = ProxyFileManager(proxies_file)
        self.file_pool = ProxyFilePool(self.file_manager)
        self.pool = ProxyPool(
            self.source_manager, self.fetcher, self.validator,
            file_manager=self.file_manager, pool_path=pool_path,
        )
        self.router = ProxyRouter(self.pool)

        # NEW: BruteAPI integration — pass the live proxy pool/router so
        # bruteforce attempts can actually rotate proxies per credential.
        self.brute_api = BruteAPI(
            assets_path=assets_path,
            credentials_path=credentials_path,
            proxy_pool=self.pool,
            proxy_router=self.router,
        )

        self.server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

        # Background refresh state.
        self._refresh_lock = threading.Lock()
        self._refreshing = False
        self._refresh_progress: dict = {"done": 0, "total": 1, "stage": "idle"}
        self._refresh_result: Optional[dict] = None
        self._refresh_error: str = ""

        # Security state (shared with bruteforcer)
        self._security_lock = threading.Lock()
        self._security_data: dict = {
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "risk_score": 0.0,
            "risk_by_asset": {},
            "posture": "N/A",
            "accepted": 0,
            "rejected": 0,
            "findings": [],
        }

        # Incremental report state
        self._report_file: Optional[Path] = None
        self._report_lock = threading.Lock()

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        handler = _make_handler(self)
        self.server = ThreadingHTTPServer((self.host, self.port), handler)
        self.server.daemon_threads = True
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        daemon=True)
        self._thread.start()
        log.info("DarkBrute started at http://%s:%s", self.host, self.port)
        print(f"\n🌐 DarkBrute is running at http://{self.host}:{self.port}")
        print("   Press Ctrl+C to stop the server\n")

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            if self._thread:
                self._thread.join(timeout=5)
            log.info("DarkBrute stopped")

    # -- source operations --------------------------------------------------

    def add_source(self, name: str, url: str, source_type: str = "text",
                   protocol: str = "http", description: str = "") -> bool:
        return self.source_manager.add_source(name, url, source_type,
                                              protocol, description)

    def remove_source(self, name: str) -> bool:
        return self.source_manager.remove_source(name)

    def toggle_source(self, name: str) -> bool:
        return self.source_manager.toggle_source(name)

    def test_source(self, name: str) -> dict:
        """Fetch a single source and return how many proxies it yielded."""
        src = next((s for s in self.source_manager.sources if s.name == name), None)
        if not src:
            return {"success": False, "message": f"source '{name}' not found"}
        entries = self.fetcher.fetch_source(src)
        return {
            "success": True,
            "name": name,
            "proxy_count": src.proxy_count,
            "last_error": src.last_error,
            "sample": [e.address for e in entries[:10]],
        }

    # -- file operations ----------------------------------------------------

    def add_file_proxy(self, proxy: str) -> bool:
        ok = self.file_manager.add_proxy(proxy)
        if ok:
            self.file_pool.refresh_from_file()
        return ok

    def remove_file_proxy(self, proxy: str) -> bool:
        ok = self.file_manager.remove_proxy(proxy)
        if ok:
            self.file_pool.remove_from_pool(proxy)
        return ok

    def clear_file(self) -> int:
        self.file_manager.clear_proxies()
        self.file_pool.refresh_from_file()
        return 0

    def validate_file(self, timeout: float = 5.0) -> int:
        return self.file_pool.validate(self.validator, timeout=timeout)

    # -- pool operations ----------------------------------------------------

    def refresh_pool(self, max_proxies: int = 600, concurrency: int = 80,
                     timeout: float = 5.0, include_file: bool = True) -> dict:
        """Run a refresh in a background thread (non-blocking)."""
        with self._refresh_lock:
            if self._refreshing:
                return {"started": False, "message": "a refresh is already running"}
            self._refreshing = True
            self._refresh_error = ""
            self._refresh_result = None
            self._refresh_progress = {"done": 0, "total": 1, "stage": "starting"}

        def _on_progress(done: int, total: int, stage: str) -> None:
            with self._refresh_lock:
                self._refresh_progress = {"done": done, "total": total, "stage": stage}

        def _worker() -> None:
            try:
                result = self.pool.refresh(
                    max_proxies=max_proxies, concurrency=concurrency,
                    timeout=timeout, include_file=include_file,
                    on_progress=_on_progress,
                )
                with self._refresh_lock:
                    self._refresh_result = result
                    self._refresh_progress = {"done": result.get("alive", 0),
                                              "total": result.get("validated", 0),
                                              "stage": "done"}
            except Exception as e:
                log.exception("refresh failed")
                with self._refresh_lock:
                    self._refresh_error = str(e)
                    self._refresh_progress = {"done": 0, "total": 0, "stage": "error"}
            finally:
                with self._refresh_lock:
                    self._refreshing = False

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return {"started": True, "message": "refresh started"}

    def refresh_status(self) -> dict:
        with self._refresh_lock:
            return {
                "refreshing": self._refreshing,
                "progress": dict(self._refresh_progress),
                "result": self._refresh_result,
                "error": self._refresh_error,
            }

    def clear_pool(self) -> None:
        self.pool.clear_pool()

    def remove_pool_proxy(self, address: str) -> bool:
        return self.pool.remove_proxy(address)

    # -- routing ------------------------------------------------------------

    def route_test(self, url: str, method: str = "GET",
                   retries: int = 5) -> dict:
        """Route a single request through the pool and report the result."""
        start = time.monotonic()
        try:
            resp = self.router.request(method, url, retries=retries, timeout=10.0)
            elapsed = time.monotonic() - start
            body = resp.text[:500] if resp.text else ""
            return {
                "ok": True,
                "url": url,
                "method": method,
                "status_code": resp.status_code,
                "latency": round(elapsed, 3),
                "content_length": len(resp.content),
                "body_preview": body,
            }
        except Exception as e:
            elapsed = time.monotonic() - start
            return {
                "ok": False,
                "url": url,
                "method": method,
                "error": f"{type(e).__name__}: {e}",
                "latency": round(elapsed, 3),
            }

    # -- status / metrics ---------------------------------------------------

    def get_status(self) -> dict:
        return {
            "pool": {
                "count": self.pool.get_stats().get("count", 0),
                "entries": self.pool.get_pool(),
            },
            "sources": self.source_manager.get_sources(),
            "file": {
                "count": self.file_manager.get_proxy_count(),
                "proxies": self.file_manager.get_proxies(),
            },
            "file_pool": {
                "count": self.file_pool.get_proxy_count(),
                "entries": self.file_pool.get_status(),
            },
            "refresh": self.refresh_status(),
        }

    def get_metrics(self) -> dict:
        stats = self.pool.get_stats()
        srcs = self.source_manager.sources
        return {
            "pool": stats,
            "sources": {
                "total": len(srcs),
                "enabled": sum(1 for s in srcs if s.enabled),
                "disabled": sum(1 for s in srcs if not s.enabled),
            },
            "file": {"proxies": self.file_manager.get_proxy_count()},
            "file_pool": {
                "count": self.file_pool.get_proxy_count(),
                "alive": sum(1 for e in self.file_pool.get_entries() if e.alive),
                "last_validated": self.file_pool._last_validated,
            },
            "socks_support": _socks_available(),
            "brute": self.brute_api.get_state(),
        }

    def get_security_data(self) -> dict:
        """Get the current security data for the security endpoint."""
        with self._security_lock:
            return dict(self._security_data)

    def update_security_data(self, data: dict) -> None:
        """Update security data from bruteforcer."""
        with self._security_lock:
            self._security_data.update(data)

    def increment_accepted(self, count: int = 1) -> None:
        """Increment accepted credentials count."""
        with self._security_lock:
            self._security_data["accepted"] += count

    def increment_rejected(self, count: int = 1) -> None:
        """Increment rejected credentials count."""
        with self._security_lock:
            self._security_data["rejected"] += count

    def write_incremental_report(self, finding: dict) -> None:
        """Write a finding to the incremental report file."""
        if not self._report_file:
            self._report_file = Path(self.brute_api.report_out_dir) / "brute-incremental.json"
            # Write header if file doesn't exist
            if not self._report_file.exists():
                with self._report_lock:
                    self._report_file.write_text('[\n', encoding='utf-8')
        
        with self._report_lock:
            # Check if file exists and has content
            if self._report_file.exists() and self._report_file.stat().st_size > 2:
                # Add comma before new entry
                with open(self._report_file, 'a', encoding='utf-8') as f:
                    f.write(f'{json.dumps(finding)},\n')
            else:
                with open(self._report_file, 'a', encoding='utf-8') as f:
                    f.write(f'{json.dumps(finding)},\n')

    def close_incremental_report(self) -> None:
        """Close the incremental report file (add closing bracket)."""
        if self._report_file and self._report_file.exists():
            with self._report_lock:
                with open(self._report_file, 'a', encoding='utf-8') as f:
                    f.write(']\n')

    # -- brute operations ---------------------------------------------------

    def start_brute(
        self,
        mode: str = "full",
        credentials_path: Optional[str] = None,
        assets_path: Optional[str] = None,
        concurrency: int = 8,
        per_host_max: int = 50,
        per_host_interval: float = 1.0,
        global_rate: float = 10.0,
        dry_run: bool = False,
        enable_proxy: bool = False,
        proxy_sources: int = 3,
        vendors: Optional[str] = None,
        incremental_report: bool = True,
    ) -> dict:
        """Start a bruteforce operation."""
        # Initialize incremental report if enabled
        if incremental_report:
            self._report_file = Path(self.brute_api.report_out_dir) / "brute-incremental.json"
            if self._report_file.exists():
                self._report_file.unlink()
        
        result = self.brute_api.start_brute(
            mode=mode,
            credentials_path=credentials_path,
            assets_path=assets_path,
            concurrency=concurrency,
            per_host_max=per_host_max,
            per_host_interval=per_host_interval,
            global_rate=global_rate,
            dry_run=dry_run,
            enable_proxy=enable_proxy,
            proxy_sources=proxy_sources,
            vendors=vendors,
            incremental_report=incremental_report,
        )
        
        return result

    def stop_brute(self) -> dict:
        """Stop the current bruteforce operation."""
        # Close incremental report if active
        if self._report_file and self._report_file.exists():
            self.close_incremental_report()
        
        result = self.brute_api.stop_brute()
        return result

    def get_brute_state(self) -> dict:
        """Get the current bruteforce state."""
        state = self.brute_api.get_state()
        # Add security data
        with self._security_lock:
            state['accepted'] = self._security_data['accepted']
            state['rejected'] = self._security_data['rejected']
        return state

    def get_brute_results(self, limit: int = 100) -> dict:
        """Get the latest bruteforce results."""
        result = self.brute_api.get_results(limit)
        # Also update security data from results
        results = result.get('results', [])
        with self._security_lock:
            self._security_data['total_findings'] = len(results)
            self._security_data['critical'] = sum(1 for r in results if r.get('severity') == 'critical')
            self._security_data['high'] = sum(1 for r in results if r.get('severity') == 'high')
            self._security_data['findings'] = results[:20]
        return result

    def get_brute_summary(self) -> dict:
        """Get the bruteforce summary."""
        return self.brute_api.get_summary()

    def get_asset_info(self) -> dict:
        """Get asset information."""
        return self.brute_api.get_asset_info()

    def get_credential_info(self) -> dict:
        """Get credential information."""
        return self.brute_api.get_credential_info()

    def get_proxy_info(self) -> dict:
        """Get proxy information."""
        return self.brute_api.get_proxy_info()


def _socks_available() -> bool:
    try:
        import socks  # type: ignore  # noqa: F401
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# HTTP handler (built per-GUI instance so it can close over `gui`)
# ---------------------------------------------------------------------------

class _APIError(Exception):
    def __init__(self, status: int, message: str) -> None:
        self.status = status
        self.message = message


def _make_handler(gui: CSPProxyGUI):
    """Return a request-handler class bound to ``gui``."""

    class Handler(BaseHTTPRequestHandler):
        # Quiet logging (use the logger, not stderr spam).
        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug(fmt, *args)

        # -- helpers --------------------------------------------------------
        def _json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError:
                return {}

        def _serve_static(self, path: str) -> None:
            static_path = (gui.html_dir / path.lstrip("/")).resolve()
            base = gui.html_dir.resolve()
            try:
                static_path.relative_to(base)
            except ValueError:
                self.send_error(403, "Forbidden")
                return
            if not static_path.exists() or not static_path.is_file():
                self.send_error(404, "Not found")
                return
            ct = {
                ".html": "text/html", ".css": "text/css",
                ".js": "application/javascript", ".json": "application/json",
                ".svg": "image/svg+xml", ".ico": "image/x-icon",
            }.get(static_path.suffix, "text/plain")
            with open(static_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        # -- GET ------------------------------------------------------------
        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/" or path == "/index.html":
                idx = gui.html_dir / "index.html"
                if idx.exists():
                    self._serve_static("index.html")
                else:
                    self._json({"error": "index.html not found"}, 404)
                return
            if path == "/api/status":
                self._json(gui.get_status()); return
            if path == "/api/sources":
                self._json(gui.source_manager.get_sources()); return
            if path == "/api/file":
                self._json({
                    "count": gui.file_manager.get_proxy_count(),
                    "proxies": gui.file_manager.get_proxies(),
                }); return
            if path == "/api/file-pool":
                self._json(gui.file_pool.get_status()); return
            if path == "/api/pool":
                self._json(gui.pool.get_pool()); return
            if path == "/api/pool/stats":
                self._json(gui.pool.get_stats()); return
            if path == "/api/pool/refresh-status":
                self._json(gui.refresh_status()); return
            if path == "/api/metrics":
                self._json(gui.get_metrics()); return
            # -- Brute endpoints ------------------------------------------------
            if path == "/api/brute/state":
                self._json(gui.get_brute_state()); return
            if path == "/api/brute/results":
                limit = int(urlparse(self.path).query.split("limit=")[1] if "limit=" in urlparse(self.path).query else "100")
                self._json(gui.get_brute_results(limit)); return
            if path == "/api/brute/summary":
                self._json(gui.get_brute_summary()); return
            if path == "/api/assets":
                self._json(gui.get_asset_info()); return
            if path == "/api/credentials":
                self._json(gui.get_credential_info()); return
            if path == "/api/proxy-info":
                self._json(gui.get_proxy_info()); return
            # -- Security endpoint ------------------------------------------------
            if path == "/api/security":
                self._json(gui.get_security_data()); return
            # fall through to static files (css/js)
            self._serve_static(path)

        # -- POST -----------------------------------------------------------
        def do_POST(self) -> None:
            path = urlparse(self.path).path
            data = self._read_body()
            try:
                if path == "/api/sources/add":
                    ok = gui.add_source(
                        data.get("name", ""), data.get("url", ""),
                        data.get("type", "text"), data.get("protocol", "http"),
                        data.get("description", ""))
                    self._json({"success": ok, "message": "added" if ok else "exists or invalid"})
                    return
                if path == "/api/sources/remove":
                    ok = gui.remove_source(data.get("name", ""))
                    self._json({"success": ok}); return
                if path == "/api/sources/toggle":
                    ok = gui.toggle_source(data.get("name", ""))
                    self._json({"success": ok}); return
                if path == "/api/sources/test":
                    self._json(gui.test_source(data.get("name", ""))); return
                if path == "/api/file/add":
                    ok = gui.add_file_proxy(data.get("proxy", ""))
                    self._json({"success": ok}); return
                if path == "/api/file/remove":
                    ok = gui.remove_file_proxy(data.get("proxy", ""))
                    self._json({"success": ok}); return
                if path == "/api/file/clear":
                    gui.clear_file()
                    self._json({"success": True}); return
                if path == "/api/file/validate":
                    n = gui.validate_file(float(data.get("timeout", 5.0)))
                    self._json({"alive": n}); return
                if path == "/api/pool/refresh":
                    res = gui.refresh_pool(
                        max_proxies=int(data.get("max_proxies", 600)),
                        concurrency=int(data.get("concurrency", 80)),
                        timeout=float(data.get("timeout", 5.0)),
                        include_file=bool(data.get("include_file", True)),
                    )
                    self._json(res); return
                if path == "/api/pool/clear":
                    gui.clear_pool()
                    self._json({"success": True}); return
                if path == "/api/pool/remove":
                    ok = gui.remove_pool_proxy(data.get("proxy", ""))
                    self._json({"success": ok}); return
                if path == "/api/route/test":
                    url = data.get("url", "http://httpbin.org/ip")
                    if not url.startswith(("http://", "https://")):
                        url = "http://" + url
                    method = str(data.get("method", "GET")).upper()
                    retries = int(data.get("retries", 5))
                    self._json(gui.route_test(url, method, retries)); return
                # -- Brute endpoints ------------------------------------------------
                if path == "/api/brute/start":
                    self._json(gui.start_brute(
                        mode=data.get("mode", "full"),
                        credentials_path=data.get("credentials_path"),
                        assets_path=data.get("assets_path"),
                        concurrency=int(data.get("concurrency", 8)),
                        per_host_max=int(data.get("per_host_max", 50)),
                        per_host_interval=float(data.get("per_host_interval", 1.0)),
                        global_rate=float(data.get("global_rate", 10.0)),
                        dry_run=data.get("dry_run", False),
                        enable_proxy=data.get("enable_proxy", False),
                        proxy_sources=int(data.get("proxy_sources", 3)),
                        vendors=data.get("vendors"),
                        incremental_report=data.get("incremental_report", True),
                    )); return
                if path == "/api/brute/stop":
                    self._json(gui.stop_brute()); return
                self._json({"error": f"unknown endpoint: {path}"}, 404)
            except Exception as e:
                log.exception("POST %s failed", path)
                self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    return Handler


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def create_and_run_gui(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    html_dir: str = DEFAULT_HTML_DIR,
    sources_path: str = DEFAULT_SOURCES_PATH,
    proxies_file: str = DEFAULT_PROXIES_FILE,
    pool_path: str = DEFAULT_POOL_PATH,
    assets_path: str = "config/assets.yaml",
    credentials_path: str = "config/curated-credentials.txt",
    log_file: str = "logs/darkbrute.log",
) -> CSPProxyGUI:
    """Create and run the GUI, blocking the main thread until interrupted."""
    # Configure logging: file + console with proxy error suppression.
    from .logging_config import setup_logging
    setup_logging(level="INFO", log_file=log_file)
    gui = CSPProxyGUI(
        host=host, port=port, html_dir=html_dir,
        sources_path=sources_path, proxies_file=proxies_file,
        pool_path=pool_path, assets_path=assets_path,
        credentials_path=credentials_path,
    )
    gui.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
        gui.stop()
    return gui


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="darkbrute-gui",
                                description="DarkBrute Proxy & Bruteforce Manager GUI")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--html-dir", default=DEFAULT_HTML_DIR)
    p.add_argument("--sources", default=DEFAULT_SOURCES_PATH)
    p.add_argument("--proxies-file", default=DEFAULT_PROXIES_FILE)
    p.add_argument("--pool-path", default=DEFAULT_POOL_PATH)
    p.add_argument("--assets-path", default="config/assets.yaml",
                   help="Assets inventory file path")
    p.add_argument("--credentials-path", default="config/curated-credentials.txt",
                   help="Curated credentials file path")
    args = p.parse_args(argv)
    create_and_run_gui(
        host=args.host, port=args.port, html_dir=args.html_dir,
        sources_path=args.sources, proxies_file=args.proxies_file,
        pool_path=args.pool_path, assets_path=args.assets_path,
        credentials_path=args.credentials_path,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
