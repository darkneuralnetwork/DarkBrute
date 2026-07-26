"""Free proxy sources, validation, pool and request routing for DarkBrute.

This module integrates **two** sources of proxies:

1. **Free external proxy sources** — fetched over HTTP from public lists
   (text / JSON-API / HTML). Sources are user-managed: you can add new
   sources and delete existing ones through the GUI or
   :class:`ProxySourceManager`.
2. **A local proxy file** (``config/proxies.txt``) — one ``ip:port`` (or
   ``protocol://ip:port``) per line, also editable from the GUI.

Proxies from both sources are merged, de-duplicated, validated concurrently
(only *live & working* proxies are kept) and stored in a persistent
:class:`ProxyPool`. :class:`ProxyRouter` then routes outbound requests
through that pool with automatic failover.

Public API:

- :class:`ProxySource` / :class:`ProxySourceManager`
- :class:`ProxyEntry`
- :class:`ProxyFetcher`
- :class:`ProxyValidator`
- :class:`ProxyPool`  (unified live pool: external sources + file)
- :class:`ProxyRouter` (request routing with failover)
"""
from __future__ import annotations

import json
import logging
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Optional

import requests

log = logging.getLogger("darkbrute.proxy_pool")

# PySockets support is optional. requests raises if a socks5:// proxy is used
# without PySocks installed; we detect availability up-front so we can skip
# SOCKS proxies gracefully instead of failing.
try:  # pragma: no cover - environment dependent
    import socks  # type: ignore  # noqa: F401
    HAS_SOCKS = True
except Exception:  # pragma: no cover
    HAS_SOCKS = False


# ---------------------------------------------------------------------------
# ProxySource + manager
# ---------------------------------------------------------------------------

# Protocols we understand. ``http`` proxies can tunnel both HTTP and HTTPS
# (via CONNECT). ``socks4``/``socks5`` require PySocks.
VALID_PROTOCOLS = ("http", "https", "socks4", "socks5")


@dataclass
class ProxySource:
    """A free proxy source with metadata.

    ``type`` is how the source delivers proxies:
      - ``text`` : one ``ip:port`` (or ``proto://ip:port``) per line
      - ``api``  : JSON document (list of objects or strings)
      - ``html`` : an HTML page (we regex out IP:PORT pairs)
    ``protocol`` is the protocol to assume for parsed proxies when the
    line itself does not carry a scheme (e.g. ``socks5`` for a SOCKS5 list).
    """

    name: str
    url: str
    type: str = "text"           # text | api | html
    protocol: str = "http"       # http | https | socks4 | socks5
    enabled: bool = True
    last_updated: float = 0.0
    proxy_count: int = 0
    last_error: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "url": self.url,
            "type": self.type,
            "protocol": self.protocol,
            "enabled": self.enabled,
            "last_updated": self.last_updated,
            "proxy_count": self.proxy_count,
            "last_error": self.last_error,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ProxySource":
        return cls(
            name=data["name"],
            url=data["url"],
            type=data.get("type", "text"),
            protocol=data.get("protocol", data.get("proto", "http")),
            enabled=data.get("enabled", True),
            last_updated=data.get("last_updated", 0.0),
            proxy_count=data.get("proxy_count", 0),
            last_error=data.get("last_error", ""),
            description=data.get("description", ""),
        )


# Built-in free proxy sources. Curated to sources that are currently live and
# return real data. GitHub raw text lists + the proxyscrape API are the most
# reliable. HTML sources are best-effort.
BUILTIN_SOURCES: list[ProxySource] = [
    ProxySource("TheSpeedX-HTTP",
                "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
                "text", "http", description="TheSpeedX curated HTTP proxy list"),
    ProxySource("Proxyscrape-HTTP",
                "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http"
                "&timeout=10000&country=all&ssl=all&anonymity=all",
                "text", "http", description="Proxyscrape live HTTP proxies"),
    ProxySource("Proxifly-HTTP",
                "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
                "text", "http", description="Proxifly HTTP proxy list"),
    ProxySource("Jetkai-HTTP",
                "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
                "text", "http", description="Jetkai online HTTP proxies"),
    ProxySource("Clarketm-HTTP",
                "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
                "text", "http", description="Clarketm proxy list (raw)"),
    ProxySource("TheSpeedX-SOCKS5",
                "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
                "text", "socks5", description="TheSpeedX curated SOCKS5 proxy list"),
    ProxySource("Proxyscrape-SOCKS5",
                "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000",
                "text", "socks5", description="Proxyscrape live SOCKS5 proxies"),
    ProxySource("Proxifly-SOCKS5",
                "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
                "text", "socks5", description="Proxifly SOCKS5 proxy list"),
    ProxySource("Hookzof-SOCKS5",
                "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
                "text", "socks5", description="HookZof SOCKS5 list"),
    ProxySource("TheSpeedX-SOCKS4",
                "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
                "text", "socks4", description="TheSpeedX curated SOCKS4 proxy list"),
    # HTML sources (best-effort regex parsing)
    ProxySource("FreeProxyList",
                "https://free-proxy-list.net/",
                "html", "http", description="free-proxy-list.net HTML table"),
    ProxySource("SSLProxies",
                "https://www.sslproxies.org/",
                "html", "http", description="sslproxies.org HTML table"),
]


class ProxySourceManager:
    """Manages free proxy sources (add / remove / enable / disable)."""

    def __init__(self, sources_path: str = "config/proxy_sources.json") -> None:
        self.sources: list[ProxySource] = []
        self.sources_path = Path(sources_path)
        self._lock = threading.RLock()
        self._load_sources()
        if not self.sources:
            self.sources = BUILTIN_SOURCES.copy()
            self._save_sources()

    def _load_sources(self) -> None:
        if self.sources_path.exists():
            try:
                data = json.loads(self.sources_path.read_text(encoding="utf-8"))
                self.sources = [ProxySource.from_dict(s) for s in data.get("sources", [])]
                log.info("Loaded %d proxy sources from %s", len(self.sources), self.sources_path)
            except (json.JSONDecodeError, KeyError) as e:
                log.warning("Error loading proxy sources (%s); using built-ins.", e)
                self.sources = BUILTIN_SOURCES.copy()
        else:
            self.sources = BUILTIN_SOURCES.copy()
            self._save_sources()

    def _save_sources(self) -> None:
        with self._lock:
            self.sources_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "sources": [s.to_dict() for s in self.sources],
                "last_saved": time.time(),
            }
            self.sources_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def add_source(self, name: str, url: str, source_type: str = "text",
                   protocol: str = "http", description: str = "") -> bool:
        """Add a new proxy source. Returns False if the name already exists."""
        with self._lock:
            if any(s.name == name for s in self.sources):
                log.warning("Source '%s' already exists.", name)
                return False
            protocol = protocol.lower().strip()
            if protocol not in VALID_PROTOCOLS:
                protocol = "http"
            source_type = source_type.lower().strip()
            if source_type not in ("text", "api", "html"):
                source_type = "text"
            self.sources.append(ProxySource(
                name=name, url=url, type=source_type, protocol=protocol,
                description=description,
            ))
            self._save_sources()
            log.info("Added proxy source '%s' (%s, %s)", name, source_type, protocol)
            return True

    def remove_source(self, name: str) -> bool:
        with self._lock:
            for i, s in enumerate(self.sources):
                if s.name == name:
                    self.sources.pop(i)
                    self._save_sources()
                    log.info("Removed proxy source '%s'", name)
                    return True
            log.warning("Source '%s' not found.", name)
            return False

    def toggle_source(self, name: str) -> bool:
        with self._lock:
            for s in self.sources:
                if s.name == name:
                    s.enabled = not s.enabled
                    self._save_sources()
                    log.info("Toggled source '%s' -> %s", name, s.enabled)
                    return True
            return False

    def get_sources(self) -> list[dict]:
        with self._lock:
            return [s.to_dict() for s in self.sources]

    def get_enabled_sources(self) -> list[ProxySource]:
        with self._lock:
            return [s for s in self.sources if s.enabled]


# ---------------------------------------------------------------------------
# ProxyEntry
# ---------------------------------------------------------------------------

# Matches host:port where host is an IPv4 dotted-quad or a dotted hostname.
_PROXY_LINE_RE = re.compile(
    r"^(?:([a-zA-Z][a-zA-Z0-9+\-.]*)://)?"   # optional scheme (protocol)
    r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}"        # IPv4
    r"|[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)"  # hostname
    r":([0-9]{1,5})$"                       # port
)
# IP:PORT appearing directly in text/JSON/HTML
_IP_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")
# HTML <td>IP</td><td>PORT</td> (free-proxy-list.net / sslproxies.org style)
_HTML_TD_RE = re.compile(
    r"<td[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</td>\s*<td[^>]*>\s*(\d{2,5})\s*</td>",
    re.IGNORECASE,
)


@dataclass
class ProxyEntry:
    """A single proxy with validation metadata."""

    protocol: str            # http | https | socks4 | socks5
    host: str
    port: int
    source: str = ""
    latency: float = 0.0     # seconds (measured at validation)
    last_check: float = 0.0
    alive: bool = False

    @property
    def address(self) -> str:
        """Display address, e.g. ``socks5://1.2.3.4:1080``."""
        return f"{self.protocol}://{self.host}:{self.port}"

    @property
    def key(self) -> str:
        """De-dup key (protocol + host + port)."""
        return f"{self.protocol}:{self.host}:{self.port}"

    def __str__(self) -> str:
        return self.address

    def to_requests_proxies(self) -> dict:
        """Return the proxies dict expected by ``requests``.

        ``http`` proxies can tunnel HTTPS via CONNECT, so we point both the
        ``http`` and ``https`` keys at the same proxy URL. (Using
        ``https://`` as the *proxy* URL — a common bug — does not work.)
        """
        url = f"{self.protocol}://{self.host}:{self.port}"
        return {"http": url, "https": url}

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "address": self.address,
            "source": self.source,
            "latency": round(self.latency, 3),
            "last_check": self.last_check,
            "alive": self.alive,
        }

    @classmethod
    def parse(cls, raw: str, protocol: str = "http", source: str = "") -> Optional["ProxyEntry"]:
        """Parse a single proxy string.

        Accepts ``ip:port``, ``host:port`` and ``proto://ip:port``. Returns
        ``None`` for anything that does not look like a proxy.
        """
        if not raw:
            return None
        line = raw.strip().strip("\"' ,;\t")
        if not line or line.startswith("#"):
            return None
        m = _PROXY_LINE_RE.match(line)
        if not m:
            return None
        scheme, host, port = m.group(1), m.group(2), m.group(3)
        proto = (scheme or protocol or "http").lower().strip()
        if proto not in VALID_PROTOCOLS:
            proto = "http"
        # Validate IPv4 octets / port range.
        try:
            port_i = int(port)
        except ValueError:
            return None
        if not (1 <= port_i <= 65535):
            return None
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            if any(int(o) > 255 for o in host.split(".")):
                return None
        return cls(protocol=proto, host=host, port=port_i, source=source)


# ---------------------------------------------------------------------------
# ProxyFetcher
# ---------------------------------------------------------------------------

class ProxyFetcher:
    """Fetches proxies from enabled sources (concurrently)."""

    USER_AGENT = "DarkBrute-ProxyFetcher/1.0"

    def __init__(self, source_manager: ProxySourceManager,
                 timeout: float = 8.0, max_workers: int = 8) -> None:
        self.source_manager = source_manager
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.USER_AGENT})

    # -- per-source fetchers ------------------------------------------------

    def _http_get(self, url: str) -> Optional[str]:
        try:
            r = self.session.get(url, timeout=self.timeout)
            r.raise_for_status()
            return r.text
        except Exception as e:
            log.debug("GET %s failed: %s", url, e)
            return None

    def _parse_text(self, text: str, protocol: str, source_name: str) -> list[ProxyEntry]:
        out: list[ProxyEntry] = []
        for line in text.splitlines():
            e = ProxyEntry.parse(line, protocol=protocol, source=source_name)
            if e:
                out.append(e)
        return out

    def _parse_api(self, text: str, protocol: str, source_name: str) -> list[ProxyEntry]:
        """Parse a JSON API response.

        Supports several common shapes:
          - ["1.2.3.4:8080", ...]
          - [{"ip":"1.2.3.4","port":8080}, ...]
          - {"data":[{"Ip":"1.2.3.4","Port":8080}, ...]}
        Falls back to text parsing if the body is not JSON.
        """
        out: list[ProxyEntry] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return self._parse_text(text, protocol, source_name)

        items: list = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for k in ("proxies", "data", "list", "results"):
                if isinstance(data.get(k), list):
                    items = data[k]
                    break
            if not items:
                # maybe a dict of {ip: port}
                for ip, port in data.items():
                    e = ProxyEntry.parse(f"{ip}:{port}", protocol, source_name)
                    if e:
                        out.append(e)
                return out

        for it in items:
            if isinstance(it, str):
                e = ProxyEntry.parse(it, protocol, source_name)
                if e:
                    out.append(e)
            elif isinstance(it, dict):
                ip = it.get("ip") or it.get("Ip") or it.get("IP") or it.get("host")
                port = it.get("port") or it.get("Port") or it.get("PORT")
                proto = it.get("protocol") or it.get("type") or it.get("Protocol") or protocol
                if ip and port:
                    e = ProxyEntry.parse(f"{ip}:{port}", str(proto), source_name)
                    if e:
                        out.append(e)
        return out

    def _parse_html(self, text: str, protocol: str, source_name: str) -> list[ProxyEntry]:
        out: list[ProxyEntry] = []
        seen: set[str] = set()
        # Adjacent <td> cells first (most precise).
        for m in _HTML_TD_RE.finditer(text):
            ip, port = m.group(1), m.group(2)
            e = ProxyEntry.parse(f"{ip}:{port}", protocol, source_name)
            if e and e.key not in seen:
                seen.add(e.key)
                out.append(e)
        # Then bare ip:port anywhere in the document.
        for m in _IP_PORT_RE.finditer(text):
            ip, port = m.group(1), m.group(2)
            e = ProxyEntry.parse(f"{ip}:{port}", protocol, source_name)
            if e and e.key not in seen:
                seen.add(e.key)
                out.append(e)
        return out

    def fetch_source(self, source: ProxySource) -> list[ProxyEntry]:
        """Fetch and parse one source. Updates the source's metadata."""
        text = self._http_get(source.url)
        if text is None:
            source.last_updated = time.time()
            source.last_error = "fetch failed"
            source.proxy_count = 0
            return []
        try:
            if source.type == "api":
                entries = self._parse_api(text, source.protocol, source.name)
            elif source.type == "html":
                entries = self._parse_html(text, source.protocol, source.name)
            else:
                entries = self._parse_text(text, source.protocol, source.name)
        except Exception as e:
            entries = []
            source.last_error = f"parse error: {e}"
        source.last_updated = time.time()
        source.proxy_count = len(entries)
        source.last_error = "" if entries else (source.last_error or "no proxies parsed")
        log.info("Source '%s' -> %d proxies", source.name, len(entries))
        return entries

    def fetch_all(self) -> tuple[list[ProxyEntry], list[dict]]:
        """Fetch from all enabled sources concurrently.

        Returns ``(entries, stats)`` where ``stats`` is a per-source summary
        (name, count, last_error). Entries are NOT de-duplicated here.
        """
        enabled = self.source_manager.get_enabled_sources()
        if not enabled:
            return [], []
        entries: list[ProxyEntry] = []
        stats: list[dict] = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            future_map = {ex.submit(self.fetch_source, s): s for s in enabled}
            for fut in as_completed(future_map):
                s = future_map[fut]
                try:
                    res = fut.result()
                except Exception as e:  # pragma: no cover
                    res = []
                    s.last_error = str(e)
                entries.extend(res)
                stats.append(s.to_dict())
        # Persist updated source metadata (counts / last_error).
        self.source_manager._save_sources()
        log.info("Fetched %d raw proxies from %d sources", len(entries), len(enabled))
        return entries, stats


# ---------------------------------------------------------------------------
# ProxyValidator
# ---------------------------------------------------------------------------

# Reliable, fast test endpoints. A proxy is considered alive if any one
# returns a 2xx/3xx within the timeout.
DEFAULT_TEST_URLS = (
    "http://ip-api.com/json",
    "http://example.com",
    "https://api.ipify.org?format=json",
    "http://httpbin.org/ip",
)


class ProxyValidator:
    """Validates proxies concurrently to confirm they are live & working."""

    def __init__(self, timeout: float = 5.0,
                 test_urls: Optional[tuple[str, ...]] = None,
                 max_workers: int = 80) -> None:
        self.timeout = timeout
        self.test_urls = test_urls or DEFAULT_TEST_URLS
        self.max_workers = max_workers

    def validate_one(self, entry: ProxyEntry) -> bool:
        """Validate a single proxy in place. Returns ``entry.alive``."""
        # SOCKS proxies need PySocks.
        if entry.protocol in ("socks4", "socks5") and not HAS_SOCKS:
            entry.alive = False
            entry.last_check = time.time()
            entry.latency = 0.0
            return False
        proxies = entry.to_requests_proxies()
        start = time.monotonic()
        for url in self.test_urls:
            try:
                r = requests.get(url, proxies=proxies, timeout=self.timeout,
                                 allow_redirects=True)
                if 200 <= r.status_code < 400:
                    entry.alive = True
                    entry.latency = time.monotonic() - start
                    entry.last_check = time.time()
                    return True
            except Exception:
                continue
        entry.alive = False
        entry.last_check = time.time()
        return False

    def validate_all(self, entries: list[ProxyEntry],
                     max_workers: Optional[int] = None,
                     on_progress: Optional[Callable[[int, int], None]] = None
                     ) -> list[ProxyEntry]:
        """Validate all entries concurrently. Returns the alive subset."""
        if not entries:
            return []
        workers = max_workers or self.max_workers
        alive: list[ProxyEntry] = []
        done = 0
        total = len(entries)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(self.validate_one, e): e for e in entries}
            for fut in as_completed(futures):
                e = futures[fut]
                try:
                    fut.result()
                except Exception:
                    e.alive = False
                if e.alive:
                    alive.append(e)
                done += 1
                if on_progress:
                    on_progress(done, total)
        alive.sort(key=lambda x: x.latency)  # fastest first
        log.info("Validated %d proxies -> %d alive", total, len(alive))
        return alive


# ---------------------------------------------------------------------------
# ProxyPool (unified: external sources + file)
# ---------------------------------------------------------------------------

class ProxyPool:
    """Unified pool of *live & working* proxies used for request routing.

    Combines proxies fetched from free external sources with proxies loaded
    from the local proxy file, de-duplicates them, validates them, and keeps
    only the alive ones. The pool is persisted to JSON so it survives
    restarts.
    """

    def __init__(
        self,
        source_manager: ProxySourceManager,
        fetcher: ProxyFetcher,
        validator: ProxyValidator,
        file_manager: Optional["object"] = None,
        pool_path: str = "config/proxy_pool.json",
    ) -> None:
        self.source_manager = source_manager
        self.fetcher = fetcher
        self.validator = validator
        self.file_manager = file_manager  # ProxyFileManager (duck-typed)
        self.pool_path = Path(pool_path)
        self._entries: list[ProxyEntry] = []
        self._last_fetch: float = 0.0
        self._rr_index: int = 0
        self._lock = threading.RLock()
        self._last_stats: dict = {}
        self._load_pool()

    # -- persistence --------------------------------------------------------

    def _load_pool(self) -> None:
        if self.pool_path.exists():
            try:
                data = json.loads(self.pool_path.read_text(encoding="utf-8"))
                self._entries = [
                    ProxyEntry(
                        protocol=e.get("protocol", "http"),
                        host=e["host"], port=int(e["port"]),
                        source=e.get("source", ""),
                        latency=e.get("latency", 0.0),
                        last_check=e.get("last_check", 0.0),
                        alive=True,
                    ) for e in data.get("proxies", [])
                ]
                self._last_fetch = data.get("last_fetch", 0.0)
                log.info("Loaded %d live proxies from pool", len(self._entries))
            except (json.JSONDecodeError, KeyError) as e:
                log.warning("Error loading proxy pool (%s); starting fresh.", e)
                self._entries = []

    def _save_pool(self) -> None:
        with self._lock:
            self.pool_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "proxies": [
                    {"protocol": e.protocol, "host": e.host, "port": e.port,
                     "source": e.source, "latency": e.latency,
                     "last_check": e.last_check}
                    for e in self._entries
                ],
                "last_fetch": self._last_fetch,
                "saved_at": time.time(),
            }
            self.pool_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # -- refresh ------------------------------------------------------------

    def _collect_file_proxies(self) -> list[ProxyEntry]:
        if not self.file_manager:
            return []
        out: list[ProxyEntry] = []
        for raw in self.file_manager.get_proxies():
            e = ProxyEntry.parse(raw, protocol="http", source="file")
            if e:
                out.append(e)
        return out

    def refresh(self, max_proxies: int = 600, concurrency: int = 80,
                timeout: Optional[float] = None, include_file: bool = True,
                on_progress: Optional[Callable[[int, int, str], None]] = None
                ) -> dict:
        """Fetch + validate proxies and rebuild the live pool.

        Returns a stats dict::
            {fetched, from_file, unique, validated, alive, sources, last_fetch}
        """
        if on_progress:
            on_progress(0, 1, "fetching")
        # 1. Fetch external sources.
        ext_entries, source_stats = self.fetcher.fetch_all()
        # 2. Add file proxies.
        file_entries = self._collect_file_proxies() if include_file else []

        # 3. Merge + de-duplicate (preserve first occurrence = lowest latency
        #    source ordering). External first, then file.
        unique: dict[str, ProxyEntry] = {}
        for e in ext_entries + file_entries:
            if e.key not in unique:
                unique[e.key] = e
        all_entries = list(unique.values())

        # 4. Cap the number we validate (shuffle for fairness across sources).
        random.shuffle(all_entries)
        if max_proxies and len(all_entries) > max_proxies:
            all_entries = all_entries[:max_proxies]

        # 5. Validate concurrently.
        if timeout is not None:
            self.validator.timeout = timeout
        self.validator.max_workers = concurrency

        def _vp(done: int, total: int) -> None:
            if on_progress:
                on_progress(done, total, "validating")

        alive = self.validator.validate_all(all_entries, on_progress=_vp)

        with self._lock:
            self._entries = alive
            self._last_fetch = time.time()
            self._rr_index = 0
            self._last_stats = {
                "fetched": len(ext_entries),
                "from_file": len(file_entries),
                "unique": len(all_entries),
                "validated": len(all_entries),
                "alive": len(alive),
                "sources": source_stats,
                "last_fetch": self._last_fetch,
            }
            self._save_pool()

        log.info("Proxy pool refreshed: %d alive (of %d validated, %d unique)",
                 len(alive), len(all_entries), len(unique))
        if on_progress:
            on_progress(len(alive), len(alive), "done")
        return self._last_stats

    # -- access -------------------------------------------------------------

    def get_entries(self) -> list[ProxyEntry]:
        with self._lock:
            return list(self._entries)

    def get_pool(self) -> list[dict]:
        return [e.to_dict() for e in self.get_entries()]

    def get_addresses(self) -> list[str]:
        return [e.address for e in self.get_entries()]

    def get_proxy(self, strategy: str = "round-robin") -> Optional[ProxyEntry]:
        """Pick a proxy from the pool.

        Strategies: ``round-robin``, ``random``, ``fastest``.
        """
        with self._lock:
            entries = list(self._entries)
            if not entries:
                return None
            strategy = (strategy or "round-robin").lower()
            if strategy == "random":
                return random.choice(entries)
            if strategy == "fastest":
                return min(entries, key=lambda e: e.latency)
            # round-robin
            e = entries[self._rr_index % len(entries)]
            self._rr_index = (self._rr_index + 1) % len(entries)
            return e

    def get_random_proxy(self) -> Optional[ProxyEntry]:
        return self.get_proxy("random")

    def remove_proxy(self, address: str) -> bool:
        with self._lock:
            before = len(self._entries)
            self._entries = [e for e in self._entries if e.address != address]
            removed = before - len(self._entries)
            if removed:
                self._save_pool()
            return bool(removed)

    def clear_pool(self) -> None:
        with self._lock:
            self._entries = []
            self._rr_index = 0
            self._save_pool()
        log.info("Proxy pool cleared")

    def get_stats(self) -> dict:
        with self._lock:
            entries = list(self._entries)
        by_proto: dict[str, int] = {}
        for e in entries:
            by_proto[e.protocol] = by_proto.get(e.protocol, 0) + 1
        avg_lat = (sum(e.latency for e in entries) / len(entries)) if entries else 0.0
        return {
            "count": len(entries),
            "by_protocol": by_proto,
            "avg_latency": round(avg_lat, 3),
            "last_fetch": self._last_fetch,
            "last_refresh": self._last_stats,
        }


# ---------------------------------------------------------------------------
# ProxyRouter — route requests through the pool with failover
# ---------------------------------------------------------------------------

class ProxyRouteError(RuntimeError):
    """Raised when no proxy in the pool could fulfil a request."""


class ProxyRouter:
    """Routes outbound requests through the :class:`ProxyPool`.

    On each request a proxy is selected (round-robin by default). If it
    fails, the next proxy is tried, up to ``max_retries``. Proxies that fail
    are temporarily skipped for the duration of the call.
    """

    def __init__(self, pool: ProxyPool, strategy: str = "round-robin",
                 max_retries: Optional[int] = None, timeout: float = 10.0) -> None:
        self.pool = pool
        self.strategy = strategy
        self.max_retries = max_retries  # None -> try whole pool
        self.timeout = timeout

    def _candidate(self, tried: set[str]) -> Optional[ProxyEntry]:
        for _ in range(len(self.pool.get_entries()) or 1):
            e = self.pool.get_proxy(self.strategy)
            if e is None:
                return None
            if e.address not in tried:
                return e
        return None

    def request(self, method: str, url: str, retries: Optional[int] = None,
                **kwargs) -> requests.Response:
        """Perform an HTTP request routed through the pool.

        Returns the first successful :class:`requests.Response`. Raises
        :class:`ProxyRouteError` if every proxy tried failed (or the pool is
        empty).
        """
        tried: set[str] = set()
        max_tries = retries if retries is not None else self.max_retries
        pool_size = len(self.pool.get_entries())
        if pool_size == 0:
            raise ProxyRouteError("proxy pool is empty — refresh the pool first")
        limit = max_tries if max_tries is not None else pool_size
        limit = max(1, min(limit, pool_size))

        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        last_err: Optional[Exception] = None
        for _ in range(limit):
            entry = self._candidate(tried)
            if entry is None:
                break
            tried.add(entry.address)
            try:
                resp = requests.request(method, url,
                                        proxies=entry.to_requests_proxies(),
                                        **kwargs)
                if resp.status_code < 500:
                    log.debug("Routed %s %s via %s -> %s",
                              method, url, entry.address, resp.status_code)
                    return resp
                last_err = ProxyRouteError(
                    f"{entry.address} returned HTTP {resp.status_code}")
            except Exception as e:
                last_err = e
                log.debug("Proxy %s failed for %s: %s",
                          entry.address, url, e)
                continue
        raise ProxyRouteError(
            f"all {len(tried)} proxy(ies) failed for {url}: {last_err}")

    def get(self, url: str, **kwargs) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs) -> requests.Response:
        return self.request("HEAD", url, **kwargs)
