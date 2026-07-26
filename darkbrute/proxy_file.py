"""Proxy file manager for DarkBrute.

Manages the local proxy list stored in ``config/proxies.txt`` (one proxy per
line; ``ip:port`` or ``protocol://ip:port``). Supports adding, removing and
clearing proxies, plus an optional validated view (:class:`ProxyFilePool`)
that uses :class:`darkbrute.proxy_pool.ProxyValidator` to mark which file proxies
are actually live & working.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Optional

from .proxy_pool import ProxyEntry, ProxyValidator

log = logging.getLogger("darkbrute.proxy_file")


class ProxyFileManager:
    """Manages proxy lists stored in a text file (CRUD)."""

    def __init__(self, file_path: str = "config/proxies.txt") -> None:
        self.file_path = Path(file_path)
        self._proxies: list[str] = []
        self._lock = threading.RLock()
        self._load_file()

    def _load_file(self) -> None:
        if self.file_path.exists():
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    self._proxies = [
                        line.strip() for line in f.readlines()
                        if line.strip() and not line.strip().startswith("#")
                    ]
                log.info("Loaded %d proxies from %s", len(self._proxies), self.file_path)
            except Exception as e:
                log.warning("Error loading proxy file: %s", e)
                self._proxies = []
        else:
            self._proxies = []

    def _save_file(self) -> None:
        with self._lock:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.file_path, "w", encoding="utf-8") as f:
                f.write("# DarkBrute Proxy List\n")
                f.write("# Format: ip:port  OR  protocol://ip:port (one per line)\n")
                f.write("# Lines starting with # are comments\n\n")
                for proxy in self._proxies:
                    f.write(f"{proxy}\n")

    def get_proxies(self) -> list[str]:
        with self._lock:
            return list(self._proxies)

    def get_proxy_count(self) -> int:
        with self._lock:
            return len(self._proxies)

    def add_proxy(self, proxy: str) -> bool:
        proxy = (proxy or "").strip()
        if not proxy:
            return False
        # Normalise through ProxyEntry so we store a canonical address.
        entry = ProxyEntry.parse(proxy, protocol="http", source="file")
        if entry is None:
            log.warning("Invalid proxy format: %s", proxy)
            return False
        addr = entry.address
        with self._lock:
            if addr in self._proxies:
                return False
            self._proxies.append(addr)
            self._save_file()
            log.info("Added proxy: %s", addr)
            return True

    def remove_proxy(self, proxy: str) -> bool:
        proxy = (proxy or "").strip()
        parsed = ProxyEntry.parse(proxy, protocol="http", source="file")
        target = parsed.address if parsed else proxy
        with self._lock:
            for i, p in enumerate(self._proxies):
                if p == proxy or p == target:
                    self._proxies.pop(i)
                    self._save_file()
                    log.info("Removed proxy: %s", proxy)
                    return True
            return False

    def clear_proxies(self) -> None:
        with self._lock:
            self._proxies = []
            self._save_file()
            log.info("Cleared all proxies from file")

    def get_proxy_at_index(self, index: int) -> Optional[str]:
        with self._lock:
            if 0 <= index < len(self._proxies):
                return self._proxies[index]
            return None


class ProxyFilePool:
    """Validated view of the proxies in the proxy file.

    Unlike :class:`darkbrute.proxy_pool.ProxyPool` (which merges external sources +
    the file), this class only validates the file's own proxies and reports
    per-proxy liveness. Useful for the GUI's "Proxy File" card.
    """

    def __init__(self, proxy_file_manager: ProxyFileManager,
                 pool_path: str = "config/proxy_file_pool.json") -> None:
        self.proxy_file_manager = proxy_file_manager
        self.pool_path = Path(pool_path)
        self._entries: list[ProxyEntry] = []
        self._last_validated: float = 0.0
        self._lock = threading.RLock()
        self._load_pool()

    def _load_pool(self) -> None:
        if self.pool_path.exists():
            try:
                data = json.loads(self.pool_path.read_text(encoding="utf-8"))
                self._entries = [
                    ProxyEntry(
                        protocol=e.get("protocol", "http"),
                        host=e["host"], port=int(e["port"]),
                        source="file",
                        latency=e.get("latency", 0.0),
                        last_check=e.get("last_check", 0.0),
                        alive=e.get("alive", True),
                    ) for e in data.get("proxies", [])
                ]
                self._last_validated = data.get("last_validated", 0.0)
                log.info("Loaded %d proxies from file pool", len(self._entries))
            except (json.JSONDecodeError, KeyError) as e:
                log.warning("Error loading file pool (%s)", e)
                self._entries = []

    def _save_pool(self) -> None:
        with self._lock:
            self.pool_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "proxies": [e.to_dict() for e in self._entries],
                "last_validated": self._last_validated,
                "saved_at": time.time(),
            }
            self.pool_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def refresh_from_file(self) -> int:
        """Reload entries from the file (no live validation)."""
        with self._lock:
            self._entries = [
                e for e in (
                    ProxyEntry.parse(raw, protocol="http", source="file")
                    for raw in self.proxy_file_manager.get_proxies()
                ) if e
            ]
            self._save_pool()
        log.info("File pool reloaded: %d proxies", len(self._entries))
        return len(self._entries)

    def validate(self, validator: Optional[ProxyValidator] = None,
                 timeout: Optional[float] = None,
                 max_workers: int = 80) -> int:
        """Live-validate every file proxy. Returns the alive count."""
        v = validator or ProxyValidator(timeout=timeout or 5.0,
                                        max_workers=max_workers)
        if timeout is not None:
            v.timeout = timeout
        # Reload from file first so the pool reflects the current file.
        self.refresh_from_file()
        with self._lock:
            entries = list(self._entries)
        alive = v.validate_all(entries)
        alive_addrs = {e.address for e in alive}
        for e in entries:
            e.alive = e.address in alive_addrs
        with self._lock:
            self._entries = entries
            self._last_validated = time.time()
            self._save_pool()
        log.info("File pool validated: %d/%d alive", len(alive), len(entries))
        return len(alive)

    def add_from_file(self, proxy: str) -> bool:
        if self.proxy_file_manager.add_proxy(proxy):
            entry = ProxyEntry.parse(proxy, protocol="http", source="file")
            if entry:
                with self._lock:
                    if not any(e.address == entry.address for e in self._entries):
                        self._entries.append(entry)
                        self._save_pool()
                return True
        return False

    def remove_from_pool(self, proxy: str) -> bool:
        proxy = (proxy or "").strip()
        with self._lock:
            before = len(self._entries)
            self._entries = [e for e in self._entries if e.address != proxy]
            if len(self._entries) != before:
                self._save_pool()
                return True
            return False

    def get_pool(self) -> list[str]:
        with self._lock:
            return [e.address for e in self._entries]

    def get_entries(self) -> list[ProxyEntry]:
        with self._lock:
            return list(self._entries)

    def get_status(self) -> list[dict]:
        with self._lock:
            return [e.to_dict() for e in self._entries]

    def get_proxy_count(self) -> int:
        with self._lock:
            return len(self._entries)
