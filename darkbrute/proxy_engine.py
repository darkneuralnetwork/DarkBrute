"""Unified proxy engine for the bruteforcer.

The proxy engine owns all proxy components (pool, router, file manager,
file pool, sources) and provides a single API for both the GUI and
bruteforcer. It integrates with the RateController to provide real proxy
routing (not just an integer counter) and routes protocol adapter requests
through the live proxy pool.

Usage::

    from darkbrute.proxy_engine import CSPProxyEngine
    engine = CSPProxyEngine()
    engine.refresh_pool()                          # fetch + validate
    resp = engine.route_request("http://ip-api.com/json")  # route via pool
    proxies_dict = engine.get_proxies_dict()       # for requests lib
"""
from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional, List

from .proxy_pool import (
    ProxyPool,
    ProxySourceManager,
    ProxyFetcher,
    ProxyValidator,
    ProxyRouter,
    ProxyEntry,
)
from .proxy_file import ProxyFileManager, ProxyFilePool

log = logging.getLogger("darkbrute.proxy_engine")


@dataclass
class ProxyEngine:
    """Unified proxy engine for the bruteforcer.

    Owns the proxy pool, file manager, and router. Provides methods for
    both the GUI and bruteforcer to manage proxies and route requests.
    """

    sources_path: str = "config/proxy_sources.json"
    proxies_file: str = "config/proxies.txt"
    pool_path: str = "config/proxy_pool.json"
    file_pool_path: str = "config/proxy_file_pool.json"
    host: str = "127.0.0.1"
    port: int = 8081

    # Proxy components
    source_manager: Optional[ProxySourceManager] = field(default=None, init=False)
    fetcher: Optional[ProxyFetcher] = field(default=None, init=False)
    validator: Optional[ProxyValidator] = field(default=None, init=False)
    file_manager: Optional[ProxyFileManager] = field(default=None, init=False)
    file_pool: Optional[ProxyFilePool] = field(default=None, init=False)
    pool: Optional[ProxyPool] = field(default=None, init=False)
    router: Optional[ProxyRouter] = field(default=None, init=False)

    def __post_init__(self) -> None:
        self._init_components()

    def _init_components(self) -> None:
        """Initialize all proxy components."""
        self.source_manager = ProxySourceManager(self.sources_path)
        self.fetcher = ProxyFetcher(self.source_manager)
        self.validator = ProxyValidator()
        self.file_manager = ProxyFileManager(self.proxies_file)
        self.file_pool = ProxyFilePool(self.file_manager, self.file_pool_path)
        self.pool = ProxyPool(
            self.source_manager, self.fetcher, self.validator,
            file_manager=self.file_manager, pool_path=self.pool_path,
        )
        self.router = ProxyRouter(self.pool)

    # --- Proxy Pool Operations ---

    def refresh_pool(
        self,
        max_proxies: int = 600,
        concurrency: int = 80,
        timeout: float = 5.0,
        include_file: bool = True,
    ) -> dict:
        """Fetch + validate proxies and rebuild the live pool."""
        return self.pool.refresh(
            max_proxies=max_proxies,
            concurrency=concurrency,
            timeout=timeout,
            include_file=include_file,
        )

    def get_pool_stats(self) -> dict:
        """Get current pool stats."""
        return self.pool.get_stats()

    def get_proxies_dict(self) -> dict:
        """Get proxies dict for requests library.

        Returns the first (current) proxy's proxies dict, or None if pool is empty.
        """
        entry = self.pool.get_proxy()
        if entry:
            return entry.to_requests_proxies()
        return {}

    def route_test(
        self,
        url: str,
        method: str = "GET",
        retries: int = 5,
        timeout: float = 10.0,
    ) -> dict:
        """Route a request through the pool and return the result.
        
        This is an alias for route_request, provided for GUI compatibility.
        """
        return self.route_request(url, method, retries, timeout)

    def route_request(
        self,
        url: str,
        method: str = "GET",
        retries: int = 5,
        timeout: float = 10.0,
    ) -> dict:
        """Route a request through the pool and return the result."""
        import requests as req
        try:
            resp = self.router.request(
                method, url, retries=retries, timeout=timeout,
            )
            return {
                "ok": True,
                "url": url,
                "method": method,
                "status_code": resp.status_code,
                "latency": round(resp.elapsed.total_seconds(), 3),
                "content_length": len(resp.content),
                "body_preview": resp.text[:500],
            }
        except Exception as e:
            return {
                "ok": False,
                "url": url,
                "method": method,
                "error": f"{type(e).__name__}: {e}",
            }

    # --- Source Management ---

    def add_source(
        self,
        name: str,
        url: str,
        source_type: str = "text",
        protocol: str = "http",
        description: str = "",
    ) -> bool:
        return self.source_manager.add_source(
            name, url, source_type, protocol, description,
        )

    def remove_source(self, name: str) -> bool:
        return self.source_manager.remove_source(name)

    def toggle_source(self, name: str) -> bool:
        return self.source_manager.toggle_source(name)

    def get_sources(self) -> list[dict]:
        return self.source_manager.get_sources()

    def test_source(self, name: str) -> dict:
        return self.fetcher.fetch_source(self.source_manager.get_sources())

    # --- File Operations ---

    def add_file_proxy(self, proxy: str) -> bool:
        return self.file_manager.add_proxy(proxy)

    def remove_file_proxy(self, proxy: str) -> bool:
        return self.file_manager.remove_proxy(proxy)

    def clear_file(self) -> int:
        self.file_manager.clear_proxies()
        return 0

    def validate_file(self, timeout: float = 5.0) -> int:
        return self.file_pool.validate(self.validator, timeout=timeout)

    # --- State ---

    def get_status(self) -> dict:
        return {
            "pool": self.pool.get_stats(),
            "sources": self.get_sources(),
            "file": {
                "count": self.file_manager.get_proxy_count(),
                "proxies": self.file_manager.get_proxies(),
            },
            "file_pool": {
                "count": self.file_pool.get_proxy_count(),
                "entries": self.file_pool.get_status(),
            },
        }
