"""Cooperative rate control.

A token-bucket global limiter plus a per-host minimum interval. Provides
defensive protection against DoS/lockouts, with evasion features (jitter,
lockout detection, proxy mode) to reduce IDS/IPS detection and avoid account
lockouts.
"""
from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict
from typing import Optional


class TokenBucket:
    """Async token bucket with optional jitter for evasion."""

    def __init__(
        self,
        rate_per_second: float,
        capacity: float | None = None,
        jitter_fraction: float = 0.5,
    ) -> None:
        self.rate = max(0.1, float(rate_per_second))
        self.capacity = capacity if capacity is not None else self.rate
        self._tokens = self.capacity
        self._last = time.monotonic()
        self._lock = asyncio.Lock()
        self.jitter_fraction = jitter_fraction

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            if self._tokens < 1:
                deficit = 1 - self._tokens
                # Add jitter to sleep to evade rhythmic detection
                jitter = deficit * self.jitter_fraction * (2 * random.random() - 1)
                await asyncio.sleep(max(0, deficit / self.rate + jitter))
                self._tokens = 0
            else:
                self._tokens -= 1


class PerHostPacer:
    """Enforces a minimum interval between actions per host, with jitter."""

    def __init__(self, min_interval_seconds: float, jitter_fraction: float = 0.5) -> None:
        self.min_interval = max(0.0, float(min_interval_seconds))
        self.jitter_fraction = jitter_fraction
        self._last: dict[str, float] = defaultdict(lambda: 0.0)
        self._lock = asyncio.Lock()

    async def wait(self, host: str) -> None:
        if self.min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            last = self._last[host]
            wait_for = self.min_interval - (now - last)
            if wait_for > 0:
                # Add jitter to sleep
                jitter = wait_for * self.jitter_fraction * (2 * random.random() - 1)
                await asyncio.sleep(max(0, wait_for + jitter))
            self._last[host] = time.monotonic()


class RateController:
    """Combines global token bucket + per-host pacing + lockout evasion + proxy routing.

    Features:
    - Jitter: Randomizes sleep intervals to avoid rhythmic detection
    - Lockout detection: Pauses attempts when too many failures occur
    - Proxy mode: Routes requests through real ProxyPool entries (not just
      an integer counter) when a proxy_pool is provided
    - Smart backoff: Adjusts rate based on recent success/failure ratio
    """

    def __init__(
        self,
        global_per_second: float,
        per_host_min_interval: float,
        jitter_fraction: float = 0.5,
        max_lockout_failures: int = 5,
        lockout_duration: float = 10.0,
        enable_proxy: bool = False,
        proxy_sources: int = 3,
        # NEW: real proxy integration
        proxy_pool: object = None,          # ProxyPool instance (duck-typed)
        proxy_router: object = None,        # ProxyRouter instance (duck-typed)
    ) -> None:
        self.bucket = TokenBucket(global_per_second, jitter_fraction=jitter_fraction)
        self.pacer = PerHostPacer(per_host_min_interval, jitter_fraction=jitter_fraction)
        self.jitter_fraction = jitter_fraction
        self.max_lockout_failures = max_lockout_failures
        self.lockout_duration = lockout_duration
        self.enable_proxy = enable_proxy
        self.proxy_sources = proxy_sources
        self._proxy_counter: int = 0
        self._host_failures: dict[str, int] = defaultdict(int)
        self._host_lockout_until: dict[str, float] = {}
        self._host_last_success: dict[str, float] = {}
        self._host_last_failure: dict[str, float] = {}
        self._smart_backoff_enabled = True
        self._base_interval = per_host_min_interval
        # NEW: real proxy references
        self.proxy_pool = proxy_pool  # ProxyPool instance (duck-typed)
        self.proxy_router = proxy_router  # ProxyRouter instance (duck-typed)

    def record_failure(self, host: str) -> None:
        """Record a failure; trigger lockout if threshold exceeded.

        Uses smart backoff: if failures are clustered, increases the lockout
        duration progressively.
        """
        self._host_failures[host] += 1
        self._host_last_failure[host] = time.monotonic()

        # Smart backoff: if failures are rapid, increase lockout duration
        if self._smart_backoff_enabled:
            last_success = self._host_last_success.get(host, 0)
            if last_success > 0:
                time_since_success = time.monotonic() - last_success
                # If failures are coming faster than our base interval, increase lockout
                if time_since_success < self._base_interval:
                    self._host_lockout_until[host] = time.monotonic() + self.lockout_duration * 1.5
                    return

        if self._host_failures[host] >= self.max_lockout_failures:
            self._host_lockout_until[host] = time.monotonic() + self.lockout_duration

    def record_success(self, host: str) -> None:
        """Record a success; reset failure counter and lockout.

        Resets the failure counter and allows the host to be accessed again.
        Only call this for a REAL accepted login — it marks ``last_success``,
        which the smart-backoff check uses to detect flappy hosts.
        """
        self._host_failures[host] = 0
        self._host_last_success[host] = time.monotonic()
        if host in self._host_lockout_until:
            del self._host_lockout_until[host]

    def clear_lockout(self, host: str) -> None:
        """Clear the client-side lockout timer and failure counter.

        Unlike :meth:`record_success`, this does NOT mark a success. Use it
        after a lockout wait expires so the host can be retried without
        poisoning the smart-backoff check (which would otherwise see a
        bogus ``last_success`` and instantly re-lock on the next failure).
        """
        self._host_failures[host] = 0
        if host in self._host_lockout_until:
            del self._host_lockout_until[host]

    def is_locked_out(self, host: str) -> bool:
        """Check if host is currently locked out."""
        if host in self._host_lockout_until:
            if time.monotonic() < self._host_lockout_until[host]:
                return True
            else:
                del self._host_lockout_until[host]
                self._host_failures[host] = 0
        return False

    def _get_proxy_source(self) -> int | object:
        """Get a proxy source for distributing requests.

        When a real proxy_pool is set, returns a ProxyEntry from the pool
        (for real proxy routing). Otherwise returns an integer index.

        Returns:
            int: integer proxy index (legacy mode)
            ProxyEntry: real proxy entry (integrated mode)
        """
        if self.proxy_pool is not None:
            # Return a real ProxyEntry from the pool
            try:
                return self.proxy_pool.get_proxy(strategy="round-robin")
            except Exception:
                pass
        self._proxy_counter = (self._proxy_counter + 1) % self.proxy_sources
        return self._proxy_counter

    def _get_proxies_dict(self) -> dict | None:
        """Get a proxies dict for requests library.

        When proxy_pool is set, returns the current proxy's proxies dict.
        Returns None if pool is empty.
        """
        if self.proxy_pool is not None:
            entry = self.proxy_pool.get_proxy()
            if entry is not None:
                return entry.to_requests_proxies()
        return None

    async def acquire(self, host: str) -> None:
        """Acquire rate limit for host, with lockout evasion.

        If proxy mode is enabled, distributes requests across multiple
        sources. Uses smart backoff to adjust timing based on recent
        success/failure patterns.
        """
        if self.is_locked_out(host):
            if self.enable_proxy:
                # In proxy mode, distribute to alternative source
                source = self._get_proxy_source()
                # Use shorter delay in proxy mode
                await asyncio.sleep(self.lockout_duration * 0.5)
                self.clear_lockout(host)
            else:
                # Wait until lockout expires
                await asyncio.sleep(self.lockout_duration)
                self.clear_lockout(host)
        else:
            await self.pacer.wait(host)
            await self.bucket.acquire()
