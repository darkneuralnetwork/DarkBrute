"""Bounded async scheduler with retries, timeouts, and progress tracking.

Cooperative rate control and per-host concurrency caps protect target
devices. This is single-host only; there is no distribution layer.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from .config import PlatformConfig
from .ratelimit import RateController

log = logging.getLogger("darkbrute.scheduler")


@dataclass
class SchedulerStats:
    dispatched: int = 0
    succeeded: int = 0
    failed: int = 0
    retried: int = 0
    errors: list[str] = field(default_factory=list)


class Scheduler:
    """Runs asset tasks with bounded global + per-host concurrency."""

    def __init__(self, config: PlatformConfig, rate: RateController) -> None:
        self.config = config
        self.rate = rate
        self.stats = SchedulerStats()
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._lock = asyncio.Lock()

    async def _host_lock(self, host: str) -> asyncio.Lock:
        async with self._lock:
            if host not in self._host_locks:
                self._host_locks[host] = asyncio.Lock()
            return self._host_locks[host]

    async def _run_one(
        self,
        asset_id: str,
        host: str,
        fn: Callable[[], Awaitable[None]],
    ) -> None:
        lock = await self._host_lock(host)
        async with lock:  # per_host_concurrency == 1 enforced here
            attempt = 0
            max_attempts = max(1, self.config.retry.max_attempts)
            while True:
                attempt += 1
                try:
                    await asyncio.wait_for(
                        fn(), timeout=self.config.task_timeout_seconds
                    )
                    self.stats.succeeded += 1
                    return
                except asyncio.TimeoutError:
                    self.stats.retried += 1
                    if attempt >= max_attempts:
                        self.stats.failed += 1
                        msg = f"{asset_id}: task timeout after {attempt} attempts"
                        self.stats.errors.append(msg)
                        log.warning(msg)
                        return
                    await asyncio.sleep(self.config.retry.backoff_seconds)
                except Exception as e:  # noqa: BLE001
                    self.stats.retried += 1
                    if attempt >= max_attempts:
                        self.stats.failed += 1
                        msg = f"{asset_id}: {type(e).__name__}: {e}"
                        self.stats.errors.append(msg)
                        log.warning(msg)
                        return
                    await asyncio.sleep(self.config.retry.backoff_seconds)

    async def map(
        self,
        items: list[tuple[str, str, Callable[[], Awaitable[None]]]],
    ) -> SchedulerStats:
        """Run (asset_id, host, fn) tuples with bounded concurrency.

        Each fn is expected to internally acquire the rate controller for
        any network action it performs.
        """
        sem = asyncio.Semaphore(self.config.max_concurrency)
        self.stats = SchedulerStats()

        async def guarded(item: tuple[str, str, Callable[[], Awaitable[None]]]) -> None:
            async with sem:
                self.stats.dispatched += 1
                await self._run_one(item[0], item[1], item[2])

        await asyncio.gather(*(guarded(i) for i in items))
        return self.stats
