import asyncio
import time

import pytest

from darkbrute.ratelimit import PerHostPacer, RateController, TokenBucket


@pytest.mark.asyncio
async def test_token_bucket_throttles():
    # Use low jitter for predictable timing in tests
    b = TokenBucket(rate_per_second=2.0, capacity=2.0, jitter_fraction=0.1)
    # First two should be near-instant (capacity), third must wait ~0.5s.
    t0 = time.monotonic()
    await b.acquire()
    await b.acquire()
    await b.acquire()
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.35  # allow scheduling slack and jitter


@pytest.mark.asyncio
async def test_per_host_pacer_enforces_interval():
    # Use low jitter for predictable timing in tests
    p = PerHostPacer(min_interval_seconds=0.2, jitter_fraction=0.1)
    t0 = time.monotonic()
    await p.wait("h1")
    await p.wait("h1")
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.15  # allow for jitter


@pytest.mark.asyncio
async def test_rate_controller_does_not_block_zero_interval():
    r = RateController(global_per_second=100, per_host_min_interval=0.0)
    await r.acquire("h")  # should not raise / not block meaningfully


@pytest.mark.asyncio
async def test_per_host_pacer_independent_hosts():
    p = PerHostPacer(min_interval_seconds=0.3)
    t0 = time.monotonic()
    await p.wait("h1")
    await p.wait("h2")  # different host, should not wait
    elapsed = time.monotonic() - t0
    assert elapsed < 0.2
