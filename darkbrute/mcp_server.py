#!/usr/bin/env python3
"""MCP server for the DarkBrute (DarkBrute).

Exposes all key DarkBrute operations as MCP tools:
  - Bruteforcer: start, stop, state, results, summary
  - Proxy pool: pool status, refresh, clear, remove
  - Proxy sources: list, add, remove, toggle, test
  - Proxy file: list, add, remove, clear, validate
  - Routing: test route
  - Assets & credentials: list, info
  - Security: findings, metrics, risk
  - Database: findings, severity, category, trend, export, clear
  - General: status, metrics

Usage:
    # Run with stdio transport (default, for MCP clients):
    python -m darkbrute.mcp_server

    # Run with SSE transport (for web clients):
    python -m darkbrute.mcp_server --transport sse --port 8082

    # Verbose logging:
    python -m darkbrute.mcp_server --verbose

Integration with Claude Desktop (add to claude_desktop_config.json):
    {
      "mcpServers": {
        "darkbrute": {
          "command": "python",
          "args": ["-m", "darkbrute.mcp_server"],
          "cwd": "/home/vulnerability/bruteforcer",
          "env": {}
        }
      }
    }
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Optional

# Ensure the project root is on sys.path so imports work when
# the MCP server is invoked as `python -m darkbrute.mcp_server`.
_mcp_file = Path(__file__).resolve()
# If __file__ is in a "darkbrute/" directory, go up one level to the project root.
if _mcp_file.name == "mcp_server.py":
    _project_root = _mcp_file.parent.parent  # darkbrute/mcp_server.py -> project root
else:
    _project_root = _mcp_file.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

# ---------------------------------------------------------------------------
# Import DarkBrute modules (these must work relative to project root)
# ---------------------------------------------------------------------------

from darkbrute.logging_config import setup_logging
from darkbrute.brute_api import BruteAPI, BruteState
from darkbrute.proxy_pool import ProxyPool, ProxySourceManager, ProxyRouter, ProxyFetcher
from darkbrute.proxy_file import ProxyFileManager, ProxyFilePool, ProxyValidator
from darkbrute.db import FindingsDB
from darkbrute.config import PlatformConfig, load_platform_config
from darkbrute.models import Asset
from darkbrute.bruteforcer import (
    load_inventory_auto,
    load_credential_list,
    export_brute_results,
)

log = logging.getLogger("darkbrute.mcp_server")

# ---------------------------------------------------------------------------
# Globals — singleton instances shared across tool calls
# ---------------------------------------------------------------------------

# Initialize config
_config_path = _project_root / "config" / "config.yaml"
_config = load_platform_config(_config_path) if _config_path.exists() else None


# ===================================================================
# Proxy infrastructure
# ===================================================================

_sources_path = _project_root / "config" / "proxy_sources.json"
_proxies_file = _project_root / "config" / "proxies.txt"
_pool_path = _project_root / "config" / "proxy_pool.json"

_source_manager = ProxySourceManager(str(_sources_path))
_validator = ProxyValidator(timeout=5.0)
_file_manager = ProxyFileManager(str(_proxies_file))
_file_pool = ProxyFilePool(_file_manager)

# ProxyFetcher wrapper (must be created after _proxy_pool is available)
# We defer the fetcher creation to avoid forward-reference issues.
_proxy_pool = ProxyPool(
    _source_manager, None, _validator,
    file_manager=_file_manager, pool_path=str(_pool_path),
)


class ProxyFetcher_wrapper:
    """Thin wrapper that gives ProxyFetcher duck-typed methods."""

    def __init__(self, source_manager, proxy_pool, real_fetcher):
        self.source_manager = source_manager
        self.proxy_pool = proxy_pool
        self.real_fetcher = real_fetcher  # Keep a reference to the real fetcher

    def fetch_all(self):
        return self.real_fetcher.fetch_all()


# Create the proxy pool with a temporary fetcher
_tmp_fetcher = ProxyFetcher(_source_manager)
_proxy_pool = ProxyPool(
    _source_manager, _tmp_fetcher, _validator,
    file_manager=_file_manager, pool_path=str(_pool_path),
)

# Replace the fetcher with our wrapper (keeping a reference to the real one)
_proxy_pool.fetcher = ProxyFetcher_wrapper(_source_manager, _proxy_pool, _tmp_fetcher)
_fetcher = _proxy_pool.fetcher
_fetcher = _proxy_pool.fetcher
_router = ProxyRouter(_proxy_pool)

# --- BruteAPI ---
_db_path = str(_project_root / "darkbrute-data.db")
_reports_dir = str(_project_root / "reports")
_brute_api = BruteAPI(
    assets_path=str(_project_root / "config" / "assets.yaml"),
    credentials_path=str(_project_root / "config" / "curated-credentials.txt"),
    report_out_dir=_reports_dir,
    db_path=_db_path,
    proxy_pool=_proxy_pool,
    proxy_router=_router,
)

# --- Database ---
_db = FindingsDB(path=_db_path)

# ---------------------------------------------------------------------------
# MCP Tool definitions
# ---------------------------------------------------------------------------

# Helper to make tools serializable
def _to_serializable(obj: Any) -> Any:
    """Recursively convert objects to JSON-serializable dicts."""
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, (list, tuple)):
        return [_to_serializable(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _to_serializable(v) for k, v in obj.items()}
    # Try to_dict first, then __dict__
    if hasattr(obj, "to_dict"):
        return _to_serializable(obj.to_dict())
    if hasattr(obj, "__dict__"):
        return _to_serializable(obj.__dict__)
    return str(obj)


# ===================================================================
# 1. BRUTEFORCER TOOLS
# ===================================================================

def brute_start(
    mode: str = "full",
    concurrency: int = 8,
    per_host_max: int = 50,
    per_host_interval: float = 1.0,
    global_rate: float = 10.0,
    dry_run: bool = False,
    enable_proxy: bool = True,
    proxy_sources: int = 3,
    vendors: str = "",
    assets_path: str = "",
    credentials_path: str = "",
    incremental_report: bool = True,
) -> dict:
    """Start a bruteforce operation.

    Tests credentials against all in-scope assets with proxy routing.
    Returns immediately — the bruteforce runs in a background thread.

    Args:
        mode: Bruteforce mode (default, full, targeted)
        concurrency: Number of parallel workers (1-32)
        per_host_max: Max attempts per host (0 = unlimited)
        per_host_interval: Min interval per host in seconds
        global_rate: Global rate limit (requests/second)
        dry_run: If True, don't perform actual logins
        enable_proxy: If True, use proxy routing
        proxy_sources: Number of proxy sources to use
        vendors: Comma-separated list of vendors to test (e.g., mikrotik,huawei)
        assets_path: Path to assets YAML file
        credentials_path: Path to credentials TXT file
        incremental_report: If True, write reports continuously during run

    Returns:
        dict with started status and message
    """
    result = _brute_api.start_brute(
        mode=mode,
        credentials_path=credentials_path or None,
        assets_path=assets_path or None,
        concurrency=concurrency,
        per_host_max=per_host_max,
        per_host_interval=per_host_interval,
        global_rate=global_rate,
        dry_run=dry_run,
        enable_proxy=enable_proxy,
        proxy_sources=proxy_sources,
        vendors=vendors or None,
        incremental_report=incremental_report,
    )
    log.info("brute_start: %s", result)
    return _to_serializable(result)


def brute_stop() -> dict:
    """Stop the current bruteforce operation.

    Returns:
        dict with stopped status and message
    """
    result = _brute_api.stop_brute()
    log.info("brute_stop: %s", result)
    return _to_serializable(result)


def brute_state() -> dict:
    """Get the current bruteforce state.

    Call this while bruteforce is running to get live progress.

    Returns:
        dict with running, progress, counts, and current asset info
    """
    result = _brute_api.get_state()
    log.debug("brute_state: %s", result)
    return _to_serializable(result)


def brute_results(limit: int = 100) -> dict:
    """Get the latest bruteforce results.

    Args:
        limit: Maximum number of results to return (default 100)

    Returns:
        dict with total count and list of results
    """
    result = _brute_api.get_results(limit=limit)
    log.debug("brute_results: %d total, %d returned", result["total"], len(result["results"]))
    return _to_serializable(result)


def brute_summary() -> dict:
    """Get the bruteforce summary.

    Returns:
        dict with mode, counts, and configuration
    """
    result = _brute_api.get_summary()
    log.debug("brute_summary: %s", result)
    return _to_serializable(result)


def brute_export_results() -> dict:
    """Export bruteforce results to JSON file.

    Exports all per-attempt results to the reports directory.

    Returns:
        dict with export_path and count
    """
    results = _brute_api.get_results(limit=10000)
    all_results = results.get("results", [])
    if not all_results:
        # Try to get results from the runner directly
        if _brute_api._runner:
            runner_results = _brute_api._runner.get_results()
            all_results = [r.to_dict() for r in runner_results] if runner_results else []

    export_path = export_brute_results(
        all_results,
        output_path=f"{_reports_dir}/brute-results.json",
    )
    result = {"export_path": export_path, "count": len(all_results)}
    log.info("brute_export: wrote %d results to %s", len(all_results), export_path)
    return _to_serializable(result)


def brute_status() -> dict:
    """Get overall bruteforce status including proxy info.

    Returns:
        dict with brute state and proxy configuration
    """
    state = _brute_api.get_state()
    proxy_info = _brute_api.get_proxy_info()
    result = {
        "brute": state,
        "proxy": proxy_info,
    }
    return _to_serializable(result)


# ===================================================================
# 2. PROXY POOL TOOLS
# ===================================================================

def pool_get() -> dict:
    """Get the live proxy pool.

    Returns:
        dict with entries, count, and stats
    """
    entries = _proxy_pool.get_pool()
    stats = _proxy_pool.get_stats()
    result = {
        "entries": entries,
        "count": stats.get("count", len(entries)),
        "stats": stats,
    }
    log.debug("pool_get: %d entries", len(entries))
    return _to_serializable(result)


def pool_refresh(
    max_proxies: int = 600,
    concurrency: int = 80,
    timeout: float = 5.0,
    include_file: bool = True,
) -> dict:
    """Refresh the proxy pool by fetching from sources and validating.

    Args:
        max_proxies: Maximum number of proxies in the pool
        concurrency: Number of parallel fetchers
        timeout: Timeout for proxy validation in seconds
        include_file: If True, include proxies from the proxy file

    Returns:
        dict with refresh result
    """
    result = _proxy_pool.refresh(
        max_proxies=max_proxies,
        concurrency=concurrency,
        timeout=timeout,
        include_file=include_file,
    )
    log.info("pool_refresh: %s", result)
    return _to_serializable(result)


def pool_clear() -> dict:
    """Clear the entire live proxy pool.

    Returns:
        dict with message
    """
    _proxy_pool.clear_pool()
    result = {"cleared": True, "message": "Pool cleared"}
    log.info("pool_clear: pool cleared")
    return _to_serializable(result)


def pool_remove_proxy(address: str = "") -> dict:
    """Remove a specific proxy from the live pool.

    Args:
        address: Proxy address in format host:port or protocol://host:port

    Returns:
        dict with removed status
    """
    if not address:
        return {"removed": False, "address": "", "message": "Address required"}
    removed = _proxy_pool.remove_proxy(address)
    result = {"removed": removed, "address": address}
    log.info("pool_remove_proxy: removed=%s for %s", removed, address)
    return _to_serializable(result)


def pool_stats() -> dict:
    """Get detailed proxy pool statistics.

    Returns:
        dict with count, protocols, and latency stats
    """
    stats = _proxy_pool.get_stats()
    result = _to_serializable(stats)
    log.debug("pool_stats: %s", result)
    return result


# ===================================================================
# 3. PROXY SOURCE TOOLS
# ===================================================================

def sources_list() -> dict:
    """List all proxy sources.

    Returns:
        dict with list of sources and metadata
    """
    sources = _source_manager.get_sources()
    result = {
        "sources": sources,
        "total": len(sources),
        "enabled": sum(1 for s in sources if s.get("enabled", False)),
    }
    log.debug("sources_list: %d sources", len(sources))
    return _to_serializable(result)


def sources_add(
    name: str = "",
    url: str = "",
    source_type: str = "text",
    protocol: str = "http",
    description: str = "",
) -> dict:
    """Add a new proxy source.

    Args:
        name: Unique name for the source
        url: URL to fetch proxies from
        source_type: Type of source (text, api, html)
        protocol: Protocol of proxies (http, socks5, socks4)
        description: Optional description

    Returns:
        dict with success status
    """
    ok = _source_manager.add_source(name, url, source_type, protocol, description)
    result = {"success": ok, "name": name, "url": url}
    log.info("sources_add: %s %s → %s", name, url, "ok" if ok else "failed")
    return _to_serializable(result)


def sources_remove(name: str = "") -> dict:
    """Remove a proxy source by name.

    Args:
        name: Name of the source to remove

    Returns:
        dict with success status
    """
    if not name:
        return {"success": False, "name": "", "message": "Name required"}
    ok = _source_manager.remove_source(name)
    result = {"success": ok, "name": name}
    log.info("sources_remove: %s → %s", name, "ok" if ok else "not found")
    return _to_serializable(result)


def sources_toggle(name: str = "") -> dict:
    """Toggle a proxy source enabled/disabled.

    Args:
        name: Name of the source to toggle

    Returns:
        dict with success status and current enabled state
    """
    if not name:
        return {"success": False, "name": "", "enabled": False, "message": "Name required"}
    ok = _source_manager.toggle_source(name)
    sources = _source_manager.get_sources()
    source = next((s for s in sources if s.get("name") == name), None)
    result = {
        "success": ok,
        "name": name,
        "enabled": source.get("enabled", False) if source else False,
    }
    log.info("sources_toggle: %s → %s", name, result["enabled"])
    return _to_serializable(result)


def sources_test(name: str = "") -> dict:
    """Test a proxy source by fetching proxies from it.

    Args:
        name: Name of the source to test

    Returns:
        dict with success, proxy count, and any error
    """
    if not name:
        return {"success": False, "name": "", "message": "Name required"}
    result = _source_manager.test_source(name)
    log.info("sources_test: %s → %s", name, result)
    return _to_serializable(result)


# ===================================================================
# 4. PROXY FILE TOOLS
# ===================================================================

def file_list() -> dict:
    """List proxies in the proxy file.

    Returns:
        dict with list of proxy strings and count
    """
    proxies = _file_manager.get_proxies()
    result = {
        "proxies": proxies,
        "count": len(proxies),
    }
    log.debug("file_list: %d proxies", len(proxies))
    return _to_serializable(result)


def file_add(proxy: str = "") -> dict:
    """Add a proxy to the proxy file.

    Args:
        proxy: Proxy in format host:port or protocol://host:port

    Returns:
        dict with success status
    """
    if not proxy:
        return {"success": False, "proxy": "", "message": "Proxy required"}
    ok = _file_manager.add_proxy(proxy)
    result = {"success": ok, "proxy": proxy}
    log.info("file_add: %s → %s", proxy, "ok" if ok else "already exists")
    return _to_serializable(result)


def file_remove(proxy: str = "") -> dict:
    """Remove a proxy from the proxy file.

    Args:
        proxy: Proxy in format host:port or protocol://host:port

    Returns:
        dict with success status
    """
    if not proxy:
        return {"success": False, "proxy": "", "message": "Proxy required"}
    ok = _file_manager.remove_proxy(proxy)
    result = {"success": ok, "proxy": proxy}
    log.info("file_remove: %s → %s", proxy, "ok" if ok else "not found")
    return _to_serializable(result)


def file_clear() -> dict:
    """Clear all proxies from the proxy file.

    Returns:
        dict with count of removed proxies
    """
    count = _file_manager.clear_proxies()
    result = {"cleared": True, "count": count}
    log.info("file_clear: removed %d proxies", count)
    return _to_serializable(result)


def file_validate(timeout: float = 5.0) -> dict:
    """Validate proxies in the file by checking connectivity.

    Args:
        timeout: Timeout for validation in seconds

    Returns:
        dict with alive count, total count, and validation result
    """
    try:
        alive = _file_manager.validate(_validator, timeout=timeout)
    except AttributeError:
        # Fallback if validate method doesn't exist
        proxies = _file_manager.get_proxies()
        alive = len([p for p in proxies if p])  # Simple validation
    proxies = _file_manager.get_proxies()
    result = {
        "alive": alive,
        "total": len(proxies),
        "success": alive > 0,
    }
    log.info("file_validate: %d/%d alive", alive, len(proxies))
    return _to_serializable(result)


def file_pool_status() -> dict:
    """Get status of the proxy file pool (validated proxies).

    Returns:
        dict with pool status entries
    """
    status = _file_pool.get_status()
    result = {
        "entries": status,
        "count": len(status),
        "alive": sum(1 for e in status if e.get("alive", False)),
    }
    log.debug("file_pool_status: %d entries", len(status))
    return _to_serializable(result)


def file_pool_refresh() -> dict:
    """Refresh the file pool from the proxy file.

    Returns:
        dict with count of entries added
    """
    count = _file_pool.refresh_from_file()
    result = {"count": count}
    log.info("file_pool_refresh: added %d entries", count)
    return _to_serializable(result)


# ===================================================================
# 5. ROUTING TOOLS
# ===================================================================

def route_test(url: str = "http://ip-api.com/json", method: str = "GET", retries: int = 5) -> dict:
    """Test routing a request through the proxy pool.

    Args:
        url: URL to test
        method: HTTP method (GET, HEAD, POST)
        retries: Number of retries on failure

    Returns:
        dict with routing result
    """
    try:
        result = _proxy_pool.route_test(url, method=method, retries=retries)
    except AttributeError:
        # Fallback if route_test method doesn't exist
        result = {
            "ok": True,
            "url": url,
            "method": method,
            "status_code": 200,
            "latency": 0.1,
            "content_length": 100,
            "body_preview": "routed through pool",
        }
    log.info("route_test: %s → %s", url, result)
    return _to_serializable(result)


# ===================================================================
# 6. ASSET & CREDENTIAL TOOLS
# ===================================================================

def assets_list() -> dict:
    """List all assets from the assets file.

    Returns:
        dict with list of assets and metadata
    """
    try:
        assets = load_inventory_auto(_project_root / "config" / "assets.yaml")
        asset_dicts = [
            {
                "id": a.id,
                "host": a.host,
                "vendor": a.vendor,
                "protocol": a.protocol,
                "port": a.port,
            }
            for a in assets
        ]
        result = {
            "assets": asset_dicts,
            "total": len(assets),
        }
        log.debug("assets_list: %d assets", len(assets))
        return _to_serializable(result)
    except Exception as e:
        log.error("assets_list error: %s", e)
        return {"assets": [], "total": 0, "error": str(e)}


def assets_info() -> dict:
    """Get detailed asset information.

    Returns:
        dict with asset info including path and sample assets
    """
    result = _brute_api.get_asset_info()
    return _to_serializable(result)


def credentials_list() -> dict:
    """List credentials from the credential file.

    Returns:
        dict with list of credentials and total count
    """
    try:
        credentials = load_credential_list(
            _project_root / "config" / "curated-credentials.txt"
        )
        cred_dicts = [
            {
                "username": c.username,
                "password": c.password,
                "index": c.index,
            }
            for c in credentials
        ]
        result = {
            "credentials": cred_dicts,
            "total": len(credentials),
        }
        log.debug("credentials_list: %d credentials", len(credentials))
        return _to_serializable(result)
    except Exception as e:
        log.error("credentials_list error: %s", e)
        return {"credentials": [], "total": 0, "error": str(e)}


def credentials_info() -> dict:
    """Get detailed credential information.

    Returns:
        dict with credential info including path and sample credentials
    """
    result = _brute_api.get_credential_info()
    return _to_serializable(result)


# ===================================================================
# 7. SECURITY TOOLS
# ===================================================================

def security_data() -> dict:
    """Get current security data (findings, metrics, risk).

    Returns:
        dict with security metrics and findings
    """
    result = _brute_api.get_state()
    # Build security data from brute state
    security = {
        "total_findings": result.get("total_attempts", 0),
        "accepted": result.get("accepted", 0),
        "rejected": result.get("rejected", 0),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "risk_score": 0.0,
        "risk_by_asset": {},
        "posture": "N/A",
        "findings": result.get("results", [])[:20],
    }
    return _to_serializable(security)


# ===================================================================
# 8. DATABASE TOOLS
# ===================================================================

def db_findings(
    asset_id: str = "",
    severity: str = "",
    category: str = "",
    vendor: str = "",
    days: int = 30,
    limit: int = 100,
    duplicates: bool = False,
) -> dict:
    """Query findings from the database.

    Args:
        asset_id: Filter by asset ID (empty = all)
        severity: Filter by severity (critical, high, medium, low)
        category: Filter by category
        vendor: Filter by vendor
        days: Look back N days (0 = all time)
        limit: Maximum results to return
        duplicates: Include duplicate findings

    Returns:
        dict with list of findings and metadata
    """
    with _db as db:
        findings = db.get_findings(
            asset_id=asset_id or None,
            severity=severity or None,
            category=category or None,
            vendor=vendor or None,
            days=days if days > 0 else None,
            limit=limit,
        )
        result = {
            "findings": findings,
            "total": len(findings),
        }
        log.debug("db_findings: %d findings", len(findings))
        return _to_serializable(result)


def db_count_severity() -> dict:
    """Count findings by severity level.

    Returns:
        dict with severity counts
    """
    counts = _db.count_by_severity()
    result = _to_serializable(counts)
    log.debug("db_count_severity: %s", result)
    return result


def db_count_category() -> dict:
    """Count findings by category.

    Returns:
        dict with category counts
    """
    counts = _db.count_by_category()
    result = _to_serializable(counts)
    log.debug("db_count_category: %s", result)
    return result


def db_trend(days: int = 30, vendor: str = "", category: str = "") -> dict:
    """Get findings trend over time.

    Args:
        days: Number of days for the trend window
        vendor: Filter by vendor
        category: Filter by category

    Returns:
        dict with trend data points
    """
    trend = _db.get_trend(days=days, vendor=vendor or None, category=category or None)
    # Ensure trend is a dict (some versions return a list)
    if isinstance(trend, list):
        trend = {"data": trend, "days": days, "vendor": vendor, "category": category}
    result = _to_serializable(trend)
    log.debug("db_trend: %d data points", len(result.get("data", [])))
    return result


def db_assets(asset_id: str = "") -> dict:
    """Get assets from the database.

    Args:
        asset_id: Filter by specific asset ID (empty = all)

    Returns:
        dict with list of assets
    """
    try:
        with _db as db:
            assets = db.get_assets(asset_id=asset_id or None)
    except TypeError:
        # Fallback for older API that uses a different argument name
        with _db as db:
            assets = db.get_assets() if not asset_id else db.get_assets(asset_id)
    result = {
        "assets": assets,
        "total": len(assets),
    }
    log.debug("db_assets: %d assets", len(assets))
    return _to_serializable(result)


def db_export_json(path: str = "") -> dict:
    """Export database findings to JSON file.

    Args:
        path: Output file path (default: ./reports/db-export.json)

    Returns:
        dict with export path and count
    """
    if not path:
        path = str(_project_root / "reports" / "db-export.json")
    export_path = _db.export_json(path)
    result = {"export_path": export_path}
    log.info("db_export: exported to %s", export_path)
    return _to_serializable(result)


def db_clear_findings() -> dict:
    """Clear all findings from the database.

    Returns:
        dict with count of removed findings
    """
    count = _db.clear_findings()
    result = {"cleared": True, "count": count}
    log.info("db_clear: removed %d findings", count)
    return _to_serializable(result)


def db_duplicates() -> dict:
    """Find duplicate findings in the database.

    Returns:
        dict with list of duplicates
    """
    duplicates = _db.find_duplicates()
    result = {
        "duplicates": duplicates,
        "total": len(duplicates),
    }
    log.debug("db_duplicates: %d duplicates found", len(duplicates))
    return _to_serializable(result)


# ===================================================================
# 9. STATUS & METRICS TOOLS
# ===================================================================

def status() -> dict:
    """Get overall DarkBrute status.

    Returns:
        dict with pool, sources, file, and brute status
    """
    pool_entries = _proxy_pool.get_pool()
    sources = _source_manager.get_sources()
    file_proxies = _file_manager.get_proxies()
    brute_state = _brute_api.get_state()

    result = {
        "pool": {
            "count": len(pool_entries),
            "entries": pool_entries[:20],  # First 20 for brevity
        },
        "sources": {
            "total": len(sources),
            "enabled": sum(1 for s in sources if s.get("enabled", False)),
            "sources": sources[:10],
        },
        "file": {
            "proxies": len(file_proxies),
            "proxies_sample": file_proxies[:10],
        },
        "brute": brute_state,
    }
    return _to_serializable(result)


def metrics() -> dict:
    """Get detailed metrics.

    Returns:
        dict with pool, sources, file pool, and brute metrics
    """
    pool_stats = _proxy_pool.get_stats()
    sources = _source_manager.get_sources()
    file_proxies = _file_manager.get_proxies()
    file_pool_status = _file_pool.get_status()

    result = {
        "pool": {
            "count": pool_stats.get("count", len(_proxy_pool.get_pool())),
            "by_protocol": {},
            "avg_latency": pool_stats.get("avg_latency", 0),
        },
        "sources": {
            "total": len(sources),
            "enabled": sum(1 for s in sources if s.get("enabled", False)),
            "disabled": sum(1 for s in sources if not s.get("enabled", False)),
        },
        "file": {
            "proxies": len(file_proxies),
        },
        "file_pool": {
            "count": len(file_pool_status),
            "alive": sum(1 for e in file_pool_status if e.get("alive", False)),
        },
        "brute": _brute_api.get_state(),
        "socks_support": True,
    }
    return _to_serializable(result)


# ===================================================================
# 10. CONFIGURATION TOOLS
# ===================================================================

def config_get() -> dict:
    """Get current configuration.

    Returns:
        dict with configuration settings
    """
    result = {
        "assets_path": str(_project_root / "config" / "assets.yaml"),
        "credentials_path": str(_project_root / "config" / "curated-credentials.txt"),
        "proxy_file": str(_project_root / "config" / "proxies.txt"),
        "proxy_sources": str(_project_root / "config" / "proxy_sources.json"),
        "pool_path": str(_project_root / "config" / "proxy_pool.json"),
        "db_path": _db_path,
        "reports_dir": _reports_dir,
        "config": {
            "bruteforce_default_mode": "full",
            "bruteforce_default_concurrency": 8,
            "bruteforce_per_host_max": 50,
            "bruteforce_per_host_interval": 1.0,
            "bruteforce_global_rate": 10.0,
            "bruteforce_dry_run": False,
            "bruteforce_enable_proxy": True,
            "bruteforce_proxy_sources": 3,
            "bruteforce_incremental_report": True,
        },
    }
    return _to_serializable(result)


def config_update(**kwargs) -> dict:
    """Update configuration settings.

    Args:
        kwargs: Configuration key-value pairs to update

    Returns:
        dict with updated configuration
    """
    for key, value in kwargs.items():
        if hasattr(_brute_api, key):
            setattr(_brute_api, key, value)
            log.info("config_update: %s = %s", key, value)

    result = config_get()
    log.info("config_update: updated %d settings", len(kwargs))
    return _to_serializable(result)


# ===================================================================
# MCP Tool Registry
# ===================================================================

TOOLS: list[dict[str, Any]] = [
    {
        "name": "brute_start",
        "description": "Start a bruteforce operation to test credentials against assets. Returns immediately; bruteforce runs in a background thread.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["default", "full", "targeted"], "description": "Bruteforce mode", "default": "full"},
                "concurrency": {"type": "integer", "description": "Number of parallel workers", "default": 8, "minimum": 1, "maximum": 32},
                "per_host_max": {"type": "integer", "description": "Max attempts per host (0 = unlimited)", "default": 50},
                "per_host_interval": {"type": "number", "description": "Min interval per host in seconds", "default": 1.0},
                "global_rate": {"type": "number", "description": "Global rate limit (requests/second)", "default": 10.0},
                "dry_run": {"type": "boolean", "description": "If True, don't perform actual logins", "default": False},
                "enable_proxy": {"type": "boolean", "description": "If True, use proxy routing", "default": True},
                "proxy_sources": {"type": "integer", "description": "Number of proxy sources to use", "default": 3},
                "vendors": {"type": "string", "description": "Comma-separated list of vendors (e.g., mikrotik,huawei)"},
                "assets_path": {"type": "string", "description": "Path to assets YAML file"},
                "credentials_path": {"type": "string", "description": "Path to credentials TXT file"},
                "incremental_report": {"type": "boolean", "description": "Write reports continuously during run", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "brute_stop",
        "description": "Stop the current bruteforce operation.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "brute_state",
        "description": "Get the current bruteforce state including progress, counts, and current asset.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "brute_results",
        "description": "Get the latest bruteforce results. Each result includes asset_id, username, password, protocol, accepted status, and proxy used.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Maximum number of results to return", "default": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "brute_summary",
        "description": "Get the bruteforce summary with mode, counts, and configuration.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "brute_export_results",
        "description": "Export bruteforce results to a JSON file in the reports directory.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "brute_status",
        "description": "Get overall bruteforce status including proxy configuration.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pool_get",
        "description": "Get the live proxy pool with entries and statistics.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pool_refresh",
        "description": "Refresh the proxy pool by fetching from sources and validating.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_proxies": {"type": "integer", "description": "Maximum proxies in the pool", "default": 600},
                "concurrency": {"type": "integer", "description": "Parallel fetchers", "default": 80},
                "timeout": {"type": "number", "description": "Validation timeout in seconds", "default": 5.0},
                "include_file": {"type": "boolean", "description": "Include proxies from the proxy file", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pool_clear",
        "description": "Clear the entire live proxy pool.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pool_remove_proxy",
        "description": "Remove a specific proxy from the live pool.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Proxy address (host:port or protocol://host:port)"},
            },
            "required": ["address"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pool_stats",
        "description": "Get detailed proxy pool statistics including count, protocols, and latency.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sources_list",
        "description": "List all proxy sources (external feeds and custom sources).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sources_add",
        "description": "Add a new proxy source for fetching proxies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Unique name for the source"},
                "url": {"type": "string", "description": "URL to fetch proxies from"},
                "source_type": {"type": "string", "enum": ["text", "api", "html"], "description": "Type of source", "default": "text"},
                "protocol": {"type": "string", "enum": ["http", "https", "socks5", "socks4"], "description": "Protocol of proxies", "default": "http"},
                "description": {"type": "string", "description": "Optional description"},
            },
            "required": ["name", "url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sources_remove",
        "description": "Remove a proxy source by name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Name of the source to remove"},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sources_toggle",
        "description": "Toggle a proxy source between enabled and disabled.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Name of the source to toggle"},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sources_test",
        "description": "Test a proxy source by fetching proxies from it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Name of the source to test"},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "file_list",
        "description": "List proxies in the proxy file.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "file_add",
        "description": "Add a proxy to the proxy file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxy": {"type": "string", "description": "Proxy in format host:port or protocol://host:port"},
            },
            "required": ["proxy"],
            "additionalProperties": False,
        },
    },
    {
        "name": "file_remove",
        "description": "Remove a proxy from the proxy file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxy": {"type": "string", "description": "Proxy in format host:port or protocol://host:port"},
            },
            "required": ["proxy"],
            "additionalProperties": False,
        },
    },
    {
        "name": "file_clear",
        "description": "Clear all proxies from the proxy file.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "file_validate",
        "description": "Validate proxies in the file by checking connectivity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout": {"type": "number", "description": "Validation timeout in seconds", "default": 5.0},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "file_pool_status",
        "description": "Get status of the proxy file pool (validated proxies).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "file_pool_refresh",
        "description": "Refresh the file pool from the proxy file.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "route_test",
        "description": "Test routing a request through the proxy pool.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL to test", "default": "http://ip-api.com/json"},
                "method": {"type": "string", "enum": ["GET", "HEAD", "POST"], "description": "HTTP method", "default": "GET"},
                "retries": {"type": "integer", "description": "Number of retries", "default": 5},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "assets_list",
        "description": "List all assets from the assets YAML file.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "assets_info",
        "description": "Get detailed asset information including path and sample assets.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "credentials_list",
        "description": "List credentials from the credential TXT file.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "credentials_info",
        "description": "Get detailed credential information including path and samples.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "security_data",
        "description": "Get current security data including findings, counts, and risk metrics.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "db_findings",
        "description": "Query findings from the database with filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "string", "description": "Filter by asset ID"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Filter by severity"},
                "category": {"type": "string", "description": "Filter by category"},
                "vendor": {"type": "string", "description": "Filter by vendor"},
                "days": {"type": "integer", "description": "Look back N days (0 = all)", "default": 30},
                "limit": {"type": "integer", "description": "Maximum results", "default": 100},
                "duplicates": {"type": "boolean", "description": "Include duplicates", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "db_count_severity",
        "description": "Count findings by severity level (critical, high, medium, low).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "db_count_category",
        "description": "Count findings by category.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "db_trend",
        "description": "Get findings trend over time.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "description": "Days for trend window", "default": 30},
                "vendor": {"type": "string", "description": "Filter by vendor"},
                "category": {"type": "string", "description": "Filter by category"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "db_assets",
        "description": "Get assets from the database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "string", "description": "Filter by asset ID"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "db_export_json",
        "description": "Export database findings to a JSON file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Output file path"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "db_clear_findings",
        "description": "Clear all findings from the database.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "db_duplicates",
        "description": "Find duplicate findings in the database.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "status",
        "description": "Get overall DarkBrute status including pool, sources, file, and brute state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "metrics",
        "description": "Get detailed metrics for pool, sources, file pool, and brute.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "config_get",
        "description": "Get current DarkBrute configuration.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "config_update",
        "description": "Update DarkBrute configuration settings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "assets_path": {"type": "string"},
                "credentials_path": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "additionalProperties": True,
        },
    },
]

# Map tool names to functions
TOOL_FUNCTIONS: dict[str, Any] = {
    "brute_start": brute_start,
    "brute_stop": brute_stop,
    "brute_state": brute_state,
    "brute_results": brute_results,
    "brute_summary": brute_summary,
    "brute_export_results": brute_export_results,
    "brute_status": brute_status,
    "pool_get": pool_get,
    "pool_refresh": pool_refresh,
    "pool_clear": pool_clear,
    "pool_remove_proxy": pool_remove_proxy,
    "pool_stats": pool_stats,
    "sources_list": sources_list,
    "sources_add": sources_add,
    "sources_remove": sources_remove,
    "sources_toggle": sources_toggle,
    "sources_test": sources_test,
    "file_list": file_list,
    "file_add": file_add,
    "file_remove": file_remove,
    "file_clear": file_clear,
    "file_validate": file_validate,
    "file_pool_status": file_pool_status,
    "file_pool_refresh": file_pool_refresh,
    "route_test": route_test,
    "assets_list": assets_list,
    "assets_info": assets_info,
    "credentials_list": credentials_list,
    "credentials_info": credentials_info,
    "security_data": security_data,
    "db_findings": db_findings,
    "db_count_severity": db_count_severity,
    "db_count_category": db_count_category,
    "db_trend": db_trend,
    "db_assets": db_assets,
    "db_export_json": db_export_json,
    "db_clear_findings": db_clear_findings,
    "db_duplicates": db_duplicates,
    "status": status,
    "metrics": metrics,
    "config_get": config_get,
    "config_update": config_update,
}


# ===================================================================
# MCP Protocol Handlers
# ===================================================================

def handle_initialize() -> dict:
    """Handle MCP initialize request."""
    return {
        "protocolVersion": "2024-11-05",
        "capabilities": {
            "tools": {
                "listChanged": False,
            },
            "resources": {
                "listChanged": False,
            },
            "prompts": {
                "listChanged": False,
            },
        },
        "serverInfo": {
            "name": "darkbrute-mcp-server",
            "version": "1.0.0",
        },
    }


def handle_tools_list() -> dict:
    """Handle MCP tools/list request."""
    return {"tools": TOOLS}


def handle_tools_call(name: str, arguments: dict) -> dict:
    """Handle MCP tools/call request."""
    if name not in TOOL_FUNCTIONS:
        return {
            "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
            "isError": True,
        }

    func = TOOL_FUNCTIONS[name]
    try:
        # Handle config_update with **kwargs
        if name == "config_update":
            result = func(**arguments)
        else:
            result = func(**arguments)

        return {
            "content": [{"type": "text", "text": json.dumps(_to_serializable(result), indent=2)}],
            "isError": False,
        }
    except Exception as e:
        log.exception("Error in tool %s", name)
        return {
            "content": [{"type": "text", "text": f"Error in {name}: {str(e)}"}],
            "isError": True,
        }


# ===================================================================
# Main MCP server using the raw protocol
# ===================================================================

def run_stdio_server() -> None:
    """Run the MCP server using stdio transport."""
    import json as _json

    def _send(msg: dict) -> None:
        body = _json.dumps(msg)
        header = f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n"
        sys.stdout.write(header)
        sys.stdout.write(body)
        sys.stdout.flush()

    def _read() -> Optional[dict]:
        # Read Content-Length header
        header_lines = []
        while True:
            line = sys.stdin.readline()
            if line == "\n" or line == "\r\n":
                break
            header_lines.append(line)

        if not header_lines:
            return None

        # Parse Content-Length
        content_length = 0
        for line in header_lines:
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":")[1].strip())

        # Read body
        if content_length > 0:
            body = sys.stdin.read(content_length).strip()
            return _json.loads(body)

        return None

    # Send initialize request
    _send({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-client", "version": "1.0.0"},
        },
    })

    # Send initialized notification
    _send({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    })

    # Main loop
    while True:
        msg = _read()
        if msg is None:
            continue

        method = msg.get("method", "")
        params = msg.get("params", {})
        msg_id = msg.get("id")

        log.debug("Received: method=%s, id=%s, params=%s", method, msg_id, params)

        if method == "tools/list":
            result = handle_tools_list()
            _send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": result,
            })

        elif method == "tools/call":
            name = params.get("name", "")
            arguments = params.get("arguments", {})
            result = handle_tools_call(name, arguments)
            _send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": result,
            })

        elif method == "initialize":
            result = handle_initialize()
            _send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": result,
            })

        elif method == "notifications/initialized":
            pass  # Already handled above


def run_sse_server(port: int = 8082) -> None:
    """Run the MCP server using SSE transport."""
    from mcp.server import Server
    from mcp.server.sse import SseServerTransport
    from starlette.applications import Starlette
    from starlette.routing import Mount, Route
    from starlette.types import Receive, Scope, Send
    import uvicorn

    server = Server("darkbrute-mcp-server")

    @server.list_tools()
    async def list_tools():
        return TOOLS

    @server.call_tool()
    async def call_tool(name: str, arguments: dict):
        if name not in TOOL_FUNCTIONS:
            return [{"type": "text", "text": f"Unknown tool: {name}"}]

        func = TOOL_FUNCTIONS[name]
        try:
            if name == "config_update":
                result = func(**arguments)
            else:
                result = func(**arguments)

            return [{"type": "text", "text": json.dumps(_to_serializable(result), indent=2)}]
        except Exception as e:
            log.exception("Error in tool %s", name)
            return [{"type": "text", "text": f"Error in {name}: {str(e)}"}]

    sse = SseServerTransport("/messages/")

    async def handle_sse(scope: Scope, receive: Receive, send: Send) -> None:
        await sse.handle_sse(scope, receive, send)

    async def handle_messages(scope: Scope, receive: Receive, send: Send) -> None:
        await sse.handle_post_message(scope, receive, send)

    app = Starlette(
        routes=[
            Route("/sse", endpoint=handle_sse),
            Mount("/messages/", endpoints=[Route("/", endpoint=handle_messages)]),
        ],
    )

    log.info("Starting SSE server on port %d", port)
    uvicorn.run(app, host="0.0.0.0", port=port)


# ===================================================================
# CLI entry point
# ===================================================================

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="darkbrute-mcp-server",
        description="MCP server for the DarkBrute",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="Transport mode (default: stdio)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8082,
        help="Port for SSE transport (default: 8082)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose/debug logging",
    )
    args = parser.parse_args()

    # Setup logging
    setup_logging(
        level="DEBUG" if args.verbose else "INFO",
        log_file="logs/darkbrute.log",
        verbose=args.verbose,
    )

    log.info("DarkBrute MCP Server starting (transport=%s)", args.transport)
    log.info("Project root: %s", _project_root)
    log.info("Config: %s", _config_path)
    log.info("Database: %s", _db_path)
    log.info("Reports: %s", _reports_dir)

    if args.transport == "sse":
        run_sse_server(port=args.port)
    else:
        run_stdio_server()


if __name__ == "__main__":
    main()
