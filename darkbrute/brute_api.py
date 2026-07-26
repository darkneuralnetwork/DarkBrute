"""Bruteforce API for the GUI.

Provides bruteforce operations via the HTTP API:
- Start/stop bruteforce
- Real-time progress tracking
- Results collection
- Configuration options
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .bruteforcer import (
    BruteConfig,
    BruteManager,
    BruteRunner,
    BruteResult,
    Credential,
    load_credential_list,
    load_inventory_auto,
)
from .audit import AuditLog
from .management import ManagementCredentialStore
from .models import Asset, Finding, RunResult

log = logging.getLogger("darkbrute.brute_api")


@dataclass
class BruteState:
    """Tracks the current bruteforce operation state."""

    running: bool = False
    started_at: float = 0.0
    finished_at: float = 0.0
    total_attempts: int = 0
    total_assets: int = 0
    total_credentials: int = 0
    accepted: int = 0
    rejected: int = 0
    current_asset: str = ""
    current_credential: str = ""
    progress_percent: float = 0.0
    error: Optional[str] = None
    results: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        return self.running and self.thread is not None and self.thread.is_alive()

    def to_dict(self) -> dict:
        return {
            "running": self.is_running,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_attempts": self.total_attempts,
            "total_assets": self.total_assets,
            "total_credentials": self.total_credentials,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "current_asset": self.current_asset,
            "current_credential": self.current_credential,
            "progress_percent": self.progress_percent,
            "error": self.error,
            "results_count": len(self.results),
            "summary": self.summary,
        }


class BruteAPI:
    """Manages bruteforce operations for the GUI.

    This class provides the bridge between the GUI and the bruteforcer,
    allowing users to start/stop bruteforce operations and track progress
    in real-time.
    """

    def __init__(
        self,
        assets_path: str = "config/assets.yaml",
        credentials_path: str = "config/curated-credentials.txt",
        report_out_dir: str = "./reports",
        db_path: str = "darkbrute-data.db",
        proxy_pool: object = None,
        proxy_router: object = None,
    ) -> None:
        self.assets_path = assets_path
        self.credentials_path = credentials_path
        self.report_out_dir = report_out_dir
        self.db_path = db_path
        # Live proxy pool/router (duck-typed from darkbrute.proxy_pool). When
        # present, brute attempts rotate a fresh proxy per credential and
        # the GUI can render the request path per attempt.
        self.proxy_pool = proxy_pool
        self.proxy_router = proxy_router

        self.state = BruteState()
        self._lock = threading.Lock()
        self._runner: Optional[BruteRunner] = None

    def _build_proxy_engine(self) -> object:
        """Wrap the GUI's live pool/router into the duck-typed proxy_engine
        that BruteRunner/RateController expect (.pool / .router)."""
        if self.proxy_pool is None:
            return None
        from types import SimpleNamespace

        def _get_proxies_dict() -> Optional[dict]:
            entry = self.proxy_pool.get_proxy()
            return entry.to_requests_proxies() if entry is not None else None

        return SimpleNamespace(
            pool=self.proxy_pool,
            router=self.proxy_router,
            get_proxies_dict=_get_proxies_dict,
        )

    def _on_progress(self, data: dict) -> None:
        """Real-time progress callback (called from the worker thread).

        Updates the shared state under the lock so the HTTP poller can read
        live progress while the run is in flight.
        """
        with self._lock:
            self.state.total_attempts = data.get("completed", 0)
            self.state.accepted = data.get("accepted", 0)
            self.state.rejected = data.get("rejected", 0)
            self.state.progress_percent = data.get("percent", 0.0)
            self.state.current_asset = data.get("current_asset", "")
            self.state.current_credential = data.get("current_credential", "")

    def get_state(self) -> dict:
        """Get the current bruteforce state."""
        return self.state.to_dict()

    def get_results(self, limit: int = 100) -> dict:
        """Get the latest bruteforce results."""
        results = self.state.results[-limit:]
        return {
            "total": len(self.state.results),
            "results": results,
        }

    def get_summary(self) -> dict:
        """Get the bruteforce summary."""
        return self.state.summary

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
        """Start a bruteforce operation.

        Args:
            mode: Bruteforce mode (default, full, targeted)
            credentials_path: Path to credential list file
            assets_path: Path to assets inventory file
            concurrency: Maximum concurrency
            per_host_max: Max attempts per host
            per_host_interval: Min interval per host (seconds)
            global_rate: Global rate limit (requests/second)
            dry_run: If True, don't perform actual logins
            enable_proxy: If True, use proxy routing
            proxy_sources: Number of proxy sources to use
            vendors: Comma-separated list of vendors to test
            incremental_report: If True, write reports continuously during run

        Returns:
            dict: Operation result with status
        """
        with self._lock:
            if self.state.is_running:
                return {"started": False, "message": "Bruteforce already running"}

            # Update state
            self.state.running = True
            self.state.started_at = time.time()
            self.state.finished_at = 0.0
            self.state.total_attempts = 0
            self.state.accepted = 0
            self.state.rejected = 0
            self.state.current_asset = ""
            self.state.current_credential = ""
            self.state.progress_percent = 0.0
            self.state.error = None
            self.state.results = []
            self.state.summary = {}

            # Start worker thread
            worker = threading.Thread(
                target=self._run_brute_worker,
                kwargs={
                    "mode": mode,
                    "credentials_path": credentials_path,
                    "assets_path": assets_path,
                    "concurrency": concurrency,
                    "per_host_max": per_host_max,
                    "per_host_interval": per_host_interval,
                    "global_rate": global_rate,
                    "dry_run": dry_run,
                    "enable_proxy": enable_proxy,
                    "proxy_sources": proxy_sources,
                    "vendors": vendors,
                    "incremental_report": incremental_report,
                },
                daemon=True,
            )
            self.state.thread = worker
            worker.start()

        return {"started": True, "message": "Bruteforce started"}

    def stop_brute(self) -> dict:
        """Stop the current bruteforce operation."""
        with self._lock:
            if self.state.is_running:
                self.state.running = False
                if self._runner:
                    # Note: BruteRunner doesn't have a direct stop method,
                    # but we can set a flag or just let it finish
                    pass
                return {"stopped": True, "message": "Bruteforce stopping..."}
            return {"stopped": False, "message": "Bruteforce not running"}

    def _run_brute_worker(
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
    ) -> None:
        """Worker function for running bruteforce in a thread."""
        try:
            # Load assets and credentials
            assets = load_inventory_auto(assets_path or self.assets_path)
            credentials = load_credential_list(
                credentials_path or self.credentials_path
            )

            if vendors:
                # Filter assets by vendor
                vendor_list = [v.strip() for v in vendors.split(",")]
                assets = [a for a in assets if a.vendor in vendor_list]

            if not assets:
                # Nothing to test — surface a clear error instead of silently
                # running a 0-asset no-op (which previously logged
                # "6 credentials × 0 assets" and looked like success).
                msg = f"No assets to test (loaded 0 from {assets_path or self.assets_path}"
                if vendors:
                    msg += f" after vendor filter {vendors!r}"
                msg += "). Check the Assets Path and Vendors fields in the config."
                with self._lock:
                    self.state.error = msg
                    self.state.finished_at = time.time()
                    self.state.progress_percent = 0.0
                log.error(msg)
                return

            # Create manager
            proxy_engine = self._build_proxy_engine() if enable_proxy else None
            manager = BruteManager(
                asset_list=assets,
                credential_list=credentials,
                config=BruteConfig(
                    mode=mode,
                    max_concurrency=concurrency,
                    per_host_max_attempts=per_host_max,
                    per_host_min_interval=per_host_interval,
                    global_per_second=global_rate,
                    dry_run=dry_run,
                    report_out_dir=self.report_out_dir,
                    db_path=self.db_path,
                    enable_proxy=enable_proxy,
                    proxy_sources=proxy_sources,
                    proxy_engine=proxy_engine,
                    progress_callback=self._on_progress,
                ),
            )

            # Seed totals for the live metrics row.
            with self._lock:
                self.state.total_assets = len(assets)
                self.state.total_credentials = len(credentials)

            # Run bruteforce
            result = manager.run()
            self._runner = manager
            runner = manager.runner

            # Per-attempt results (every credential tried, not just accepted).
            # RunResult only carries accepted findings; the full per-attempt
            # list (with accepted/protocol/detail) lives on the runner and is
            # what the GUI results table expects.
            all_results = runner.get_results() if runner else []
            findings_count = len(result.findings)
            total_attempts = len(all_results)

            # Update state with results
            with self._lock:
                self.state.finished_at = time.time()
                self.state.total_attempts = total_attempts
                self.state.accepted = findings_count
                self.state.rejected = total_attempts - findings_count
                self.state.progress_percent = 100.0
                self.state.summary = {
                    "mode": result.mode,
                    "total_credentials": len(credentials),
                    "total_assets": len(assets),
                    "total_attempts": total_attempts,
                    "accepted": findings_count,
                    "rejected": total_attempts - findings_count,
                    "dry_run": dry_run,
                    "enable_proxy": enable_proxy,
                }

                # Per-attempt results for the GUI/API. BruteResult.to_dict()
                # yields the schema the frontend renders (asset_id, protocol,
                # accepted, detail, ...).
                self.state.results = [r.to_dict() for r in all_results]

            # Export the full per-attempt results to disk.
            export_path = self._export_results(all_results)
            with self._lock:
                self.state.summary["export_path"] = export_path

        except Exception as e:
            with self._lock:
                self.state.error = str(e)
                self.state.finished_at = time.time()
                self.state.progress_percent = 0.0

    def _export_results(self, results: Optional[list] = None) -> str:
        """Export bruteforce results to JSON.

        ``results`` is a list of BruteResult objects (as exposed by
        BruteRunner.get_results()). We pass them straight through rather than
        round-tripping through dicts.
        """
        from .bruteforcer import export_brute_results

        results = results if results is not None else []
        export_path = export_brute_results(
            results, output_path=f"{self.report_out_dir}/brute-results.json"
        )
        return export_path

    def get_proxy_info(self) -> dict:
        """Get information about the current proxy setup."""
        return {
            "enable_proxy": True,
            "proxy_pool_count": 0,  # Will be populated when proxy engine is available
            "proxy_status": "available",
        }

    def get_asset_info(self) -> dict:
        """Get information about the current asset configuration."""
        try:
            assets = load_inventory_auto(self.assets_path)
            return {
                "assets_path": self.assets_path,
                "total_assets": len(assets),
                "assets": [
                    {
                        "id": a.id,
                        "host": a.host,
                        "vendor": a.vendor,
                        "protocol": a.protocol,
                        "port": a.port,
                    }
                    for a in assets
                ],
            }
        except Exception as e:
            return {
                "assets_path": self.assets_path,
                "total_assets": 0,
                "assets": [],
                "error": str(e),
            }

    def get_credential_info(self) -> dict:
        """Get information about the current credential configuration."""
        try:
            credentials = load_credential_list(self.credentials_path)
            # Convert Credential objects to dicts for JSON serialization
            cred_dicts = []
            for cred in credentials[:10]:  # First 10
                cred_dicts.append({
                    "username": cred.username,
                    "password": cred.password,
                    "index": cred.index,
                })
            return {
                "credentials_path": self.credentials_path,
                "total_credentials": len(credentials),
                "credentials": cred_dicts,
            }
        except Exception as e:
            return {
                "credentials_path": self.credentials_path,
                "total_credentials": 0,
                "credentials": [],
                "error": str(e),
            }
