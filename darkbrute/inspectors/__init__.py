"""Inspector subsystem: static, no-login security analysis.

The ConfigInspector is the PRIMARY, recommended mode. It fetches device
configuration (via adapters, preferring exported snapshots) and applies
vendor-profile rules to detect weak/default credentials and hardening gaps
without performing any login attempts.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Optional

from ..audit import AuditLog
from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Finding, RunResult, Severity, utcnow
from ..protocols import get_adapter
from ..vuln_feed import VulnerabilityFeed, extract_version
from ..vendors import get_profile

log = logging.getLogger("darkbrute.inspectors")


class Inspector(ABC):
    @abstractmethod
    async def inspect(self, asset: Asset) -> list[Finding]: ...


class ConfigInspector(Inspector):
    """Static config inspection — no login attempts."""

    def __init__(
        self,
        audit: AuditLog,
        mgmt_store: Optional[ManagementCredentialStore] = None,
        vuln_feed: Optional[VulnerabilityFeed] = None,
    ) -> None:
        self.audit = audit
        self.mgmt_store = mgmt_store
        self.vuln_feed = vuln_feed or VulnerabilityFeed()

    async def inspect(self, asset: Asset) -> list[Finding]:
        self.audit.record(action="inspect_start", target=asset.id, detail=asset.host)
        adapter = get_adapter(asset.protocol, self.mgmt_store)
        snapshot = await adapter.fetch_config(asset)
        if snapshot.fetch_error:
            self.audit.record(
                action="inspect_error", target=asset.id, detail=snapshot.fetch_error
            )
            log.warning("%s: %s", asset.id, snapshot.fetch_error)
            return [Finding(
                asset_id=asset.id,
                title="Could not obtain device configuration",
                severity=Severity.LOW,
                category="data_gap",
                evidence=snapshot.fetch_error,
                remediation="Configure a snapshot_file or live management API access for this asset.",
            )]

        profile = get_profile(asset.vendor)
        findings = profile.inspect(snapshot)

        # Firmware/version vulnerability feed (additional findings).
        if not self.vuln_feed.empty:
            version = extract_version(snapshot, asset.vendor)
            if version:
                vuln_findings = self.vuln_feed.findings_for(asset.id, asset.vendor, version)
                findings.extend(vuln_findings)
                if vuln_findings:
                    self.audit.record(
                        action="vuln_match", target=asset.id,
                        detail=f"firmware {version}: {len(vuln_findings)} match(es)",
                    )

        self.audit.record(
            action="inspect_done", target=asset.id,
            detail=f"{len(findings)} findings",
        )
        return findings


async def run_inspection(
    assets: list[Asset],
    inspector: ConfigInspector,
    scheduler,
    rate,
    checkpoint=None,
) -> RunResult:
    """Run static inspection over all assets via the bounded scheduler.

    If a Checkpoint is provided, already-completed assets are skipped and
    each completed asset is recorded so the run can resume after interruption.
    """
    import asyncio

    result = RunResult(started_at=utcnow(), mode="config_inspection")
    lock = asyncio.Lock()
    findings_box: list[Finding] = []
    skipped = 0

    async def task_for(asset: Asset) -> None:
        if checkpoint is not None and checkpoint.is_done(asset.id):
            nonlocal skipped
            skipped += 1
            return
        await rate.acquire(asset.host)
        fs = await inspector.inspect(asset)
        async with lock:
            findings_box.extend(fs)
            result.assets_processed += 1
        if checkpoint is not None:
            checkpoint.mark_done(asset.id)

    await scheduler.map([(a.id, a.host, lambda a=a: task_for(a)) for a in assets])
    for f in findings_box:
        result.add(f)
    result.assets_failed = scheduler.stats.failed
    result.finished_at = utcnow()
    result.notes.append(
        "Static config inspection performed; no login attempts were made."
    )
    if checkpoint is not None and skipped:
        result.notes.append(
            f"Resumed run: skipped {skipped} already-completed asset(s)."
        )
    return result
