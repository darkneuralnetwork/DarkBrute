import asyncio
from pathlib import Path

import pytest

from darkbrute.audit import AuditLog
from darkbrute.config import PlatformConfig, load_platform_config
from darkbrute.inspectors import ConfigInspector, run_inspection
from darkbrute.models import Asset, Severity
from darkbrute.ratelimit import RateController
from darkbrute.scheduler import Scheduler
from darkbrute.vendors import get_profile
from darkbrute.models import ConfigSnapshot


def test_mikrotik_default_empty_password_detected(tmp_path):
    snap = ConfigSnapshot(
        asset_id="mk1", source="snapshot",
        text='/user set admin password=""\n/ ip service enable telnet',
    )
    findings = get_profile("mikrotik").inspect(snap)
    cats = {f.category for f in findings}
    assert "weak_password" in cats or "default_credential" in cats
    assert any(f.category == "insecure_service" for f in findings)


def test_hikvision_default_credential_detected():
    snap = ConfigSnapshot(
        asset_id="hik1", source="snapshot",
        text='{"users":[{"user":"admin","password":"12345"}], "http": true}',
    )
    findings = get_profile("hikvision").inspect(snap)
    assert any(f.category == "default_credential" and f.severity == Severity.CRITICAL
               for f in findings)


def test_clean_config_few_findings():
    snap = ConfigSnapshot(
        asset_id="clean1", source="snapshot",
        text='/user set admin password="A-Very-Strong-Unique-Passphrase-2026!"\n'
             '/ ip service disable telnet',
    )
    findings = get_profile("mikrotik").inspect(snap)
    # Should NOT flag empty/short password or default creds.
    assert not any(f.category == "weak_password" and f.severity in (Severity.CRITICAL,)
                   for f in findings)
    assert not any(f.category == "default_credential" for f in findings)


@pytest.mark.asyncio
async def test_run_inspection_end_to_end(tmp_path):
    # Snapshot file on disk.
    snap = tmp_path / "mk.rsc"
    snap.write_text('/user set admin password=""\n/ ip service enable telnet\n', encoding="utf-8")
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="snapshot",
                  management={"snapshot_file": str(snap)})
    audit = AuditLog(tmp_path / "audit.log", actor="tester")
    inspector = ConfigInspector(audit)
    config = PlatformConfig()
    rate = RateController(100, 0.0)
    scheduler = Scheduler(config, rate)
    result = await run_inspection([asset], inspector, scheduler, rate)
    assert result.assets_processed == 1
    assert len(result.findings) >= 1
    assert result.mode == "config_inspection"
    # Audit log captured inspect_start / inspect_done.
    events = audit.read_all()
    actions = [e["action"] for e in events]
    assert "inspect_start" in actions
    assert "inspect_done" in actions
