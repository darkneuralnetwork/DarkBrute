import asyncio

import pytest

from darkbrute.audit import AuditLog
from darkbrute.config import PlatformConfig, Scope
from darkbrute.models import Asset, Severity
from darkbrute.ratelimit import RateController
from darkbrute.scheduler import Scheduler
from darkbrute.validators import CredentialValidator, ValidationOptions, load_credential_list, run_validation


def _scope():
    return Scope(name="t", owner="tester", authorization="I am authorized",
                 allowlist=["10.0.0.0/8"])


def test_load_credential_list_parses_and_ignores_comments(tmp_path):
    f = tmp_path / "creds.txt"
    f.write_text("# comment\nadmin:admin\n\nadmin:12345\n", encoding="utf-8")
    creds = load_credential_list(str(f))
    assert len(creds) == 2
    assert creds[0].username == "admin" and creds[0].password == "admin"
    assert creds[1].password == "12345"


def test_load_credential_list_empty_raises(tmp_path):
    f = tmp_path / "creds.txt"
    f.write_text("# only a comment\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_credential_list(str(f))


@pytest.mark.asyncio
async def test_dry_run_logs_no_live_attempts(tmp_path):
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="snapshot")
    audit = AuditLog(tmp_path / "audit.log", actor="tester")
    opts = ValidationOptions(
        enable=True, i_am_authorized=True, scope=_scope(),
        max_attempts_per_host=3, min_interval_seconds=0,
        dry_run=True, outside_maintenance_window=True,
    )
    config = PlatformConfig()
    v = CredentialValidator(config, opts, audit)
    creds = load_credential_list(_write_creds(tmp_path))
    findings = await v.validate(asset, creds)
    # Dry run => no confirmed-weak findings.
    assert not any(f.category == "weak_credential_confirmed" for f in findings)
    events = audit.read_all()
    results = [e.get("detail", "") for e in events if e["action"] == "credential_attempt"]
    assert any("dry_run" in r for r in results)


@pytest.mark.asyncio
async def test_per_host_cap_truncates(tmp_path):
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="snapshot")
    audit = AuditLog(tmp_path / "audit.log", actor="tester")
    opts = ValidationOptions(
        enable=True, i_am_authorized=True, scope=_scope(),
        max_attempts_per_host=2, min_interval_seconds=0,
        dry_run=True, outside_maintenance_window=True,
    )
    v = CredentialValidator(PlatformConfig(), opts, audit)
    creds = load_credential_list(_write_creds(tmp_path, n=5))
    await v.validate(asset, creds)
    events = audit.read_all()
    attempts = [e for e in events if e["action"] == "credential_attempt" and "dry_run" in e.get("detail", "")]
    assert len(attempts) == 2  # capped
    assert any(e["action"] == "cv_capped" for e in events)


@pytest.mark.asyncio
async def test_run_validation_dry_run_end_to_end(tmp_path):
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="snapshot")
    audit = AuditLog(tmp_path / "audit.log", actor="tester")
    opts = ValidationOptions(
        enable=True, i_am_authorized=True, scope=_scope(),
        max_attempts_per_host=3, min_interval_seconds=0,
        dry_run=True, outside_maintenance_window=True,
    )
    config = PlatformConfig()
    v = CredentialValidator(config, opts, audit)
    rate = RateController(100, 0.0)
    scheduler = Scheduler(config, rate)
    creds = load_credential_list(_write_creds(tmp_path))
    result = await run_validation([asset], creds, v, scheduler, rate)
    assert result.assets_processed == 1
    assert result.mode == "credential_validation"
    # No password values in audit log.
    for e in audit.read_all():
        for v_ in e.values():
            assert "password" not in str(v_).lower() or "user=" not in str(v_)


def _write_creds(tmp_path, n=3):
    f = tmp_path / "creds.txt"
    pairs = [("admin", "admin"), ("admin", "12345"), ("admin", "password"),
             ("root", "root"), ("admin", "admin12345")]
    f.write_text("\n".join(f"{u}:{p}" for u, p in pairs[:n]) + "\n", encoding="utf-8")
    return str(f)
