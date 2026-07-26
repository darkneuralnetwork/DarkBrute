"""Tests for the scheduled-scan runner.

Covers the pure scheduling math (next_fire_time, next_window_start,
apply_maintenance_window, plan), schedule loading/validation, job execution
(reusing the CLI/API safeguards), and the injectable runner loop.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from darkbrute.authorization import AuthorizationError
from darkbrute.config import PlatformConfig, Scope
from darkbrute.rbac import RBACError
from darkbrute.scheduled import (
    Cadence,
    Job,
    Schedule,
    ScheduleError,
    ScheduledRunner,
    apply_maintenance_window,
    execute_job,
    load_schedule,
    next_fire_time,
    next_window_start,
    plan,
)

REPO = Path(__file__).resolve().parent.parent
SNAPS = REPO / "snapshots"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SCOPE = Scope(name="sched-test", owner="tester",
              authorization="I am authorized", allowlist=["10.0.0.0/8"])


def _config(tmp_path, mw_enabled=False, mw_start="22:00", mw_end="04:00"):
    return PlatformConfig(
        report_out_dir=str(tmp_path),
        maintenance_window=__import__(
            "darkbrute.config", fromlist=["MaintenanceWindow"]
        ).MaintenanceWindow(enabled=mw_enabled, start=mw_start, end=mw_end),
        rate_limit=__import__(
            "darkbrute.config", fromlist=["RateLimitConfig"]
        ).RateLimitConfig(global_per_second=50, per_host_min_interval_seconds=0),
    )


def _inventory_yaml(tmp_path):
    p = tmp_path / "inv.yaml"
    p.write_text(f"""\
assets:
  - id: mk1
    host: 10.0.0.2
    vendor: mikrotik
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'mikrotik-site-a.rsc'}"
""", encoding="utf-8")
    return str(p)


def _creds_file(tmp_path):
    p = tmp_path / "creds.txt"
    p.write_text("admin:admin\n", encoding="utf-8")
    return str(p)


def _inspection_job(inv):
    return Job(name="insp", command="inspection", inventory=inv,
               cadence=Cadence(daily="02:30"))


def _dt(h, m=0):
    return datetime(2026, 7, 13, h, m)


# ---------------------------------------------------------------------------
# Pure scheduling math
# ---------------------------------------------------------------------------

def test_next_fire_time_daily_future_same_day():
    job = _inspection_job("x")
    assert next_fire_time(job, _dt(1, 0)) == _dt(2, 30)


def test_next_fire_time_daily_past_today_moves_tomorrow():
    job = _inspection_job("x")
    assert next_fire_time(job, _dt(3, 0)) == datetime(2026, 7, 14, 2, 30)


def test_next_fire_time_daily_exact_time_moves_tomorrow():
    # strictly after `after` — at exactly 02:30 the next is tomorrow 02:30.
    job = _inspection_job("x")
    assert next_fire_time(job, _dt(2, 30)) == datetime(2026, 7, 14, 2, 30)


def test_next_fire_time_interval():
    job = Job(name="i", command="inspection", inventory="x",
              cadence=Cadence(interval_minutes=90))
    assert next_fire_time(job, _dt(0, 0)) == _dt(1, 30)


def test_next_window_start_future_today():
    # window opens at 22:00; at 09:00 the next opening is today 22:00.
    assert next_window_start("22:00", _dt(9, 0)) == _dt(22, 0)


def test_next_window_start_past_today_moves_tomorrow():
    # at 23:00 the next opening is tomorrow 22:00.
    assert next_window_start("22:00", _dt(23, 0)) == datetime(2026, 7, 14, 22, 0)


def test_apply_maintenance_window_not_required_passthrough():
    cfg = _config(None, mw_enabled=True)
    t = _dt(9, 0)
    eff, reason = apply_maintenance_window(t, cfg, required=False)
    assert eff == t
    assert "not required" in reason


def test_apply_maintenance_window_disabled_passthrough():
    cfg = _config(None, mw_enabled=False)
    t = _dt(9, 0)
    eff, reason = apply_maintenance_window(t, cfg, required=True)
    assert eff == t
    assert "disabled" in reason


def test_apply_maintenance_window_inside_window_passthrough():
    cfg = _config(None, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    t = _dt(23, 0)  # inside 22:00-04:00
    eff, reason = apply_maintenance_window(t, cfg, required=True)
    assert eff == t
    assert "within" in reason


def test_apply_maintenance_window_outside_defers_to_opening():
    cfg = _config(None, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    t = _dt(9, 0)  # outside
    eff, reason = apply_maintenance_window(t, cfg, required=True)
    assert eff == _dt(22, 0)
    assert "deferred" in reason


# ---------------------------------------------------------------------------
# plan()
# ---------------------------------------------------------------------------

def test_plan_orders_jobs_earliest_first():
    inv = "x"
    sched = Schedule(jobs=[
        Job(name="late", command="inspection", inventory=inv, cadence=Cadence(daily="23:00")),
        Job(name="early", command="inspection", inventory=inv, cadence=Cadence(daily="01:00")),
    ], maintenance_window_required=False)
    cfg = _config(None, mw_enabled=False)
    upcoming = plan(sched, cfg, _dt(0, 0), count=3)
    # 01:00 < 23:00 on the same day.
    assert upcoming[0][0].name == "early"
    assert upcoming[1][0].name == "late"
    assert upcoming[0][1] == _dt(1, 0)
    assert upcoming[1][1] == _dt(23, 0)


def test_plan_defers_out_of_window_jobs():
    inv = "x"
    # Job fires daily at 09:00 (outside a 22:00-04:00 window) → deferred to 22:00.
    sched = Schedule(jobs=[
        Job(name="morning", command="inspection", inventory=inv, cadence=Cadence(daily="09:00")),
    ], maintenance_window_required=True)
    cfg = _config(None, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    upcoming = plan(sched, cfg, _dt(0, 0), count=2)
    assert upcoming[0][1] == _dt(22, 0)
    assert "deferred" in upcoming[0][2]
    # Second occurrence: 22:00 next day (cursor advanced past first).
    assert upcoming[1][1] == datetime(2026, 7, 14, 22, 0)


def test_plan_count_clamped():
    sched = Schedule(jobs=[_inspection_job("x")], maintenance_window_required=False)
    cfg = _config(None, mw_enabled=False)
    upcoming = plan(sched, cfg, _dt(0, 0), count=5)
    assert len(upcoming) == 5


# ---------------------------------------------------------------------------
# load_schedule + validation
# ---------------------------------------------------------------------------

def test_load_schedule_validates(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
maintenance_window_required: true
jobs:
  - name: nightly
    command: inspection
    inventory: config/assets.yaml
    cadence:
      daily: "02:30"
""", encoding="utf-8")
    sched = load_schedule(p)
    assert sched.maintenance_window_required is True
    assert len(sched.jobs) == 1
    assert sched.jobs[0].cadence.daily == "02:30"


def test_load_schedule_missing_file(tmp_path):
    with pytest.raises(ScheduleError, match="not found"):
        load_schedule(tmp_path / "nope.yaml")


def test_load_schedule_duplicate_names(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: dup
    command: inspection
    inventory: x
    cadence: {daily: "01:00"}
  - name: dup
    command: inspection
    inventory: x
    cadence: {daily: "02:00"}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="duplicate"):
        load_schedule(p)


def test_load_schedule_cadence_requires_exactly_one(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: j
    command: inspection
    inventory: x
    cadence: {}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="exactly one"):
        load_schedule(p)


def test_load_schedule_cadence_both_set(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: j
    command: inspection
    inventory: x
    cadence: {daily: "01:00", interval_minutes: 60}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="exactly one"):
        load_schedule(p)


def test_load_schedule_bad_time(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: j
    command: inspection
    inventory: x
    cadence: {daily: "25:00"}
""", encoding="utf-8")
    with pytest.raises(ScheduleError):
        load_schedule(p)


def test_load_schedule_validation_job_requires_flags(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: v
    command: validation
    inventory: x
    credential_list: c.txt
    cadence: {daily: "02:00"}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="enable"):
        load_schedule(p)


def test_load_schedule_validation_job_requires_credential_list(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: v
    command: validation
    inventory: x
    enable: true
    i_am_authorized: true
    cadence: {daily: "02:00"}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="credential_list"):
        load_schedule(p)


def test_load_schedule_bad_command(tmp_path):
    p = tmp_path / "sched.yaml"
    p.write_text("""\
jobs:
  - name: j
    command: exploit
    inventory: x
    cadence: {daily: "02:00"}
""", encoding="utf-8")
    with pytest.raises(ScheduleError, match="command"):
        load_schedule(p)


# ---------------------------------------------------------------------------
# execute_job — reuses CLI/API safeguards + run functions
# ---------------------------------------------------------------------------

def test_execute_job_inspection(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    job = _inspection_job(_inventory_yaml(tmp_path))
    summary = execute_job(job, cfg, SCOPE, role="auditor")
    assert summary["status"] if "status" in summary else True
    assert summary["command"] == "inspection"
    assert summary["mode"] == "config_inspection"
    assert summary["assets_processed"] == 1
    assert summary["findings"] >= 1
    assert len(summary["reports"]) >= 1
    # Report written to disk.
    reports = list(Path(str(tmp_path)).glob("darkbrute-report-*.json"))
    assert len(reports) >= 1


def test_execute_job_inspection_viewer_blocked(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    job = _inspection_job(_inventory_yaml(tmp_path))
    # viewer lacks RUN_INSPECTION.
    with pytest.raises(RBACError):
        execute_job(job, cfg, SCOPE, role="viewer")


def test_execute_job_validation_dry_run(tmp_path):
    cfg = _config(tmp_path, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    job = Job(
        name="v", command="validation", inventory=_inventory_yaml(tmp_path),
        credential_list=_creds_file(tmp_path),
        enable=True, i_am_authorized=True, dry_run=True,
        min_interval_seconds=0, outside_maintenance_window=True,
        cadence=Cadence(daily="22:30"),
    )
    summary = execute_job(job, cfg, SCOPE, role="approver")
    assert summary["command"] == "validation"
    assert summary["mode"] == "credential_validation"
    assert summary["assets_processed"] == 1


def test_execute_job_validation_blocked_by_window(tmp_path):
    cfg = _config(tmp_path, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    job = Job(
        name="v", command="validation", inventory=_inventory_yaml(tmp_path),
        credential_list=_creds_file(tmp_path),
        enable=True, i_am_authorized=True, dry_run=True,
        min_interval_seconds=0, outside_maintenance_window=False,
        cadence=Cadence(daily="22:30"),
    )
    with pytest.raises(AuthorizationError, match="blocked"):
        execute_job(job, cfg, SCOPE, role="approver")


def test_execute_job_validation_auditor_blocked(tmp_path):
    cfg = _config(tmp_path, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    job = Job(
        name="v", command="validation", inventory=_inventory_yaml(tmp_path),
        credential_list=_creds_file(tmp_path),
        enable=True, i_am_authorized=True, dry_run=True,
        min_interval_seconds=0, outside_maintenance_window=True,
        cadence=Cadence(daily="22:30"),
    )
    with pytest.raises(RBACError):
        execute_job(job, cfg, SCOPE, role="auditor")


def test_execute_job_inspection_resumes_from_checkpoint(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    cp = tmp_path / "cp.json"
    # Pre-mark the asset done → inspection should skip it (0 processed).
    cp.write_text('{"completed": ["mk1"]}', encoding="utf-8")
    job = Job(
        name="insp", command="inspection", inventory=_inventory_yaml(tmp_path),
        cadence=Cadence(daily="02:30"), resume=True, checkpoint_file=str(cp),
    )
    summary = execute_job(job, cfg, SCOPE, role="auditor")
    assert summary["assets_processed"] == 0
    assert any("Resumed run" in n for n in summary["notes"])


# ---------------------------------------------------------------------------
# ScheduledRunner loop (injectable clock/sleep)
# ---------------------------------------------------------------------------

def test_runner_run_once(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    sched = Schedule(jobs=[_inspection_job(_inventory_yaml(tmp_path))],
                     maintenance_window_required=False)
    runner = ScheduledRunner(sched, cfg, SCOPE, role="auditor")
    results = runner.run_once()
    assert len(results) == 1
    assert results[0]["status"] == "ok"
    assert results[0]["findings"] >= 1


def test_runner_run_once_error_is_captured(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    # Non-existent inventory → FileNotFoundError captured, not raised.
    job = Job(name="bad", command="inspection", inventory=str(tmp_path / "nope.yaml"),
              cadence=Cadence(daily="02:30"))
    sched = Schedule(jobs=[job], maintenance_window_required=False)
    runner = ScheduledRunner(sched, cfg, SCOPE, role="auditor")
    results = runner.run_once()
    assert results[0]["status"] == "error"
    assert "FileNotFoundError" in results[0]["error"] or "not found" in results[0]["error"]


def test_runner_step_fires_when_due(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    # interval of 1 minute; cursor starts at t0.
    job = Job(name="i", command="inspection", inventory=_inventory_yaml(tmp_path),
              cadence=Cadence(interval_minutes=1))
    sched = Schedule(jobs=[job], maintenance_window_required=False)

    times = [_dt(0, 0)]
    runner = ScheduledRunner(
        sched, cfg, SCOPE, role="auditor",
        now=lambda: times[0],
        sleep=lambda s: times.__setitem__(0, times[0] + timedelta(seconds=s)),
    )
    # First step: next fire is t0+1min > now(t0) → not due, returns sleep.
    summary, delay = runner.step()
    assert summary is None
    assert delay > 0
    # Advance the clock past the fire time.
    times[0] = _dt(0, 2)
    summary, delay = runner.step()
    assert summary is not None
    assert summary["status"] == "ok"


def test_runner_step_defers_out_of_window(tmp_path):
    cfg = _config(tmp_path, mw_enabled=True, mw_start="22:00", mw_end="04:00")
    # Fires daily at 09:00 (outside window) → deferred to 22:00.
    job = Job(name="morning", command="inspection", inventory=_inventory_yaml(tmp_path),
              cadence=Cadence(daily="09:00"))
    sched = Schedule(jobs=[job], maintenance_window_required=True)
    runner = ScheduledRunner(sched, cfg, SCOPE, role="auditor", now=lambda: _dt(0, 0))
    # At midnight, next fire computes to 09:00, deferred to 22:00 → not due.
    summary, delay = runner.step()
    assert summary is None
    # Delay should reach from 00:00 to 22:00 = 22h.
    assert 22 * 3600 - 60 <= delay <= 22 * 3600


def test_runner_run_forever_max_iterations(tmp_path):
    cfg = _config(tmp_path, mw_enabled=False)
    job = Job(name="i", command="inspection", inventory=_inventory_yaml(tmp_path),
              cadence=Cadence(interval_minutes=1))
    sched = Schedule(jobs=[job], maintenance_window_required=False)
    # No-op sleep so the loop advances via clock only; with a clock fixed at
    # t0, interval fires are always in the future → no execution, just steps.
    times = [_dt(0, 0)]
    runner = ScheduledRunner(
        sched, cfg, SCOPE, role="auditor",
        now=lambda: times[0],
        sleep=lambda s: times.__setitem__(0, times[0] + timedelta(seconds=s)),
    )
    results = runner.run_forever(max_iterations=3)
    assert isinstance(results, list)
