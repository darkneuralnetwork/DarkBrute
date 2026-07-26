"""Cron-like scheduled scan runner with maintenance-window awareness.

This is the automation layer on top of the CLI run functions. It schedules
repeating config-inspection (and, with all safeguards, bounded validation)
runs and respects the configured maintenance window: when
``maintenance_window_required`` is true (default) and a window is configured,
a job whose fire time falls outside the window is deferred to the next
window opening rather than skipped silently.

Design notes:
- **Pure scheduling math.** ``next_fire_time``, ``next_window_start``,
  ``apply_maintenance_window``, and ``plan`` are pure functions of
  ``datetime`` — fully unit-testable without sleeping.
- **Reuses the CLI/API safeguards.** ``execute_job`` calls the same
  ``authorize_assets`` / ``enforce_maintenance_window`` /
  ``require_permission`` / ``run_inspection`` / ``run_validation`` /
  ``write_reports`` as the CLI and HTTP API. No parallel gate logic.
- **Single-host, stdlib only.** No external scheduler dependency. The loop
  is injectable (``now``/``sleep`` callables) so it is testable.
- Validation jobs require the ``approver`` role AND ``enable: true`` AND
  ``i_am_authorized: true`` in the job definition — exactly the CLI gates.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional

import yaml

from .audit import AuditLog
from .authorization import (
    AuthorizationError,
    authorize_assets,
    enforce_maintenance_window,
    in_maintenance_window,
)
from .config import PlatformConfig, Scope, load_inventory_auto
from .inspectors import ConfigInspector, run_inspection
from .management import load_management_credentials
from .models import utcnow
from .rbac import Permission, require_permission
from .ratelimit import RateController
from .reporting import write_reports
from .scheduler import Scheduler
from .validators import (
    CredentialValidator,
    ValidationOptions,
    load_credential_list,
    run_validation,
)

log = logging.getLogger("darkbrute.scheduled")


class ScheduleError(Exception):
    pass


@dataclass
class Cadence:
    """When a job fires.

    Exactly one of ``daily`` (``"HH:MM"`` local) or ``interval_minutes`` is
    set. ``daily`` fires once per day at the given local time.
    ``interval_minutes`` fires every N minutes.
    """

    daily: Optional[str] = None
    interval_minutes: Optional[int] = None

    def validate(self) -> None:
        if (self.daily is None) == (self.interval_minutes is None):
            raise ScheduleError(
                "cadence must specify exactly one of 'daily' or 'interval_minutes'"
            )
        if self.daily is not None:
            _parse_hhmm(self.daily)
        if self.interval_minutes is not None and self.interval_minutes <= 0:
            raise ScheduleError("interval_minutes must be positive")


@dataclass
class Job:
    name: str
    command: str  # "inspection" | "validation"
    inventory: str
    cadence: Cadence
    management_creds: Optional[str] = None
    resume: bool = False
    checkpoint_file: Optional[str] = None
    # Validation-only fields (mirror the CLI/API safeguards).
    credential_list: Optional[str] = None
    enable: bool = False
    i_am_authorized: bool = False
    max_attempts_per_host: Optional[int] = None
    min_interval_seconds: Optional[float] = None
    dry_run: bool = False
    outside_maintenance_window: bool = False

    def validate(self) -> None:
        if not self.name:
            raise ScheduleError("job missing 'name'")
        if self.command not in ("inspection", "validation"):
            raise ScheduleError(
                f"job '{self.name}': command must be 'inspection' or 'validation'"
            )
        if not self.inventory:
            raise ScheduleError(f"job '{self.name}': missing 'inventory'")
        self.cadence.validate()
        if self.command == "validation":
            if not self.enable:
                raise ScheduleError(
                    f"job '{self.name}': validation requires enable: true"
                )
            if not self.i_am_authorized:
                raise ScheduleError(
                    f"job '{self.name}': validation requires i_am_authorized: true"
                )
            if not self.credential_list:
                raise ScheduleError(
                    f"job '{self.name}': validation requires credential_list"
                )


@dataclass
class Schedule:
    jobs: list[Job] = field(default_factory=list)
    maintenance_window_required: bool = True

    def validate(self) -> None:
        if not self.jobs:
            raise ScheduleError("schedule has no jobs")
        names = [j.name for j in self.jobs]
        if len(names) != len(set(names)):
            raise ScheduleError(f"duplicate job names: {names}")
        for j in self.jobs:
            j.validate()


# ---------------------------------------------------------------------------
# Pure scheduling math
# ---------------------------------------------------------------------------

def _parse_hhmm(s: str) -> tuple[int, int]:
    try:
        h, m = s.split(":")
        h_i, m_i = int(h), int(m)
    except (ValueError, AttributeError):
        raise ScheduleError(f"invalid time '{s}' (expected HH:MM)")
    if not (0 <= h_i < 24 and 0 <= m_i < 60):
        raise ScheduleError(f"invalid time '{s}' (out of range)")
    return h_i, m_i


def next_fire_time(job: Job, after: datetime) -> datetime:
    """Next datetime (local, naive) strictly after ``after`` that ``job`` fires.

    Pure function; does not read the clock.
    """
    c = job.cadence
    if c.daily is not None:
        h, m = _parse_hhmm(c.daily)
        candidate = after.replace(hour=h, minute=m, second=0, microsecond=0)
        if candidate <= after:
            candidate += timedelta(days=1)
        return candidate
    # interval
    return after + timedelta(minutes=c.interval_minutes)


def next_window_start(start: str, after: datetime) -> datetime:
    """Next datetime the maintenance window opens (== local time ``start``)
    strictly after ``after``. Pure function."""
    h, m = _parse_hhmm(start)
    candidate = after.replace(hour=h, minute=m, second=0, microsecond=0)
    if candidate <= after:
        candidate += timedelta(days=1)
    return candidate


def apply_maintenance_window(
    fire_at: datetime,
    config: PlatformConfig,
    required: bool,
) -> tuple[datetime, str]:
    """Defer ``fire_at`` into the maintenance window if required & configured.

    Returns (effective_fire_at, reason). If no deferral is needed the input
    is returned unchanged. Pure w.r.t. its arguments (does not read the clock).
    """
    mw = config.maintenance_window
    if not required or not mw.enabled:
        return fire_at, "maintenance window not required/disabled"
    if in_maintenance_window(mw.start, mw.end, fire_at):
        return fire_at, "within maintenance window"
    deferred = next_window_start(mw.start, fire_at)
    return deferred, f"deferred to next window {mw.start} (was outside {mw.start}-{mw.end})"


def plan(
    schedule: Schedule,
    config: PlatformConfig,
    now: datetime,
    count: int = 5,
) -> list[tuple[Job, datetime, str]]:
    """Compute the next ``count`` fire times across all jobs, earliest first,
    each already adjusted for the maintenance window.

    Pure function (deterministic given ``now``).
    """
    required = schedule.maintenance_window_required
    out: list[tuple[Job, datetime, str]] = []
    # Rolling "last fired" cursor per job, seeded at `now`.
    cursors: dict[str, datetime] = {j.name: now for j in schedule.jobs}
    for _ in range(max(1, count)):
        best: Optional[tuple[Job, datetime]] = None
        for j in schedule.jobs:
            t = next_fire_time(j, cursors[j.name])
            if best is None or t < best[1]:
                best = (j, t)
        if best is None:
            break
        job, t = best
        effective, reason = apply_maintenance_window(t, config, required)
        out.append((job, effective, reason))
        # Advance this job's cursor past the effective fire time.
        cursors[job.name] = effective
    return out


# ---------------------------------------------------------------------------
# Job execution — reuses the exact CLI/API safeguards and run functions.
# ---------------------------------------------------------------------------

def _make_runtime(config: PlatformConfig) -> tuple[Scheduler, RateController]:
    rate = RateController(
        config.rate_limit.global_per_second,
        config.rate_limit.per_host_min_interval_seconds,
    )
    return Scheduler(config, rate), rate


def _secret_provider(config: PlatformConfig):
    """Build the secret provider from config, or None if empty."""
    from .secrets import build_secret_provider
    provider = build_secret_provider(config.secrets)
    return provider if len(provider) else None


def _audit(config: PlatformConfig, scope: Scope, role: str) -> AuditLog:
    return AuditLog(Path(config.report_out_dir) / "audit.log", actor=f"scheduled:{role}")


def execute_job(
    job: Job,
    config: PlatformConfig,
    scope: Scope,
    role: str,
) -> dict:
    """Execute one scheduled job immediately. Returns a summary dict.

    Enforces the same layered safeguards as the CLI and HTTP API:
    - inspection: RUN_INSPECTION permission (auditor+)
    - validation: RUN_CREDENTIAL_VALIDATION permission (approver only) +
      enable/i_am_authorized flags + maintenance-window hard gate.
    """
    audit = _audit(config, scope, role)

    assets = load_inventory_auto(job.inventory)
    authorized, rejected = authorize_assets(assets, scope)
    if rejected:
        log.warning("job '%s': refusing %d out-of-scope assets",
                    job.name, len(rejected))

    scheduler, rate = _make_runtime(config)
    sp = _secret_provider(config)

    if job.command == "inspection":
        require_permission(role, Permission.RUN_INSPECTION)
        mgmt_store = load_management_credentials(
            job.management_creds, secret_provider=sp
        ) if job.management_creds else None
        inspector = ConfigInspector(audit, mgmt_store=mgmt_store)
        checkpoint = None
        if job.resume and job.checkpoint_file:
            from .checkpoint import Checkpoint
            checkpoint = Checkpoint(job.checkpoint_file)
        audit.record(action="scheduled_job", target=job.name,
                     detail=f"command=inspection inventory={job.inventory} role={role}")
        result = asyncio.run(run_inspection(authorized, inspector, scheduler, rate, checkpoint))
    else:
        require_permission(role, Permission.RUN_CREDENTIAL_VALIDATION)
        # Maintenance-window hard gate (same as CLI/API).
        allowed, reason = enforce_maintenance_window(
            enabled=config.maintenance_window.enabled,
            start=config.maintenance_window.start,
            end=config.maintenance_window.end,
            outside_acknowledged=job.outside_maintenance_window,
        )
        if not allowed:
            audit.record(action="scheduled_job_blocked", target=job.name, detail=reason)
            raise AuthorizationError(f"job '{job.name}' blocked: {reason}")
        creds = load_credential_list(job.credential_list, secret_provider=sp)
        options = ValidationOptions(
            enable=True,
            i_am_authorized=True,
            scope=scope,
            max_attempts_per_host=job.max_attempts_per_host
            if job.max_attempts_per_host is not None
            else config.cv_max_attempts_per_host,
            min_interval_seconds=job.min_interval_seconds
            if job.min_interval_seconds is not None
            else config.cv_min_interval_seconds,
            dry_run=job.dry_run,
            outside_maintenance_window=job.outside_maintenance_window,
        )
        mgmt_store = load_management_credentials(
            job.management_creds, secret_provider=sp
        ) if job.management_creds else None
        validator = CredentialValidator(config, options, audit, mgmt_store=mgmt_store)
        checkpoint = None
        if job.resume and job.checkpoint_file:
            from .checkpoint import Checkpoint
            checkpoint = Checkpoint(job.checkpoint_file)
        audit.record(action="scheduled_job", target=job.name,
                     detail=f"command=validation inventory={job.inventory} "
                           f"creds={len(creds)} cap={options.max_attempts_per_host} "
                           f"dry_run={options.dry_run} role={role}")
        result = asyncio.run(run_validation(authorized, creds, validator, scheduler, rate, checkpoint))

    written = write_reports(
        result, config.report_out_dir, config.report_formats, scope.name
    )
    return {
        "job": job.name,
        "command": job.command,
        "mode": result.mode,
        "assets_processed": result.assets_processed,
        "assets_failed": result.assets_failed,
        "findings": len(result.findings),
        "severity_counts": result.severity_counts(),
        "reports": written,
        "notes": result.notes,
    }


# ---------------------------------------------------------------------------
# Runner loop (injectable clock/sleep for testability)
# ---------------------------------------------------------------------------

class ScheduledRunner:
    """Long-running scheduler. ``run_forever`` blocks; ``run_once`` runs all
    jobs once immediately (useful for external cron or testing)."""

    def __init__(
        self,
        schedule: Schedule,
        config: PlatformConfig,
        scope: Scope,
        role: str = "auditor",
        now: Callable[[], datetime] = lambda: utcnow().astimezone(),
        sleep: Callable[[float], None] = lambda s: __import__("time").sleep(s),
    ) -> None:
        self.schedule = schedule
        self.config = config
        self.scope = scope
        self.role = role
        self._now = now
        self._sleep = sleep
        # Per-job cursor of the last scheduled fire time.
        self._cursors: dict[str, datetime] = {
            j.name: now() for j in schedule.jobs
        }

    def run_once(self) -> list[dict]:
        """Run every job once immediately. Returns summaries."""
        results: list[dict] = []
        for job in self.schedule.jobs:
            log.info("scheduled run-once: '%s' (%s)", job.name, job.command)
            try:
                summary = execute_job(job, self.config, self.scope, self.role)
                summary["status"] = "ok"
            except Exception as e:  # noqa: BLE001
                log.exception("job '%s' failed", job.name)
                summary = {"job": job.name, "command": job.command,
                           "status": "error", "error": f"{type(e).__name__}: {e}"}
            results.append(summary)
        return results

    def _next_due(self) -> tuple[Job, datetime, str]:
        """Return (job, effective_fire_at, reason) for the soonest due job."""
        best: Optional[tuple[Job, datetime]] = None
        for j in self.schedule.jobs:
            t = next_fire_time(j, self._cursors[j.name])
            if best is None or t < best[1]:
                best = (j, t)
        assert best is not None
        job, t = best
        effective, reason = apply_maintenance_window(
            t, self.config, self.schedule.maintenance_window_required
        )
        return job, effective, reason

    def step(self) -> tuple[Optional[dict], float]:
        """Advance one iteration. If a job is due now, execute it.

        Returns (summary_or_None, seconds_to_sleep). summary is None when
        nothing fired this iteration (caller should sleep then call again).
        """
        job, fire_at, reason = self._next_due()
        now = self._now()
        if fire_at <= now:
            log.info("scheduled fire: '%s' at %s (%s)",
                     job.name, fire_at.isoformat(), reason)
            try:
                summary = execute_job(job, self.config, self.scope, self.role)
                summary["status"] = "ok"
            except Exception as e:  # noqa: BLE001
                log.exception("job '%s' failed", job.name)
                summary = {"job": job.name, "command": job.command,
                           "status": "error", "error": f"{type(e).__name__}: {e}"}
            # Advance cursor past this fire so we compute the next one.
            self._cursors[job.name] = fire_at
            return summary, 0.0
        # Not due yet — sleep until fire_at (cap sleep to avoid overshooting
        # on coarse clocks; min 0.1s).
        delay = max(0.1, (fire_at - now).total_seconds())
        return None, delay

    def run_forever(self, max_iterations: Optional[int] = None) -> list[dict]:
        """Block, firing jobs as they come due.

        ``max_iterations`` (for testing) stops after that many step() calls.
        Returns the list of job summaries produced.
        """
        results: list[dict] = []
        i = 0
        while max_iterations is None or i < max_iterations:
            i += 1
            summary, delay = self.step()
            if summary is not None:
                results.append(summary)
            if delay > 0:
                self._sleep(delay)
        return results


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _cadence_from(raw: dict) -> Cadence:
    return Cadence(
        daily=raw.get("daily"),
        interval_minutes=raw.get("interval_minutes"),
    )


def _job_from(raw: dict) -> Job:
    return Job(
        name=str(raw.get("name", "")),
        command=str(raw.get("command", "")),
        inventory=str(raw.get("inventory", "")),
        cadence=_cadence_from(raw.get("cadence", {}) or {}),
        management_creds=raw.get("management_creds"),
        resume=bool(raw.get("resume", False)),
        checkpoint_file=raw.get("checkpoint_file"),
        credential_list=raw.get("credential_list"),
        enable=bool(raw.get("enable", False)),
        i_am_authorized=bool(raw.get("i_am_authorized", False)),
        max_attempts_per_host=raw.get("max_attempts_per_host"),
        min_interval_seconds=raw.get("min_interval_seconds"),
        dry_run=bool(raw.get("dry_run", False)),
        outside_maintenance_window=bool(raw.get("outside_maintenance_window", False)),
    )


def load_schedule(path: str | Path) -> Schedule:
    """Load a schedule YAML. Validates jobs + cadences."""
    p = Path(path)
    if not p.exists():
        raise ScheduleError(f"Schedule file not found: {path}")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    schedule = Schedule(
        jobs=[_job_from(j) for j in (raw.get("jobs", []) or [])],
        maintenance_window_required=bool(raw.get("maintenance_window_required", True)),
    )
    schedule.validate()
    return schedule
