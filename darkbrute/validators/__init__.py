"""Optional, bounded credential validation module.

This is OFF by default and behind hard safeguards. It performs live login
attempts against a SMALL, curated credential list to confirm which devices
accept known weak credentials. It is the secondary, last-resort mode;
config inspection is preferred.

Safeguards (see decisions.md ADR-003):
- Requires --enable-credential-validation AND --i-am-authorized AND a scope.
- Hard allowlist enforced by the caller (authorization.authorize_assets).
- Single-host execution; no proxy/distribution.
- Cooperative rate limit (per-host min interval + global cap).
- Low per-host attempt cap (default 3) to avoid lockouts.
- Maintenance-window awareness.
- Full audit log of every attempt (username + index + result; NO password).
- Dry-run mode logs what would happen without performing logins.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from ..audit import AuditLog
from ..authorization import in_maintenance_window
from ..config import PlatformConfig, Scope
from ..models import Asset, Credential, Finding, RunResult, Severity, utcnow
from ..protocols import get_adapter

log = logging.getLogger("darkbrute.validators")


@dataclass
class ValidationOptions:
    enable: bool
    i_am_authorized: bool
    scope: Scope
    max_attempts_per_host: int
    min_interval_seconds: float
    dry_run: bool
    outside_maintenance_window: bool


def load_credential_list(path: str, secret_provider=None) -> list[Credential]:
    """Parse a username:password file into a curated credential list.

    The list is expected to be SMALL (known defaults + approved test
    accounts). The per-host attempt cap will further bound usage.

    If ``secret_provider`` is given, password values that are secret
    references (``env:``/``vault:``/``file:``) are resolved at load time.
    The reference appears after the first colon, e.g. ``admin:env:VAR`` —
    the split is on the first colon, so references containing colons work.
    """
    from pathlib import Path
    from ..secrets import resolve_secret
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Credential list not found: {path}")
    creds: list[Credential] = []
    resolved = 0
    for i, line in enumerate(p.read_text(encoding="utf-8").splitlines()):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if ":" not in s:
            log.warning("Skipping malformed credential line %d", i)
            continue
        user, pw = s.split(":", 1)
        user = user.strip()
        pw = pw.strip()
        # Always resolve so a reference with no provider raises (rather than
        # silently storing the literal reference as the password).
        new_pw = resolve_secret(pw, secret_provider)
        if new_pw != pw:
            resolved += 1
        pw = new_pw
        creds.append(Credential(username=user, password=pw, index=i))
    if not creds:
        raise ValueError("Credential list is empty.")
    if resolved:
        log.info("Resolved %d validation-credential password(s) via secret "
                 "provider (%s).", resolved, getattr(secret_provider, "names", "?"))
    return creds


class CredentialValidator:
    """Performs bounded, audited login attempts against authorized assets."""

    def __init__(self, config: PlatformConfig, options: ValidationOptions, audit: AuditLog,
                 mgmt_store=None) -> None:
        self.config = config
        self.options = options
        self.audit = audit
        self.mgmt_store = mgmt_store

    async def validate(self, asset: Asset, creds: list[Credential]) -> list[Finding]:
        findings: list[Finding] = []
        if not self.options.enable:
            raise RuntimeError("CredentialValidator called while disabled (bug).")

        # Maintenance window check.
        if self.config.maintenance_window.enabled and not self.options.outside_maintenance_window:
            now = utcnow().astimezone()  # local
            if not in_maintenance_window(
                self.config.maintenance_window.start,
                self.config.maintenance_window.end,
                now,
            ):
                self.audit.record(
                    action="cv_skipped", target=asset.id,
                    detail="outside maintenance window",
                )
                findings.append(Finding(
                    asset_id=asset.id,
                    title="Skipped: outside maintenance window",
                    severity=Severity.INFO,
                    category="policy",
                    evidence="asset not assessed due to maintenance-window policy",
                    remediation="Run during the configured maintenance window or set --outside-maintenance-window.",
                ))
                return findings

        # Per-host attempt cap (cooperative, avoids lockouts).
        capped = creds[: self.options.max_attempts_per_host]
        if len(creds) > self.options.max_attempts_per_host:
            self.audit.record(
                action="cv_capped", target=asset.id,
                detail=f"list of {len(creds)} truncated to {len(capped)} per-host cap",
            )

        adapter = get_adapter(asset.protocol, self.mgmt_store)
        self.audit.record(
            action="cv_start", target=asset.id,
            detail=f"{len(capped)} attempts; dry_run={self.options.dry_run}",
        )

        for cred in capped:
            # Cooperative per-host pacing done by the scheduler's rate
            # controller; this module additionally enforces a minimum
            # interval between attempts on the same host.
            await asyncio.sleep(self.options.min_interval_seconds if cred.index > capped[0].index else 0)

            if self.options.dry_run:
                self.audit.record_attempt(
                    target=asset.id, username=cred.username,
                    attempt_index=cred.index, result="dry_run",
                )
                continue

            self.audit.record_attempt(
                target=asset.id, username=cred.username,
                attempt_index=cred.index, result="attempting",
            )
            res = await adapter.test_login(asset, cred)
            self.audit.record_attempt(
                target=asset.id, username=cred.username,
                attempt_index=cred.index,
                result="accepted" if res.accepted else "rejected",
            )
            if res.accepted:
                findings.append(Finding(
                    asset_id=asset.id,
                    title="Device accepted a weak/known credential",
                    severity=Severity.CRITICAL,
                    category="weak_credential_confirmed",
                    evidence=f"login succeeded for user '{cred.username}' "
                             f"(attempt #{cred.index})",
                    remediation="Immediately rotate the accepted credential to a "
                                "unique, strong, vault-managed value; enforce "
                                "unique passwords per device.",
                ))
                # Stop after first success to minimize disruption.
                break
        return findings


async def run_validation(
    assets: list[Asset],
    creds: list[Credential],
    validator: CredentialValidator,
    scheduler,
    rate,
    checkpoint=None,
) -> RunResult:
    result = RunResult(started_at=utcnow(), mode="credential_validation")
    lock = asyncio.Lock()
    box: list[Finding] = []
    skipped = 0

    async def task_for(asset: Asset) -> None:
        if checkpoint is not None and checkpoint.is_done(asset.id):
            nonlocal skipped
            skipped += 1
            return
        await rate.acquire(asset.host)
        fs = await validator.validate(asset, creds)
        async with lock:
            box.extend(fs)
            result.assets_processed += 1
        if checkpoint is not None:
            checkpoint.mark_done(asset.id)

    await scheduler.map([(a.id, a.host, lambda a=a: task_for(a)) for a in assets])
    for f in box:
        result.add(f)
    result.assets_failed = scheduler.stats.failed
    result.finished_at = utcnow()
    result.notes.append(
        "Bounded credential validation: live login attempts were performed "
        "against authorized assets only, with per-host caps, cooperative "
        "rate limiting, and full audit logging."
    )
    if checkpoint is not None and skipped:
        result.notes.append(
            f"Resumed run: skipped {skipped} already-completed asset(s)."
        )
    return result
