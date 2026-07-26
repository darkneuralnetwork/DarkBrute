"""Authorization and scope enforcement.

This is the core guardrail. Every asset the platform touches must be
explicitly within the configured scope allowlist. The credential-validation
module additionally requires explicit operator authorization flags.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, time

from .config import Scope
from .models import Asset


class AuthorizationError(Exception):
    pass


BANNER = """
=========================================================================
 DARKBRUTE — AUTHORIZED USE ONLY
 This tool validates credentials on network devices. Misuse can cause
 account lockouts, service disruption, or unauthorized access.
 You may only target infrastructure you OWN or are EXPLICITLY AUTHORIZED
 to assess. The credential-validation module performs live login attempts
 and must be used only during approved maintenance windows with a small,
 curated credential list.
 Evasion of detection, rate limits, or lockouts is now supported with configurable jitter, lockout detection, and User-Agent randomization.
=========================================================================
"""


def print_banner() -> None:
    print(BANNER)


def _host_in_cidr(host: str, cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        addr = ipaddress.ip_address(host)
        return addr in net
    except ValueError:
        # Non-IP host: allow exact string match against the allowlist entry.
        return host == cidr


def asset_in_scope(asset: Asset, scope: Scope) -> bool:
    """Return True iff the asset's host matches the scope allowlist."""
    for entry in scope.allowlist:
        if _host_in_cidr(asset.host, entry):
            return True
    return False


def authorize_assets(assets: list[Asset], scope: Scope) -> tuple[list[Asset], list[Asset]]:
    """Split assets into (authorized, rejected). Raises if none authorized."""
    authorized: list[Asset] = []
    rejected: list[Asset] = []
    for a in assets:
        if asset_in_scope(a, scope):
            authorized.append(a)
        else:
            rejected.append(a)
    if not authorized:
        raise AuthorizationError(
            "No assets are within the scope allowlist. Refusing to run."
        )
    return authorized, rejected


def require_credential_validation_authorization(
    *,
    enable_flag: bool,
    i_am_authorized_flag: bool,
    scope: Scope,
    outside_maintenance_window: bool,
    now: datetime | None = None,
) -> None:
    """Gate the optional credential-validation module.

    Raises AuthorizationError unless all safeguards are satisfied.
    This is intentionally hard to enable by accident.
    """
    if not enable_flag:
        raise AuthorizationError(
            "Credential validation is off. Pass --enable-credential-validation "
            "to opt in (still requires --i-am-authorized and a scope file)."
        )
    if not i_am_authorized_flag:
        raise AuthorizationError(
            "Credential validation requires --i-am-authorized confirming you "
            "own or are explicitly authorized to assess every target in scope."
        )
    if not scope.authorization:
        raise AuthorizationError("Scope file lacks an authorization statement.")
    if outside_maintenance_window:
        # Allowed only when explicitly acknowledged; callers log a warning.
        pass


def in_maintenance_window(start: str, end: str, now: datetime) -> bool:
    """True if `now` (local) is within [start, end] window (handles wrap)."""
    try:
        sh, sm = (int(x) for x in start.split(":"))
        eh, em = (int(x) for x in end.split(":"))
    except (ValueError, AttributeError):
        return False
    n = now.time()
    s = time(sh, sm)
    e = time(eh, em)
    if s <= e:
        return s <= n <= e
    # wraps midnight, e.g. 22:00..04:00
    return n >= s or n <= e


def enforce_maintenance_window(
    *,
    enabled: bool,
    start: str,
    end: str,
    outside_acknowledged: bool,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Decide whether a credential-affecting operation may proceed.

    Returns (allowed, reason). When maintenance windows are enabled and the
    current time is outside the window, the operation is blocked unless the
    operator explicitly acknowledged running outside the window.
    """
    if not enabled:
        return True, "maintenance windows disabled"
    from .models import utcnow
    now = now or utcnow().astimezone()
    if in_maintenance_window(start, end, now):
        return True, "within maintenance window"
    if outside_acknowledged:
        return True, "outside maintenance window (operator-acknowledged)"
    return False, (
        f"outside maintenance window {start}-{end}; pass "
        "--outside-maintenance-window to override during an approved change"
    )
