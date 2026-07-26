"""Role-based access control (RBAC) scaffolding.

Lightweight, dependency-free. Defines permissions and role->permission
mappings used by the CLI and (future) API/Dashboard layer.

Design:
- `viewer`: read reports/audit only.
- `auditor`: viewer + run static config inspection (no login attempts).
- `approver`: auditor + run optional credential validation + manage scope.

The credential-validation module requires RUN_CREDENTIAL_VALIDATION, which
only the `approver` role holds by default. This makes the live-login path
require an explicit privileged role, complementing the --i-am-authorized
flag and scope enforcement.
"""
from __future__ import annotations

from enum import Flag, auto


class Permission(Flag):
    NONE = 0
    VIEW = auto()
    RUN_INSPECTION = auto()
    RUN_CREDENTIAL_VALIDATION = auto()
    MANAGE_SCOPE = auto()


ROLE_PERMISSIONS: dict[str, Permission] = {
    "viewer": Permission.VIEW,
    "auditor": Permission.VIEW | Permission.RUN_INSPECTION,
    "approver": Permission.VIEW | Permission.RUN_INSPECTION
    | Permission.RUN_CREDENTIAL_VALIDATION | Permission.MANAGE_SCOPE,
}

VALID_ROLES = list(ROLE_PERMISSIONS.keys())


class RBACError(Exception):
    pass


def normalize_role(role: str) -> str:
    r = (role or "").strip().lower()
    if r not in ROLE_PERMISSIONS:
        raise RBACError(
            f"Unknown role '{role}'. Valid roles: {', '.join(VALID_ROLES)}"
        )
    return r


def permissions_for(role: str) -> Permission:
    return ROLE_PERMISSIONS[normalize_role(role)]


def has_permission(role: str, perm: Permission) -> bool:
    return bool(permissions_for(role) & perm)


def require_permission(role: str, perm: Permission) -> None:
    if not has_permission(role, perm):
        raise RBACError(
            f"Role '{role}' lacks required permission {perm.name}. "
            f"Required for this action."
        )
