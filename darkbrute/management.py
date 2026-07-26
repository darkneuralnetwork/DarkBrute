"""Management credentials for live config fetch.

These are the operator's OWN admin credentials for reading device
configuration via vendor management APIs. They are COMPLETELY SEPARATE from
the curated credential list used by the optional credential-validation
module. Management credentials are never used to attempt/guess logins —
they authenticate once to the device's normal management interface to read
config, exactly as an administrator would.

Safety:
- Loaded from a YAML file (recommend 0600 permissions; we warn if looser).
- Keyed by asset_id first, then host as fallback.
- Password values are not logged.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml


@dataclass(frozen=True)
class ManagementCredential:
    username: str
    password: str
    # Match key: either asset_id or host (which one matched, for audit).
    matched_by: str = ""


class ManagementCredentialStore:
    """Lookup table for management credentials by asset_id or host."""

    def __init__(self, entries: list[dict] | None = None) -> None:
        # Two indices: by asset_id, by host.
        self._by_id: dict[str, ManagementCredential] = {}
        self._by_host: dict[str, ManagementCredential] = {}
        if entries:
            for e in entries:
                self._add(e)

    def _add(self, entry: dict) -> None:
        user = str(entry.get("username", "")).strip()
        pw = str(entry.get("password", ""))
        if not user:
            return
        cred = ManagementCredential(username=user, password=pw)
        aid = entry.get("asset_id")
        host = entry.get("host")
        if aid:
            self._by_id[str(aid)] = cred
        if host:
            self._by_host[str(host)] = cred

    def lookup(self, asset_id: str, host: str) -> Optional[ManagementCredential]:
        if asset_id in self._by_id:
            c = self._by_id[asset_id]
            return ManagementCredential(c.username, c.password, matched_by=f"asset_id={asset_id}")
        if host in self._by_host:
            c = self._by_host[host]
            return ManagementCredential(c.username, c.password, matched_by=f"host={host}")
        return None

    def __len__(self) -> int:
        return len(self._by_id) + len(self._by_host)

    @property
    def empty(self) -> bool:
        return len(self) == 0


def load_management_credentials(
    path: str | Path | None,
    secret_provider=None,
) -> ManagementCredentialStore:
    """Load management credentials from YAML. Returns empty store if path
    is None. Warns if the file is world/group readable.

    If ``secret_provider`` is given, any ``password`` (or ``username``) value
    that is a secret reference (``env:``/``vault:``/``file:``) is resolved at
    load time through it. Plaintext values pass through unchanged.
    """
    if path is None:
        return ManagementCredentialStore()
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Management credentials file not found: {path}")
    # Permission check (best-effort; no error on platforms without stat).
    try:
        mode = p.stat().st_mode & 0o777
        if mode & 0o077:
            import warnings
            warnings.warn(
                f"Management credentials file {path} is accessible by group/others "
                f"(mode {oct(mode)}). Recommend chmod 600. Consider a secrets vault.",
                stacklevel=2,
            )
    except OSError:
        pass
    raw = yaml.safe_load(p.read_text()) or {}
    entries = list(raw.get("credentials", []) or [])
    # Resolve any secret references in username/password fields. Always run
    # so a reference with no provider configured raises (rather than silently
    # storing the literal reference string as a password).
    from .secrets import resolve_secret
    resolved = 0
    for e in entries:
        for field_name in ("password", "username"):
            if field_name in e:
                new = resolve_secret(e[field_name], secret_provider)
                if new != e[field_name]:
                    resolved += 1
                e[field_name] = new
    if resolved:
        import logging
        logging.getLogger("darkbrute.management").info(
            "Resolved %d management-credential field(s) via secret provider (%s).",
            resolved, getattr(secret_provider, "names", "?"),
        )
    return ManagementCredentialStore(entries)
