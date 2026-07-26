"""API token store for the HTTP API.

Maps bearer tokens to RBAC roles (viewer/auditor/approver). Tokens are
loaded from a YAML file (recommend 0600). Token comparison uses
hmac.compare_digest to prevent timing attacks. Token values are never
logged.
"""
from __future__ import annotations

import hmac
import warnings
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class APIToken:
    role: str
    token: str


class TokenStore:
    """Lookup table mapping bearer tokens to roles."""

    def __init__(self, entries: list[dict] | None = None) -> None:
        self._tokens: list[APIToken] = []
        if entries:
            for e in entries:
                t = str(e.get("token", "")).strip()
                r = str(e.get("role", "")).strip().lower()
                if t and r:
                    self._tokens.append(APIToken(role=r, token=t))

    def lookup(self, presented: str) -> str | None:
        """Return the role for a token, or None.

        Uses hmac.compare_digest for constant-time comparison to prevent
        timing side-channels. Returns None for empty/unknown tokens.
        """
        if not presented:
            return None
        for t in self._tokens:
            if hmac.compare_digest(t.token, presented):
                return t.role
        return None

    def __len__(self) -> int:
        return len(self._tokens)

    @property
    def empty(self) -> bool:
        return len(self) == 0

    def roles(self) -> list[str]:
        return sorted({t.role for t in self._tokens})


def load_token_store(path: str | Path | None) -> TokenStore:
    """Load API tokens from YAML. Returns empty store if path is None.
    Warns if the file is group/world-readable."""
    if path is None:
        return TokenStore()
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"API tokens file not found: {path}")
    # Permission check (best-effort).
    try:
        mode = p.stat().st_mode & 0o777
        if mode & 0o077:
            warnings.warn(
                f"API tokens file {path} is accessible by group/others "
                f"(mode {oct(mode)}). Recommend chmod 600.",
                stacklevel=2,
            )
    except OSError:
        pass
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return TokenStore(list(raw.get("tokens", []) or []))
