"""Secrets-vault integration for management + validation credentials.

Password (and username) values in credential files may be REFERENCES
resolved at load time through a pluggable ``SecretProvider``, instead of
plaintext. This keeps secrets out of inventory/credential files and in a
managed vault.

Reference syntax (in any string field that holds a secret):
  env:VAR_NAME            — environment variable
  vault:PATH#FIELD        — HashiCorp Vault KV v2 secret at PATH, key FIELD
  file:/path/to/secret    — file whose contents are the secret (trimmed)

A value with no recognized prefix is returned unchanged (plaintext, backward
compatible).

Security:
- Resolved secret VALUES are never logged; only the reference string and
  provider name are. Resolution happens at load time.
- The ``hvac`` dependency is imported lazily; core/tests run without it.
- Vault tokens come from ``VAULT_TOKEN`` (never hardcoded in config).
- Providers are injectable (``client_factory``) for testing without a real
  Vault.

Design (see decisions.md ADR-010):
- A ``SecretProvider`` resolves one prefix. A ``CompositeSecretProvider``
  dispatches by prefix and is what loaders receive.
- ``resolve_secret`` is the single entry point used by
  ``load_management_credentials`` / ``load_credential_list``; it is a no-op
  for plaintext, so existing files keep working with no provider configured.
"""
from __future__ import annotations

import logging
import os
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Protocol

log = logging.getLogger("darkbrute.secrets")


class SecretError(Exception):
    pass


# Prefixes that mark a value as a reference (not plaintext).
ENV_PREFIX = "env:"
VAULT_PREFIX = "vault:"
FILE_PREFIX = "file:"
_KNOWN_PREFIXES = (ENV_PREFIX, VAULT_PREFIX, FILE_PREFIX)


def is_reference(value: object) -> bool:
    """True if ``value`` is a string starting with a known secret prefix."""
    if not isinstance(value, str):
        return False
    return value.startswith(_KNOWN_PREFIXES)


# ---------------------------------------------------------------------------
# Provider protocol + implementations
# ---------------------------------------------------------------------------

class SecretProvider(Protocol):
    name: str

    def can_resolve(self, reference: str) -> bool: ...
    def resolve(self, reference: str) -> str: ...


class EnvSecretProvider:
    """Resolves ``env:VAR_NAME`` from the process environment."""

    name = "env"

    def can_resolve(self, reference: str) -> bool:
        return reference.startswith(ENV_PREFIX)

    def resolve(self, reference: str) -> str:
        var = reference[len(ENV_PREFIX):].strip()
        if not var:
            raise SecretError(f"env reference missing variable name: {reference!r}")
        val = os.environ.get(var)
        if val is None:
            raise SecretError(f"environment variable not set: {var}")
        if val == "":
            raise SecretError(f"environment variable is empty: {var}")
        return val


class FileSecretProvider:
    """Resolves ``file:/path`` by reading the file's contents (trimmed)."""

    name = "file"

    def can_resolve(self, reference: str) -> bool:
        return reference.startswith(FILE_PREFIX)

    def resolve(self, reference: str) -> str:
        path = reference[len(FILE_PREFIX):].strip()
        if not path:
            raise SecretError(f"file reference missing path: {reference!r}")
        p = Path(path)
        if not p.exists():
            raise SecretError(f"secret file not found: {path}")
        # Best-effort permission check.
        try:
            mode = p.stat().st_mode & 0o777
            if mode & 0o077:
                warnings.warn(
                    f"Secret file {path} is accessible by group/others "
                    f"(mode {oct(mode)}). Recommend chmod 600.",
                    stacklevel=2,
                )
        except OSError:
            pass
        val = p.read_text(encoding="utf-8").strip()
        if not val:
            raise SecretError(f"secret file is empty: {path}")
        return val


class VaultSecretProvider:
    """Resolves ``vault:PATH#FIELD`` from HashiCorp Vault KV v2.

    Auth: ``token`` (reads ``VAULT_TOKEN`` env var) or ``approle``
    (role_id + secret_id). The ``hvac`` package is imported lazily.

    ``client_factory`` is an optional callable returning a pre-authenticated
    client (used by tests to inject a mock without hvac installed).
    """

    name = "vault"

    def __init__(
        self,
        address: str,
        auth: str = "token",
        mount: str = "secret",
        role_id: Optional[str] = None,
        secret_id: Optional[str] = None,
        namespace: Optional[str] = None,
        client_factory: Optional[Callable] = None,
    ) -> None:
        if not address:
            raise SecretError("vault provider requires an address")
        self.address = address
        self.auth = auth
        self.mount = mount
        self.role_id = role_id
        self.secret_id = secret_id
        self.namespace = namespace
        self._client_factory = client_factory
        self._client = None

    def can_resolve(self, reference: str) -> bool:
        return reference.startswith(VAULT_PREFIX)

    def _get_client(self):
        if self._client is not None:
            return self._client
        if self._client_factory is not None:
            self._client = self._client_factory()
            return self._client

        try:
            import hvac  # type: ignore[import-untyped]
        except ImportError as e:  # pragma: no cover - exercised via factory in tests
            raise SecretError(
                "the 'hvac' package is required for vault: references "
                "(pip install hvac)"
            ) from e

        client = hvac.Client(url=self.address, namespace=self.namespace or None)
        if self.auth == "token":
            token = os.environ.get("VAULT_TOKEN")
            if not token:
                raise SecretError(
                    "vault token auth requires the VAULT_TOKEN environment variable"
                )
            client.token = token
        elif self.auth == "approle":
            if not self.role_id or not self.secret_id:
                raise SecretError(
                    "vault approle auth requires role_id and secret_id"
                )
            client.auth.approle.login(
                role_id=self.role_id, secret_id=self.secret_id
            )
        else:
            raise SecretError(f"unsupported vault auth method: {self.auth!r}")

        if not client.is_authenticated():  # pragma: no cover - real Vault only
            raise SecretError("vault authentication failed")
        self._client = client
        return client

    def resolve(self, reference: str) -> str:
        rest = reference[len(VAULT_PREFIX):]
        if "#" not in rest:
            raise SecretError(
                f"vault reference missing '#field': {reference!r} "
                "(use vault:PATH#FIELD)"
            )
        path, field = rest.rsplit("#", 1)
        path = path.strip()
        field = field.strip()
        if not path or not field:
            raise SecretError(
                f"vault reference missing path or field: {reference!r}"
            )
        client = self._get_client()
        try:
            resp = client.secrets.kv.v2.read_secret_version(
                path=path, mount_point=self.mount
            )
        except Exception as e:  # noqa: BLE001
            raise SecretError(
                f"vault read failed for {path}: {type(e).__name__}: {e}"
            ) from e
        # KV v2 wraps data one level deeper: resp['data']['data'][field]
        data = ((resp or {}).get("data") or {}).get("data") or {}
        if field not in data:
            available = sorted(str(k) for k in data.keys())
            raise SecretError(
                f"vault secret {path} has no field {field!r} "
                f"(available: {available})"
            )
        val = data[field]
        if not isinstance(val, str):
            val = str(val)
        if val == "":
            raise SecretError(f"vault secret {path}#{field} is empty")
        return val


class CompositeSecretProvider:
    """Dispatches a reference to the first provider that can resolve it.

    Raises ``SecretError`` if no registered provider handles the prefix
    (i.e. a reference was encountered for which no provider is configured).
    """

    name = "composite"

    def __init__(self, providers: Optional[list[SecretProvider]] = None) -> None:
        self.providers: list[SecretProvider] = list(providers or [])

    def can_resolve(self, reference: str) -> bool:
        return any(p.can_resolve(reference) for p in self.providers)

    def resolve(self, reference: str) -> str:
        for p in self.providers:
            if p.can_resolve(reference):
                return p.resolve(reference)
        raise SecretError(
            f"no secret provider can resolve reference: {reference!r} "
            f"(configured providers: {[p.name for p in self.providers] or 'none'})"
        )

    @property
    def names(self) -> list[str]:
        return [p.name for p in self.providers]

    def __len__(self) -> int:
        return len(self.providers)


# ---------------------------------------------------------------------------
# Resolution entry point
# ---------------------------------------------------------------------------

def resolve_secret(value: object, provider: Optional[SecretProvider] = None) -> str:
    """Resolve a secret value.

    - Non-string or non-reference values are returned as-is (plaintext).
    - A reference with no provider configured raises ``SecretError``.
    - A reference with a provider is resolved through it.

    The resolved value is never logged here; callers handle audit/logging.
    """
    if not is_reference(value):
        return value if isinstance(value, str) else str(value)
    if provider is None:
        raise SecretError(
            f"secret reference found but no secret provider is configured: {value!r}"
        )
    return provider.resolve(value)


# ---------------------------------------------------------------------------
# Config + factory
# ---------------------------------------------------------------------------

@dataclass
class SecretsConfig:
    """Secrets-vault configuration (``secrets:`` section of config.yaml)."""

    default_provider: str = "auto"  # auto | none | env | file | vault
    vault_address: str = ""
    vault_auth: str = "token"       # token | approle
    vault_mount: str = "secret"     # KV v2 mount point
    vault_role_id: str = ""
    vault_secret_id: str = ""
    vault_namespace: str = ""

    @property
    def vault_enabled(self) -> bool:
        return bool(self.vault_address)


def build_secret_provider(cfg: Optional[SecretsConfig]) -> CompositeSecretProvider:
    """Build a ``CompositeSecretProvider`` from a ``SecretsConfig``.

    Modes:
    - ``none``: no providers (plaintext only; references raise).
    - ``auto`` (default): env + file always; vault if ``vault_address`` set.
    - ``env`` / ``file`` / ``vault``: that single provider only.
    """
    if cfg is None:
        return CompositeSecretProvider(providers=[])
    mode = (cfg.default_provider or "auto").lower()
    if mode == "none":
        return CompositeSecretProvider(providers=[])

    providers: list[SecretProvider] = []
    if mode in ("auto", "env"):
        providers.append(EnvSecretProvider())
    if mode in ("auto", "file"):
        providers.append(FileSecretProvider())
    if mode in ("auto", "vault"):
        if cfg.vault_enabled:
            providers.append(VaultSecretProvider(
                address=cfg.vault_address,
                auth=cfg.vault_auth,
                mount=cfg.vault_mount,
                role_id=cfg.vault_role_id or None,
                secret_id=cfg.vault_secret_id or None,
                namespace=cfg.vault_namespace or None,
            ))
        elif mode == "vault":
            raise SecretError(
                "vault provider selected but 'secrets.vault.address' is not configured"
            )
    return CompositeSecretProvider(providers=providers)
