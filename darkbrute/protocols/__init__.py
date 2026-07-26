"""Protocol abstraction layer.

A vendor-agnostic `ProtocolAdapter` interface. Adapters obtain device
configuration (for inspection) and, for the optional credential validator,
perform bounded login attempts. Optional network libraries are imported
lazily so the core/tests run without them installed.

Live config fetch uses the operator's OWN management credentials (from a
ManagementCredentialStore), which are completely separate from the curated
credential list used by the optional validator. Management creds authenticate
once to the device's normal management API to READ config — they are never
used to guess/attempt logins.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Credential


@dataclass
class LoginResult:
    accepted: bool
    detail: str = ""
    # Whether the attempt was actually performed (False in dry-run).
    performed: bool = True


class ProtocolAdapter(ABC):
    """Interface for vendor-agnostic device access."""

    name: str = "abstract"

    def __init__(self, mgmt_store: Optional[ManagementCredentialStore] = None) -> None:
        self.mgmt_store = mgmt_store

    @abstractmethod
    async def fetch_config(self, asset: Asset) -> ConfigSnapshot:
        """Obtain device configuration for static inspection.

        Preference order: exported snapshot (offline, safest) → live API
        fetch with management credentials → data_gap finding.
        No login-attempt/guessing is performed; management auth is the
        device's normal administrative access."""

    @abstractmethod
    async def test_login(self, asset: Asset, cred: Credential,
                         proxies: Optional[dict] = None) -> LoginResult:
        """Perform ONE bounded login attempt. Used only by the optional
        credential validator. Implementations MUST be safe, single-shot, and
        not retry internally.

        Args:
            asset: The target asset to test login against.
            cred: The credential to use for the login attempt.
            proxies: Optional proxies dict for requests-style proxy routing.
        """


class SnapshotAdapter(ProtocolAdapter):
    """Reads an exported config file. No network access, no login attempts.

    This is the safest adapter and the basis of the primary config-inspection
    mode. Adapters that support live API access subclass and override
    fetch_config.
    """

    name = "snapshot"

    async def fetch_config(self, asset: Asset) -> ConfigSnapshot:
        path = asset.management.get("snapshot_file")
        if not path:
            return ConfigSnapshot(
                asset_id=asset.id, source="snapshot",
                fetch_error="no snapshot_file configured and protocol is 'snapshot'",
            )
        from ..utils import read_text

        text = read_text(path)
        if not text:
            return ConfigSnapshot(
                asset_id=asset.id, source="snapshot",
                fetch_error=f"snapshot file empty or missing: {path}",
            )
        structured = {}
        if path.endswith(".json"):
            import json
            try:
                structured = json.loads(text)
            except json.JSONDecodeError:
                structured = {}
        return ConfigSnapshot(
            asset_id=asset.id, source="snapshot", text=text, structured=structured
        )

    async def test_login(self, asset: Asset, cred: Credential,
                         proxies: Optional[dict] = None) -> LoginResult:
        # Snapshots cannot validate live credentials.
        return LoginResult(accepted=False, detail="snapshot mode: no live login", performed=False)


def get_adapter(
    protocol: str,
    mgmt_store: Optional[ManagementCredentialStore] = None,
    proxies: Optional[dict] = None,
) -> ProtocolAdapter:
    """Factory. Returns an adapter for a protocol name.

    SnapshotAdapter covers all vendors in the primary (no-login) mode.
    Checks the plugin registry first, then built-in adapters. Live adapters
    fall back to snapshot, then to live API fetch when management credentials
    are available.

    Args:
        protocol: Protocol name (e.g. "http_digest", "ssh", "onvif", "routeros").
        mgmt_store: Management credential store for live config fetch.
        proxies: Optional proxy dict for proxy routing.
    """
    p = protocol.lower()
    # Check the plugin registry first (entry points + direct registration).
    from ..plugins import get_protocol_factory
    factory = get_protocol_factory(p)
    if factory is not None:
        adapter = factory(mgmt_store)
        if isinstance(adapter, ProtocolAdapter):
            return adapter
    # Built-in fallbacks.
    if p in ("snapshot", "file"):
        return SnapshotAdapter(mgmt_store)
    if p == "ssh":
        from .ssh import SSHAdapter
        return SSHAdapter(mgmt_store)
    if p in ("http_digest", "http"):
        from .http_digest import HTTPDigestAdapter
        return HTTPDigestAdapter(mgmt_store)
    if p == "routeros":
        from .routeros import RouterOSAdapter
        return RouterOSAdapter(mgmt_store)
    if p == "onvif":
        from .onvif import ONVIFAdapter
        return ONVIFAdapter(mgmt_store)
    raise ValueError(f"Unknown protocol: {protocol}")
