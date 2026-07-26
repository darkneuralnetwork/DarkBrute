"""Plugin discovery for vendors and protocols.

Allows new vendors and protocols to be registered without modifying the
core factory functions. Supports two registration mechanisms:

1. **Entry points** (for installed packages): groups `darkbrute.vendors` and
   `darkbrute.protocols`, each pointing at a callable factory returning a
   VendorProfile / ProtocolAdapter respectively.

2. **Direct registration** (for tests and embedded use):
   `register_vendor(name, factory)` / `register_protocol(name, factory)`.

Built-in vendors and protocols are always available as fallbacks.
"""
from __future__ import annotations

from typing import Callable, Optional

# A factory is a zero-arg callable returning a VendorProfile or ProtocolAdapter.
VendorFactory = Callable[[], "object"]
ProtocolFactory = Callable[[Optional["object"]], "object"]

_VENDOR_REGISTRY: dict[str, VendorFactory] = {}
_PROTOCOL_REGISTRY: dict[str, ProtocolFactory] = {}
_DISCOVERED = False


def register_vendor(name: str, factory: VendorFactory) -> None:
    """Register a vendor profile factory by name (lowercased)."""
    _VENDOR_REGISTRY[name.lower()] = factory


def register_protocol(name: str, factory: ProtocolFactory) -> None:
    """Register a protocol adapter factory by name (lowercased).

    The factory receives an optional ManagementCredentialStore."""
    _PROTOCOL_REGISTRY[name.lower()] = factory


def _discover_entry_points() -> None:
    """Discover plugins via setuptools entry points (best-effort)."""
    global _DISCOVERED
    if _DISCOVERED:
        return
    _DISCOVERED = True
    try:
        from importlib.metadata import entry_points
    except ImportError:
        return
    try:
        eps = entry_points()
        # Python 3.10+ may return a SelectableGroups; handle both shapes.
        vendor_eps = eps.select(group="darkbrute.vendors") if hasattr(eps, "select") else eps.get("darkbrute.vendors", [])
        proto_eps = eps.select(group="darkbrute.protocols") if hasattr(eps, "select") else eps.get("darkbrute.protocols", [])
    except Exception:  # noqa: BLE001
        return
    for ep in vendor_eps:
        try:
            factory = ep.load()
            register_vendor(ep.name, factory)
        except Exception:  # noqa: BLE001
            continue
    for ep in proto_eps:
        try:
            factory = ep.load()
            register_protocol(ep.name, factory)
        except Exception:  # noqa: BLE001
            continue


def get_vendor_factory(name: str) -> Optional[VendorFactory]:
    _discover_entry_points()
    return _VENDOR_REGISTRY.get(name.lower())


def get_protocol_factory(name: str) -> Optional[ProtocolFactory]:
    _discover_entry_points()
    return _PROTOCOL_REGISTRY.get(name.lower())


def list_vendors() -> list[str]:
    _discover_entry_points()
    return sorted(_VENDOR_REGISTRY.keys())


def list_protocols() -> list[str]:
    _discover_entry_points()
    return sorted(_PROTOCOL_REGISTRY.keys())
