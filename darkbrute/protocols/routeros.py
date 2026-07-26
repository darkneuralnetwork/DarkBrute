"""MikroTik RouterOS API adapter.

Live config fetch uses librouteros with the operator's management
credentials to query /user, /ip/service, /snmp, and /snmp/community, then
synthesizes inspectable config text. Falls back to a configured snapshot.

`test_login` performs a single bounded RouterOS auth attempt (optional
credential-validation module only). librouteros is imported lazily.

LIMITATION: the RouterOS API does not return password values, so live fetch
detects service/SNMP hardening gaps and account names but not weak password
values. Use a snapshot or the bounded validator for password-value checks.
"""
from __future__ import annotations

import asyncio
import logging
import socket as _socket
import threading
from urllib.parse import urlparse

from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Credential
from ..synthesis import synthesize_routeros
from . import LoginResult, ProtocolAdapter, SnapshotAdapter

log = logging.getLogger("darkbrute.protocols.routeros")

# ---------------------------------------------------------------------------
# SOCKS proxy support for the raw RouterOS API socket.
#
# librouteros opens a plain TCP socket via ``create_connection`` (imported
# into the librouteros package namespace from ``socket``). It does NOT accept
# a ``proxies=`` kwarg. To route RouterOS attempts through a SOCKS/HTTP proxy
# we patch the librouteros-internal ``create_connection`` binding with a
# wrapper that consults a THREAD-LOCAL proxy. Because each blocking call runs
# inside ``run_in_executor`` and sets its own thread-local before connecting,
# this is safe under concurrency (direct calls have thread-local = None and
# use the original ``socket.create_connection``).
# ---------------------------------------------------------------------------

_proxy_tls = threading.local()
_orig_create_connection = _socket.create_connection
_librouteros_patched = False


def _socks_create_connection(address, *args, **kwargs):
    px = getattr(_proxy_tls, "proxy", None)
    if not px:
        return _orig_create_connection(address, *args, **kwargs)
    try:
        import socks  # type: ignore  # PySocks
    except ImportError:
        # No PySocks → fall back to a direct connection.
        return _orig_create_connection(address, *args, **kwargs)
    ptype = {
        "socks5": socks.SOCKS5, "socks4": socks.SOCKS4, "http": socks.HTTP,
        "https": socks.HTTP,
    }.get(px["scheme"], socks.SOCKS5)
    kwargs.pop("source_address", None)  # PySocks handles binding differently
    return socks.create_connection(
        address, proxy_type=ptype,
        proxy_addr=px["host"], proxy_port=px["port"],
        *args, **kwargs,
    )


def _install_librouteros_proxy_patch() -> None:
    """Patch librouteros' ``create_connection`` once (idempotent)."""
    global _librouteros_patched
    if _librouteros_patched:
        return
    try:
        import librouteros  # type: ignore
        librouteros.create_connection = _socks_create_connection
        _librouteros_patched = True
    except Exception:  # noqa: BLE001
        log.debug("could not patch librouteros.create_connection", exc_info=True)


def _parse_proxy_dict(proxies):
    """Extract (scheme, host, port) from a requests-style proxies dict."""
    if not proxies:
        return None
    url = proxies.get("http") or proxies.get("https") or ""
    if not url:
        return None
    p = urlparse(url)
    if not p.hostname or not p.port:
        return None
    return {"scheme": (p.scheme or "socks5").lower(),
            "host": p.hostname, "port": int(p.port)}


class RouterOSAdapter(ProtocolAdapter):
    name = "routeros"

    async def fetch_config(self, asset: Asset, proxies: Optional[dict] = None) -> ConfigSnapshot:
        # 1. Prefer exported snapshot (offline, safest).
        snap = asset.management.get("snapshot_file")
        if snap:
            return await SnapshotAdapter(self.mgmt_store).fetch_config(asset)

        # 2. Live fetch via librouteros with management credentials.
        if self.mgmt_store is None or self.mgmt_store.empty:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="no snapshot_file and no management credentials "
                            "configured for live fetch",
            )
        cred = self.mgmt_store.lookup(asset.id, asset.host)
        if cred is None:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"no management credentials matching asset_id={asset.id} "
                            f"or host={asset.host}",
            )
        try:
            from librouteros import connect  # type: ignore
        except ImportError:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="librouteros not installed; install the 'mikrotik' extra "
                            "or provide a snapshot_file",
            )

        def _query():
            api = connect(
                host=asset.host,
                username=cred.username,
                password=cred.password,
                port=asset.port or 8728,
            )
            try:
                users = list(api.path("/user"))
                services = list(api.path("/ip/service"))
                snmp = list(api.path("/snmp"))
                try:
                    communities = list(api.path("/snmp/community"))
                except Exception:  # noqa: BLE001 — v6 has no /snmp/community
                    communities = []
                return users, services, snmp, communities
            finally:
                api.close()

        try:
            loop = asyncio.get_event_loop()
            users, services, snmp, communities = await loop.run_in_executor(None, _query)
            text, structured = synthesize_routeros(users, services, snmp, communities)
            return ConfigSnapshot(
                asset_id=asset.id, source="api", text=text, structured=structured,
            )
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__
            log.warning("%s: live RouterOS fetch failed: %s: %s", asset.id, name, e)
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"live fetch failed: {name}: {e}",
            )

    async def test_login(self, asset: Asset, cred: Credential, proxies: Optional[dict] = None) -> LoginResult:
        try:
            from librouteros import connect  # type: ignore
        except ImportError:
            return LoginResult(accepted=False, detail="librouteros not installed", performed=False)
        try:
            loop = asyncio.get_event_loop()

            # If a proxy is configured, route the raw RouterOS socket through
            # it via a thread-local SOCKS patch (see module header).
            px = _parse_proxy_dict(proxies)
            if px:
                _install_librouteros_proxy_patch()

            def _do():
                kwargs = {
                    "host": asset.host,
                    "username": cred.username,
                    "password": cred.password,
                    "port": asset.port or 8728,
                }
                if px:
                    _proxy_tls.proxy = px
                try:
                    return connect(**kwargs)
                finally:
                    _proxy_tls.proxy = None

            api = await loop.run_in_executor(None, _do)
            try:
                list(api.path("/system/identity").select("name"))
            finally:
                api.close()
            return LoginResult(accepted=True, detail="routeros auth accepted")
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__
            if "Credential" in name or "Auth" in name or "Login" in name:
                return LoginResult(accepted=False, detail="routeros auth rejected")
            return LoginResult(accepted=False, detail=f"routeros error: {name}", performed=False)
