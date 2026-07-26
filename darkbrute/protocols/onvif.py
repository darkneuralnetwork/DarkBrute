"""ONVIF adapter for cameras (optional). Snapshot-preferred for config fetch.

ONVIF uses WS-Security username-token auth (not HTTP digest). Live config
fetch authenticates once with the operator's management credentials via
onvif-zeep and retrieves:
  - GetDeviceInformation → firmware version + model (drives the vuln feed).
  - GetUsers (Device service) → user names + levels (drives default-account
    detection; the API does not expose password values — see
    docs/INSPECTION.md).
  - get_services() → XAddrs, from which plaintext-HTTP management is
    inferred (http:// vs https://).

Falls back to snapshot, then to a data_gap. `onvif-zeep` is imported lazily
so the core/tests run without it.

`test_login` performs a single bounded ONVIF WS-Security username-token
attempt (optional credential-validation module only): it calls
GetDeviceInformation with the candidate credential; success == accepted.
"""
from __future__ import annotations

import asyncio
import logging

from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Credential
from ..synthesis import synthesize_camera
from . import LoginResult, ProtocolAdapter, SnapshotAdapter

log = logging.getLogger("darkbrute.protocols.onvif")


class ONVIFAdapter(ProtocolAdapter):
    name = "onvif"

    async def fetch_config(self, asset: Asset, proxies: Optional[dict] = None) -> ConfigSnapshot:
        # 1. Prefer exported snapshot.
        snap = asset.management.get("snapshot_file")
        if snap:
            return await SnapshotAdapter(self.mgmt_store).fetch_config(asset)

        # 2. Live fetch via onvif-zeep with management credentials.
        if self.mgmt_store is None or self.mgmt_store.empty:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="no snapshot_file and no management credentials "
                            "configured for live ONVIF fetch",
            )
        cred = self.mgmt_store.lookup(asset.id, asset.host)
        if cred is None:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"no management credentials matching asset_id={asset.id} "
                            f"or host={asset.host}",
            )
        try:
            import onvif  # type: ignore[import-untyped]
            from onvif import ONVIFCamera  # type: ignore[import-untyped]
        except ImportError:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="onvif-zeep not installed; provide a snapshot_file "
                            "(pip install onvif-zeep)",
            )

        wsdl_dir = asset.management.get("wsdl_dir") or None
        port = asset.port or 80

        def _do() -> tuple[list[dict], dict[str, bool], dict[str, str]]:
            cam = ONVIFCamera(
                asset.host, port, cred.username, cred.password,
                wsdl_dir=wsdl_dir, encrypt=True, no_cache=True,
            )
            users: list[dict] = []
            services: dict[str, bool] = {}
            firmware: dict[str, str] = {}
            try:
                # GetDeviceInformation → firmware version + model.
                try:
                    info = cam.devicemgmt.GetDeviceInformation()
                    ver = _attr(info, "FirmwareVersion") or _attr(info, "firmwareVersion")
                    model = _attr(info, "Model") or _attr(info, "model")
                    mfr = _attr(info, "Manufacturer") or _attr(info, "manufacturer")
                    if ver:
                        firmware["version"] = str(ver)
                    if model:
                        firmware["model"] = str(model)
                    if mfr:
                        firmware["manufacturer"] = str(mfr)
                except Exception as e:  # noqa: BLE001
                    log.debug("%s: GetDeviceInformation failed: %s: %s", asset.id, type(e).__name__, e)

                # GetUsers → user names + levels.
                try:
                    result = cam.devicemgmt.GetUsers()
                    for u in result or []:
                        name = _attr(u, "Username") or _attr(u, "username")
                        level = _attr(u, "UserLevel") or _attr(u, "userLevel") or ""
                        if name:
                            users.append({"user": str(name), "level": str(level)})
                except Exception as e:  # noqa: BLE001
                    log.debug("%s: GetUsers failed: %s: %s", asset.id, type(e).__name__, e)

                # get_services() → XAddrs; infer http vs https.
                try:
                    svcs = cam.get_services() or {}
                    any_http = False
                    any_https = False
                    for _name, info in svcs.items():
                        xaddr = ""
                        if isinstance(info, dict):
                            xaddr = str(info.get("XAddr") or info.get("xaddr") or "")
                        else:
                            xaddr = str(_attr(info, "XAddr") or _attr(info, "xaddr") or "")
                        if xaddr:
                            if xaddr.lower().startswith("https://"):
                                any_https = True
                            elif xaddr.lower().startswith("http://"):
                                any_http = True
                    if any_http:
                        services["http"] = True
                    if any_https:
                        services["https"] = True
                except Exception as e:  # noqa: BLE001
                    log.debug("%s: get_services failed: %s: %s", asset.id, type(e).__name__, e)
            finally:
                try:
                    cam.close()
                except Exception:  # noqa: BLE001
                    pass
            return users, services, firmware

        try:
            loop = asyncio.get_event_loop()
            users, services, firmware = await loop.run_in_executor(None, _do)
            if not users and not services and not firmware:
                return ConfigSnapshot(
                    asset_id=asset.id, source="api",
                    fetch_error="ONVIF fetch returned no data "
                                "(check credentials/service availability)",
                )
            text, structured = synthesize_camera(users, services=services or None)
            if firmware:
                structured["firmware"] = firmware
                # Also append firmware version to synthesized text so snapshot
                # regex extraction works uniformly.
                if firmware.get("version"):
                    text += f"\n# firmwareVersion={firmware['version']}\n"
            return ConfigSnapshot(
                asset_id=asset.id, source="api", text=text, structured=structured,
            )
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__
            log.warning("%s: live ONVIF fetch failed: %s: %s", asset.id, name, e)
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"live fetch failed: {name}: {e}",
            )

    async def test_login(self, asset: Asset, cred: Credential, proxies: Optional[dict] = None) -> LoginResult:
        """Single bounded ONVIF WS-Security username-token attempt.

        Calls GetDeviceInformation with the candidate credential; success
        (no exception) means the credential was accepted.
        """
        try:
            from onvif import ONVIFCamera  # type: ignore[import-untyped]
        except ImportError:
            return LoginResult(accepted=False, detail="onvif-zeep not installed", performed=False)

        wsdl_dir = asset.management.get("wsdl_dir") or None
        port = asset.port or 80

        def _do() -> bool:
            # Build ONVIFCamera with proxy support
            kwargs = {
                "host": asset.host,
                "port": port,
                "user": cred.username,
                "password": cred.password,  # Use "password" for ONVIFCamera compatibility
                "wsdl_dir": wsdl_dir,
                "encrypt": True,
                "no_cache": True,
            }
            if proxies:
                kwargs["http_proxy"] = proxies.get("http", "")

            cam = ONVIFCamera(**kwargs)
            try:
                cam.devicemgmt.GetDeviceInformation()
                return True
            finally:
                try:
                    cam.close()
                except Exception:  # noqa: BLE001
                    pass

        try:
            loop = asyncio.get_event_loop()
            ok = await loop.run_in_executor(None, _do)
            if ok:
                return LoginResult(accepted=True, detail="onvif username-token accepted")
            return LoginResult(accepted=False, detail="onvif rejected")
        except (OSError, ConnectionError) as e:
            # Network/transport-level: could not reach the device.
            return LoginResult(accepted=False, detail=f"onvif network error: {type(e).__name__}", performed=False)
        except Exception as e:  # noqa: BLE001
            # Auth fault / WS-Security error: the device responded and rejected.
            return LoginResult(accepted=False, detail=f"onvif rejected: {type(e).__name__}", performed=True)


def _attr(obj, name: str):
    """Read an attribute from a zeep object or dict, returning '' if absent."""
    if obj is None:
        return ""
    if isinstance(obj, dict):
        return obj.get(name, "")
    return getattr(obj, name, "") or ""
