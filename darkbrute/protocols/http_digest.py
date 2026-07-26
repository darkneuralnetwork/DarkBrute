"""HTTP digest adapter for IP cameras (Hikvision, Dahua).

Live config fetch authenticates once with the operator's management
credentials via HTTP digest and retrieves the device configuration XML
(Hikvision ISAPI /System/configurationData and /Security/users). The raw
XML is passed as config text (the inspector's substring rules match
telnet/http/public etc. within it), and user names are parsed into
structured data. Falls back to snapshot.

`test_login` performs a single bounded HTTP digest auth attempt (optional
credential-validation module only). requests is imported lazily.
"""
from __future__ import annotations

import asyncio
import logging

from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Credential
from ..synthesis import parse_hikvision_users_xml, synthesize_camera
from . import LoginResult, ProtocolAdapter, SnapshotAdapter

log = logging.getLogger("darkbrute.protocols.http_digest")


class HTTPDigestAdapter(ProtocolAdapter):
    name = "http_digest"

    async def fetch_config(self, asset: Asset, proxies: Optional[dict] = None) -> ConfigSnapshot:
        # 1. Prefer exported snapshot.
        snap = asset.management.get("snapshot_file")
        if snap:
            return await SnapshotAdapter(self.mgmt_store).fetch_config(asset)

        # 2. Live fetch via HTTP digest with management credentials.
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
            import requests  # type: ignore
            from requests.auth import HTTPDigestAuth  # type: ignore
        except ImportError:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="requests not installed; provide a snapshot_file",
            )

        scheme = asset.management.get("scheme", "http")
        base = f"{scheme}://{asset.host}:{asset.port or 80}"
        # Hikvision ISAPI endpoints; Dahua uses a similar digest scheme.
        config_path = asset.management.get("config_path",
                                           "/ISAPI/System/configurationData")
        users_path = asset.management.get("users_path",
                                          "/ISAPI/Security/users")

        def _do() -> tuple[str, str]:
            s = requests.Session()
            s.auth = HTTPDigestAuth(cred.username, cred.password)
            s.verify = False
            s.timeout = 15
            config_xml = ""
            users_xml = ""
            try:
                r = s.get(base + config_path, timeout=15, proxies=proxies or {})
                if r.status_code == 200:
                    config_xml = r.text
            except requests.RequestException:
                pass
            try:
                r = s.get(base + users_path, timeout=15, proxies=proxies or {})
                if r.status_code == 200:
                    users_xml = r.text
            except requests.RequestException:
                pass
            return config_xml, users_xml

        try:
            loop = asyncio.get_event_loop()
            config_xml, users_xml = await loop.run_in_executor(None, _do)
            if not config_xml and not users_xml:
                return ConfigSnapshot(
                    asset_id=asset.id, source="api",
                    fetch_error="HTTP digest fetch returned no data "
                                "(check credentials/endpoints)",
                )
            users = parse_hikvision_users_xml(users_xml) if users_xml else []
            text, structured = synthesize_camera(users, raw_xml=config_xml)
            return ConfigSnapshot(
                asset_id=asset.id, source="api", text=text, structured=structured,
            )
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__
            log.warning("%s: live HTTP fetch failed: %s: %s", asset.id, name, e)
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"live fetch failed: {name}: {e}",
            )

    async def test_login(self, asset: Asset, cred: Credential, proxies: Optional[dict] = None) -> LoginResult:
        try:
            import requests  # type: ignore
            from requests.auth import HTTPDigestAuth  # type: ignore
        except ImportError:
            return LoginResult(accepted=False, detail="requests not installed", performed=False)

        scheme = asset.management.get("scheme", "http")
        path = asset.management.get("auth_path", "/ISAPI/System/deviceInfo")
        url = f"{scheme}://{asset.host}:{asset.port or 80}{path}"
        try:
            loop = asyncio.get_event_loop()

            def _do() -> requests.Response:
                return requests.get(
                    url,
                    auth=HTTPDigestAuth(cred.username, cred.password),
                    timeout=10,
                    verify=False,
                    proxies=proxies or {},
                )

            resp = await loop.run_in_executor(None, _do)
            if resp.status_code == 200:
                return LoginResult(accepted=True, detail="http digest accepted")
            if resp.status_code in (401, 403):
                return LoginResult(accepted=False, detail="http digest rejected")
            return LoginResult(accepted=False, detail=f"http status {resp.status_code}")
        except Exception as e:  # noqa: BLE001
            return LoginResult(accepted=False, detail=f"http error: {type(e).__name__}", performed=False)
