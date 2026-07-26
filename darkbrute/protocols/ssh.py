"""SSH protocol adapter (Huawei and others).

Live config fetch authenticates once with the operator's management
credentials and runs `display current-configuration` (or a vendor-specific
equivalent). The captured output IS the config text, so no synthesis is
needed — the inspector's rules match directly. Falls back to snapshot.

`test_login` performs a single bounded SSH auth attempt (optional module
only). paramiko is imported lazily.
"""
from __future__ import annotations

import asyncio
import logging

from ..management import ManagementCredentialStore
from ..models import Asset, ConfigSnapshot, Credential
from . import LoginResult, ProtocolAdapter, SnapshotAdapter

log = logging.getLogger("darkbrute.protocols.ssh")

# Vendor-specific command to dump running config.
_CONFIG_COMMANDS = {
    "huawei": "display current-configuration",
    "cisco": "show running-config",
}
_DEFAULT_CMD = "display current-configuration"


class SSHAdapter(ProtocolAdapter):
    name = "ssh"

    async def fetch_config(self, asset: Asset, proxies: Optional[dict] = None) -> ConfigSnapshot:
        # 1. Prefer exported snapshot.
        snap = asset.management.get("snapshot_file")
        if snap:
            return await SnapshotAdapter(self.mgmt_store).fetch_config(asset)

        # 2. Live fetch via SSH with management credentials.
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
            import paramiko  # type: ignore
        except ImportError:
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error="paramiko not installed; install the 'ssh' extra "
                            "or provide a snapshot_file",
            )

        cmd = _CONFIG_COMMANDS.get((asset.vendor or "").lower(), _DEFAULT_CMD)

        def _do() -> str:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    hostname=asset.host,
                    port=asset.port or 22,
                    username=cred.username,
                    password=cred.password,
                    timeout=15,
                    allow_agent=False,
                    look_for_keys=False,
                )
                stdin, stdout, stderr = client.exec_command(cmd, timeout=30)
                out = stdout.read().decode("utf-8", errors="replace")
                err = stderr.read().decode("utf-8", errors="replace").strip()
                if not out and err:
                    raise RuntimeError(f"command error: {err[:200]}")
                return out
            finally:
                client.close()

        try:
            loop = asyncio.get_event_loop()
            text = await loop.run_in_executor(None, _do)
            if not text.strip():
                return ConfigSnapshot(
                    asset_id=asset.id, source="api",
                    fetch_error="SSH command returned empty output",
                )
            return ConfigSnapshot(asset_id=asset.id, source="api", text=text)
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__
            log.warning("%s: live SSH fetch failed: %s: %s", asset.id, name, e)
            return ConfigSnapshot(
                asset_id=asset.id, source="api",
                fetch_error=f"live fetch failed: {name}: {e}",
            )

    async def test_login(self, asset: Asset, cred: Credential, proxies: Optional[dict] = None) -> LoginResult:
        try:
            import paramiko  # type: ignore
        except ImportError:
            return LoginResult(accepted=False, detail="paramiko not installed", performed=False)

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            loop = asyncio.get_event_loop()

            def _do():
                # Build connect kwargs
                kwargs = {
                    "hostname": asset.host,
                    "port": asset.port or 22,
                    "username": cred.username,
                    "password": cred.password,
                    "timeout": 10,
                    "allow_agent": False,
                    "look_for_keys": False,
                }
                # Support SOCKS proxy via paramiko ProxyCommand
                if proxies and proxies.get("http", "").startswith("socks"):
                    sock = paramiko.ProxyCommand(
                        f"nc -x {proxies['http'].split('://')[1]} %h %p"
                    )
                    kwargs["sock"] = sock

                client.connect(**kwargs)

            await loop.run_in_executor(None, _do)
            return LoginResult(accepted=True, detail="ssh auth accepted")
        except paramiko.AuthenticationException:
            return LoginResult(accepted=False, detail="ssh auth rejected")
        except Exception as e:  # noqa: BLE001
            return LoginResult(accepted=False, detail=f"ssh error: {type(e).__name__}", performed=False)
        finally:
            client.close()
