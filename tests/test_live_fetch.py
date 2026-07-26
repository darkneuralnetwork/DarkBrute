"""Tests for live config fetch with mocked vendor libraries.

These verify the adapter logic (snapshot preference, credential lookup,
synthesis wiring, error handling) without real network or library deps.
"""
from __future__ import annotations

import sys
import types

import pytest

from darkbrute.management import ManagementCredentialStore
from darkbrute.models import Asset, Credential
from darkbrute.protocols import get_adapter


# ---- MikroTik / RouterOS ----

def _fake_librouteros(users, services, snmp, communities):
    """Build a fake librouteros module whose connect() returns an API that
    yields the given query results."""

    class FakePath:
        def __init__(self, results):
            self._results = results

        def select(self, *a):
            return self

        def __iter__(self):
            return iter(self._results)

    class FakeAPI:
        def __init__(self):
            self._paths = {
                "/user": users,
                "/ip/service": services,
                "/snmp": snmp,
                "/snmp/community": communities,
            }

        def path(self, p):
            return FakePath(self._paths.get(p, []))

        def close(self):
            pass

    def connect(**kwargs):
        return FakeAPI()

    mod = types.ModuleType("librouteros")
    mod.connect = connect
    return mod


@pytest.mark.asyncio
async def test_routeros_live_fetch_synthesizes(monkeypatch):
    users = [{"name": "admin", "group": "full"}]
    services = [{"name": "telnet", "disabled": False}, {"name": "www", "disabled": False}]
    snmp = [{"enabled": True, "community": "public"}]
    communities = []
    monkeypatch.setitem(sys.modules, "librouteros", _fake_librouteros(users, services, snmp, communities))

    store = ManagementCredentialStore([{"asset_id": "mk1", "username": "admin", "password": "pw"}])
    adapter = get_adapter("routeros", store)
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="routeros", port=8728)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert snap.fetch_error is None
    assert "telnet" in snap.text
    assert "community=public" in snap.text
    assert snap.structured["services"]["telnet"] is True


@pytest.mark.asyncio
async def test_routeros_prefers_snapshot_over_live(monkeypatch, tmp_path):
    # Even with mgmt creds + librouteros available, snapshot wins.
    monkeypatch.setitem(sys.modules, "librouteros", _fake_librouteros([], [], [], []))
    snap_file = tmp_path / "mk.rsc"
    snap_file.write_text('/user set admin password=""\n/ip service enable telnet\n', encoding="utf-8")
    store = ManagementCredentialStore([{"asset_id": "mk1", "username": "admin", "password": "pw"}])
    adapter = get_adapter("routeros", store)
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="routeros",
                  management={"snapshot_file": str(snap_file)})
    snap = await adapter.fetch_config(asset)
    assert snap.source == "snapshot"
    assert snap.text == snap_file.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_routeros_live_fetch_no_creds_returns_data_gap():
    adapter = get_adapter("routeros", ManagementCredentialStore())
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="routeros", port=8728)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no management credentials" in snap.fetch_error or "no snapshot_file" in snap.fetch_error


@pytest.mark.asyncio
async def test_routeros_live_fetch_no_matching_cred():
    store = ManagementCredentialStore([{"asset_id": "other", "username": "admin", "password": "pw"}])
    adapter = get_adapter("routeros", store)
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="routeros", port=8728)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no management credentials matching" in snap.fetch_error


@pytest.mark.asyncio
async def test_routeros_live_fetch_librouteros_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "librouteros", None)
    store = ManagementCredentialStore([{"asset_id": "mk1", "username": "admin", "password": "pw"}])
    adapter = get_adapter("routeros", store)
    asset = Asset(id="mk1", host="10.0.0.2", vendor="mikrotik", protocol="routeros", port=8728)
    snap = await adapter.fetch_config(asset)
    # connect() raises because module is None -> handled as fetch failure.
    assert snap.fetch_error is not None


# ---- Huawei / SSH ----

def _fake_paramiko(config_output, auth_ok=True):
    """Build a fake paramiko module."""

    class FakeSSHClient:
        def __init__(self):
            self.connected = False

        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, **kwargs):
            if not auth_ok:
                raise AuthenticationException()
            self.connected = True

        def exec_command(self, cmd, timeout=None):
            class FakeStream:
                def read(self):
                    return config_output.encode("utf-8")
            return None, FakeStream(), FakeStream()

        def close(self):
            pass

    mod = types.ModuleType("paramiko")
    mod.SSHClient = FakeSSHClient

    class AuthenticationException(Exception):
        pass
    mod.AuthenticationException = AuthenticationException
    mod.AutoAddPolicy = lambda: None
    return mod


@pytest.mark.asyncio
async def test_ssh_live_fetch_captures_config(monkeypatch):
    config = "aaa\n local-user admin password cipher Admin@123\ntelnet server enable\n"
    monkeypatch.setitem(sys.modules, "paramiko", _fake_paramiko(config))
    store = ManagementCredentialStore([{"host": "10.0.0.3", "username": "admin", "password": "pw"}])
    adapter = get_adapter("ssh", store)
    asset = Asset(id="hw1", host="10.0.0.3", vendor="huawei", protocol="ssh", port=22)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert "telnet server enable" in snap.text
    assert snap.fetch_error is None


@pytest.mark.asyncio
async def test_ssh_prefers_snapshot(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "paramiko", _fake_paramiko("should not be used"))
    snap_file = tmp_path / "hw.cfg"
    snap_file.write_text("telnet server enable\n", encoding="utf-8")
    store = ManagementCredentialStore([{"host": "10.0.0.3", "username": "admin", "password": "pw"}])
    adapter = get_adapter("ssh", store)
    asset = Asset(id="hw1", host="10.0.0.3", vendor="huawei", protocol="ssh", port=22,
                  management={"snapshot_file": str(snap_file)})
    snap = await adapter.fetch_config(asset)
    assert snap.source == "snapshot"


@pytest.mark.asyncio
async def test_ssh_live_fetch_no_creds():
    adapter = get_adapter("ssh", ManagementCredentialStore())
    asset = Asset(id="hw1", host="10.0.0.3", vendor="huawei", protocol="ssh", port=22)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None


# ---- Hikvision / HTTP digest ----

def _fake_requests(config_xml, users_xml, status=200):
    """Build a fake requests module."""

    class FakeResponse:
        def __init__(self, text, status_code):
            self.text = text
            self.status_code = status_code

    class FakeSession:
        def __init__(self):
            self.auth = None
            self.verify = False
            self.timeout = 15

        def get(self, url, timeout=None, **kwargs):
            if "configurationData" in url:
                return FakeResponse(config_xml, status)
            if "Security/users" in url:
                return FakeResponse(users_xml, status)
            return FakeResponse("", 404)

    mod = types.ModuleType("requests")
    mod.Session = FakeSession
    mod.RequestException = Exception

    class HTTPDigestAuth:
        def __init__(self, user, pw):
            pass
    from requests.auth import HTTPDigestAuth as Real  # type: ignore
    mod.auth = types.SimpleNamespace(HTTPDigestAuth=HTTPDigestAuth)
    mod.get = lambda *a, **k: FakeResponse("", 404)
    return mod


@pytest.mark.asyncio
async def test_http_live_fetch_parses_users(monkeypatch):
    config_xml = "<config><telnet>true</telnet></config>"
    users_xml = """<?xml version="1.0"?>
<UserList xmlns="http://www.hikvision.com/ver20/XMLSchema">
  <User><userName>admin</userName><userLevel>administrator</userLevel></User>
</UserList>"""
    fake = _fake_requests(config_xml, users_xml)
    monkeypatch.setitem(sys.modules, "requests", fake)
    monkeypatch.setitem(sys.modules, "requests.auth", fake.auth)

    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("http_digest", store)
    asset = Asset(id="hik1", host="10.0.0.50", vendor="hikvision", protocol="http_digest", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert "user=admin" in snap.text
    assert "telnet" in snap.text  # from raw XML
    assert snap.structured["users"][0]["user"] == "admin"


@pytest.mark.asyncio
async def test_http_prefers_snapshot(monkeypatch, tmp_path):
    fake = _fake_requests("should not be used", "")
    monkeypatch.setitem(sys.modules, "requests", fake)
    monkeypatch.setitem(sys.modules, "requests.auth", fake.auth)
    snap_file = tmp_path / "hik.json"
    snap_file.write_text('{"users":[{"user":"admin","password":"12345"}]}', encoding="utf-8")
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("http_digest", store)
    asset = Asset(id="hik1", host="10.0.0.50", vendor="hikvision", protocol="http_digest", port=80,
                  management={"snapshot_file": str(snap_file)})
    snap = await adapter.fetch_config(asset)
    assert snap.source == "snapshot"


@pytest.mark.asyncio
async def test_http_live_fetch_no_data(monkeypatch):
    fake = _fake_requests("", "", status=401)
    monkeypatch.setitem(sys.modules, "requests", fake)
    monkeypatch.setitem(sys.modules, "requests.auth", fake.auth)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("http_digest", store)
    asset = Asset(id="hik1", host="10.0.0.50", vendor="hikvision", protocol="http_digest", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no data" in snap.fetch_error or "fetch failed" in snap.fetch_error


# ---- ONVIF (cameras) ----

class _OnvifUser:
    """Mimics a zeep User object from GetUsers()."""
    def __init__(self, username, level):
        self.Username = username
        self.UserLevel = level


class _OnvifDeviceInfo:
    """Mimics a zeep GetDeviceInformation response."""
    def __init__(self, firmware_version="", model="", manufacturer=""):
        self.FirmwareVersion = firmware_version
        self.Model = model
        self.Manufacturer = manufacturer


def _fake_onvif(users=None, services=None, get_users_error=None, get_device_info_error=None,
                firmware_version="", model="", manufacturer=""):
    """Build a fake onvif module + ONVIFCamera.

    `users`: list of (username, level) returned by GetUsers().
    `services`: dict of {service_name: xaddr} returned by get_services().
    `get_users_error`: exception to raise from GetUsers (simulates auth fault).
    `firmware_version`/`model`/`manufacturer`: returned by GetDeviceInformation.
    """
    users = users or []
    services = services or {}

    class _DeviceMgmt:
        def GetUsers(self):
            if get_users_error:
                raise get_users_error
            return [_OnvifUser(u, l) for u, l in users]

        def GetDeviceInformation(self):
            if get_device_info_error:
                raise get_device_info_error
            return _OnvifDeviceInfo(firmware_version, model, manufacturer)

    class _Camera:
        def __init__(self, host, port, user, password, **kw):
            self.host = host
            self.port = port
            self.user = user
            self.password = password
            self.devicemgmt = _DeviceMgmt()

        def get_services(self):
            # Return dict-of-dicts with XAddr, as onvif-zeep does.
            return {name: {"XAddr": xaddr} for name, xaddr in services.items()}

        def close(self):
            pass

    mod = types.ModuleType("onvif")
    mod.ONVIFCamera = _Camera
    return mod


@pytest.mark.asyncio
async def test_onvif_live_fetch_parses_users(monkeypatch):
    fake = _fake_onvif(
        users=[("admin", "administrator"), ("operator", "operator")],
        services={"device": "http://10.0.0.50/onvif/device_service"},
    )
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert snap.fetch_error is None
    # Users parsed into structured data.
    assert len(snap.structured["users"]) == 2
    assert snap.structured["users"][0]["user"] == "admin"
    # Plaintext HTTP inferred from the service XAddr.
    assert snap.structured["services"]["http"] is True
    assert "https" not in snap.structured["services"]
    # Synthesized text contains the user.
    assert "user=admin" in snap.text


@pytest.mark.asyncio
async def test_onvif_live_fetch_extracts_firmware(monkeypatch):
    fake = _fake_onvif(
        users=[("admin", "administrator")],
        services={"device": "http://10.0.0.50/onvif/device_service"},
        firmware_version="5.3.5",
        model="DS-2CD2042WD-I",
        manufacturer="Hikvision",
    )
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert snap.structured["firmware"]["version"] == "5.3.5"
    assert snap.structured["firmware"]["model"] == "DS-2CD2042WD-I"
    assert snap.structured["firmware"]["manufacturer"] == "Hikvision"
    # Version also appears in synthesized text for regex extraction.
    assert "firmwareVersion=5.3.5" in snap.text


@pytest.mark.asyncio
async def test_onvif_detects_https(monkeypatch):
    fake = _fake_onvif(
        users=[("admin", "administrator")],
        services={"device": "https://10.0.0.50/onvif/device_service"},
    )
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=443)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert snap.structured["services"]["https"] is True
    assert "http" not in snap.structured["services"]


@pytest.mark.asyncio
async def test_onvif_prefers_snapshot(monkeypatch, tmp_path):
    fake = _fake_onvif(users=[("should", "not")])
    monkeypatch.setitem(sys.modules, "onvif", fake)
    snap_file = tmp_path / "cam.json"
    snap_file.write_text('{"users":[{"user":"admin","password":"12345"}]}', encoding="utf-8")
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80,
                  management={"snapshot_file": str(snap_file)})
    snap = await adapter.fetch_config(asset)
    assert snap.source == "snapshot"


@pytest.mark.asyncio
async def test_onvif_no_management_creds(monkeypatch):
    fake = _fake_onvif(users=[("admin", "admin")])
    monkeypatch.setitem(sys.modules, "onvif", fake)
    adapter = get_adapter("onvif", None)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no management credentials" in snap.fetch_error


@pytest.mark.asyncio
async def test_onvif_no_matching_cred(monkeypatch):
    fake = _fake_onvif(users=[("admin", "admin")])
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.99", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no management credentials matching" in snap.fetch_error


@pytest.mark.asyncio
async def test_onvif_library_not_installed(monkeypatch):
    # Ensure 'onvif' is not importable.
    monkeypatch.setitem(sys.modules, "onvif", None)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "onvif-zeep not installed" in snap.fetch_error


@pytest.mark.asyncio
async def test_onvif_get_users_fails_returns_no_data(monkeypatch):
    # GetUsers raises (auth fault); get_services returns nothing → no data.
    fake = _fake_onvif(users=[], services={}, get_users_error=RuntimeError("auth fault"))
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.fetch_error is not None
    assert "no data" in snap.fetch_error


@pytest.mark.asyncio
async def test_onvif_get_users_fails_but_services_present(monkeypatch):
    # GetUsers raises but get_services returns data → still produces a snapshot
    # (services findings are still useful).
    fake = _fake_onvif(
        users=[("ignored", "ignored")],
        services={"device": "http://10.0.0.50/onvif/device_service"},
        get_users_error=RuntimeError("auth fault"),
    )
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    snap = await adapter.fetch_config(asset)
    assert snap.source == "api"
    assert snap.fetch_error is None
    # No users (GetUsers failed), but http service detected.
    assert snap.structured["users"] == []
    assert snap.structured["services"]["http"] is True


@pytest.mark.asyncio
async def test_onvif_test_login_accepted(monkeypatch):
    fake = _fake_onvif(users=[("admin", "admin")])
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    cred = Credential(username="admin", password="candidate")
    result = await adapter.test_login(asset, cred)
    assert result.accepted is True
    assert result.performed is True


@pytest.mark.asyncio
async def test_onvif_test_login_rejected(monkeypatch):
    fake = _fake_onvif(users=[("admin", "admin")], get_device_info_error=RuntimeError("auth fault"))
    monkeypatch.setitem(sys.modules, "onvif", fake)
    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    adapter = get_adapter("onvif", store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    cred = Credential(username="admin", password="wrong")
    result = await adapter.test_login(asset, cred)
    assert result.accepted is False
    assert result.performed is True


@pytest.mark.asyncio
async def test_onvif_test_login_library_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "onvif", None)
    adapter = get_adapter("onvif", None)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    cred = Credential(username="admin", password="x")
    result = await adapter.test_login(asset, cred)
    assert result.accepted is False
    assert result.performed is False
    assert "not installed" in result.detail


# ---- ONVIF end-to-end through the inspector ----

@pytest.mark.asyncio
async def test_onvif_live_fetch_produces_findings(monkeypatch):
    """Full path: ONVIF live fetch → synthesis → Hikvision inspector → findings.

    A camera exposing plaintext HTTP and the default 'admin' account should
    produce an insecure_service finding (http) and be visible in the report.
    """
    from darkbrute.audit import AuditLog
    from darkbrute.inspectors import ConfigInspector
    from darkbrute.management import ManagementCredentialStore

    fake = _fake_onvif(
        users=[("admin", "administrator")],
        services={"device": "http://10.0.0.50/onvif/device_service"},
    )
    monkeypatch.setitem(sys.modules, "onvif", fake)

    store = ManagementCredentialStore([{"host": "10.0.0.50", "username": "admin", "password": "pw"}])
    audit = AuditLog("/tmp/test-onvif-audit.log", actor="test")
    inspector = ConfigInspector(audit, mgmt_store=store)
    asset = Asset(id="cam1", host="10.0.0.50", vendor="hikvision", protocol="onvif", port=80)
    findings = await inspector.inspect(asset)
    cats = {f.category for f in findings}
    # Plaintext HTTP management is detected from the service XAddr.
    assert "insecure_service" in cats
    # The admin account name is present in structured users.
    assert any("admin" in (f.evidence or "") or "http" in (f.evidence or "")
               for f in findings)
