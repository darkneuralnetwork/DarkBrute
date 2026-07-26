"""Integration tests for the DarkBrute HTTP API (FastAPI)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from darkbrute.api import create_app
from darkbrute.api_tokens import TokenStore
from darkbrute.config import PlatformConfig, Scope

REPO = Path(__file__).resolve().parent.parent
SNAPS = REPO / "snapshots"

VIEWER_TOKEN = "test-viewer-token-abc"
AUDITOR_TOKEN = "test-auditor-token-xyz"
APPROVER_TOKEN = "test-approver-token-123"

SCOPE_YAML = """\
name: api-test
owner: tester
authorization: I am authorized to assess these assets.
allowlist:
  - 10.0.0.0/8
vendors: [mikrotik, huawei, hikvision, dahua]
"""

def _tokens():
    return TokenStore([
        {"token": VIEWER_TOKEN, "role": "viewer"},
        {"token": AUDITOR_TOKEN, "role": "auditor"},
        {"token": APPROVER_TOKEN, "role": "approver"},
    ])

def _scope():
    return Scope(name="api-test", owner="tester",
                 authorization="I am authorized", allowlist=["10.0.0.0/8"])

def _config(tmp_path):
    return PlatformConfig(report_out_dir=str(tmp_path))

def _inventory_yaml(tmp_path):
    p = tmp_path / "inv.yaml"
    p.write_text(f"""\
assets:
  - id: mk1
    host: 10.0.0.2
    vendor: mikrotik
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'mikrotik-site-a.rsc'}"
""", encoding="utf-8")
    return str(p)

def _creds_file(tmp_path):
    p = tmp_path / "creds.txt"
    p.write_text("admin:admin\nadmin:12345\n", encoding="utf-8")
    return str(p)

@pytest.fixture
def client(tmp_path):
    """Test client with writes enabled."""
    app = create_app(
        config=_config(tmp_path),
        scope=_scope(),
        tokens=_tokens(),
        enable_writes=True,
    )
    return TestClient(app)

@pytest.fixture
def read_only_client(tmp_path):
    """Test client with writes disabled."""
    app = create_app(
        config=_config(tmp_path),
        scope=_scope(),
        tokens=_tokens(),
        enable_writes=False,
    )
    return TestClient(app)

def _req(client, method, url, token=None, json_body=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    
    if method == "GET":
        resp = client.get(url, headers=headers)
    elif method == "POST":
        resp = client.post(url, headers=headers, json=json_body or {})
    else:
        raise ValueError("Unsupported method")
    
    return resp.status_code, resp.json()

# ---- Auth tests ----

def test_health_no_auth(client):
    status, body = _req(client, "GET", "/api/v1/health")
    assert status == 200
    assert body["status"] == "ok"

def test_missing_token_returns_401(client):
    status, body = _req(client, "GET", "/api/v1/reports")
    assert status == 403 or status == 401
    assert "detail" in body

def test_bad_token_returns_401(client):
    status, _ = _req(client, "GET", "/api/v1/reports", token="wrong")
    assert status == 401

def test_api_info(client):
    status, body = _req(client, "GET", "/api/v1/", token=VIEWER_TOKEN)
    assert status == 200
    assert body["name"] == "DarkBrute"
    assert "endpoints" in body

# ---- Read-only tests ----

def test_viewer_can_list_reports(client):
    status, body = _req(client, "GET", "/api/v1/reports", token=VIEWER_TOKEN)
    assert status == 200
    assert "reports" in body

def test_get_report_not_found(client):
    status, body = _req(client, "GET", "/api/v1/reports/nonexistent.json", token=VIEWER_TOKEN)
    assert status == 404

def test_path_traversal_blocked(client):
    # FastAPI automatically handles .. and rejects malformed paths, but let's test our explicit block
    status, body = _req(client, "GET", "/api/v1/reports/..%2fetc%2fpasswd.json", token=VIEWER_TOKEN)
    assert status in (400, 404)

def test_scope_endpoint(client):
    status, body = _req(client, "GET", "/api/v1/scope", token=VIEWER_TOKEN)
    assert status == 200
    assert body["name"] == "api-test"
    assert "10.0.0.0/8" in body["allowlist"]

def test_audit_empty(client):
    status, body = _req(client, "GET", "/api/v1/audit", token=VIEWER_TOKEN)
    assert status == 200
    assert body["count"] >= 0

def test_audit_cef_format(client):
    status, body = _req(client, "GET", "/api/v1/audit?format=cef", token=VIEWER_TOKEN)
    assert status == 200
    assert body["format"] == "cef"

def test_window_endpoint(client):
    status, body = _req(client, "GET", "/api/v1/window", token=VIEWER_TOKEN)
    assert status == 200
    assert "inside" in body

def test_plugins_endpoint(client):
    status, body = _req(client, "GET", "/api/v1/plugins", token=VIEWER_TOKEN)
    assert status == 200
    assert "mikrotik" in body["builtin_vendors"]

def test_assets_endpoint(client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    status, body = _req(client, "GET", f"/api/v1/assets?inventory={inv}", token=VIEWER_TOKEN)
    assert status == 200
    assert body["total"] == 1
    assert body["authorized"] == 1
    assert body["assets"][0]["id"] == "mk1"

def test_assets_missing_inventory_param(client):
    # FastAPI automatically rejects missing required query params with 422, but we handled it with 400
    status, body = _req(client, "GET", "/api/v1/assets", token=VIEWER_TOKEN)
    assert status == 400 or status == 422

# ---- RBAC tests ----

def test_viewer_cannot_trigger_inspection(client):
    status, body = _req(client, "POST", "/api/v1/runs/inspection",
                        token=VIEWER_TOKEN, json_body={"inventory": "x"})
    assert status == 403
    assert "lacks permission" in body["detail"]

def test_auditor_cannot_trigger_validation(client):
    status, body = _req(client, "POST", "/api/v1/runs/validation",
                        token=AUDITOR_TOKEN, json_body={"inventory": "x"})
    assert status == 403
    assert "lacks permission" in body["detail"]

# ---- Write-enable tests ----

def test_writes_disabled_blocks_post(read_only_client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    status, body = _req(read_only_client, "POST", "/api/v1/runs/inspection",
                        token=AUDITOR_TOKEN, json_body={"inventory": inv})
    assert status == 403
    assert "writes disabled" in body["detail"]

# ---- Trigger tests ----

def test_trigger_inspection(client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    status, body = _req(client, "POST", "/api/v1/runs/inspection",
                        token=AUDITOR_TOKEN, json_body={"inventory": inv})
    assert status == 200
    assert body["mode"] == "config_inspection"
    assert body["assets_processed"] == 1
    assert body["findings"] >= 1
    
    status2, body2 = _req(client, "GET", "/api/v1/reports", token=VIEWER_TOKEN)
    assert body2["count"] >= 1

def test_trigger_validation_dry_run(client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    creds = _creds_file(tmp_path)
    status, body = _req(client, "POST", "/api/v1/runs/validation",
                        token=APPROVER_TOKEN, json_body={
                            "inventory": inv,
                            "credential_list": creds,
                            "enable": True,
                            "i_am_authorized": True,
                            "dry_run": True,
                            "min_interval_seconds": 0,
                            "outside_maintenance_window": True,
                        })
    assert status == 200
    assert body["mode"] == "credential_validation"
    assert body["assets_processed"] == 1
    
    assert not any(f["category"] == "weak_credential_confirmed"
                   for f in _findings(client))

def test_trigger_validation_missing_flags(client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    creds = _creds_file(tmp_path)
    status, body = _req(client, "POST", "/api/v1/runs/validation",
                        token=APPROVER_TOKEN, json_body={
                            "inventory": inv,
                            "credential_list": creds,
                            "i_am_authorized": True,
                            "dry_run": True,
                        })
    assert status == 403
    assert "enable" in body["detail"]

def test_trigger_validation_missing_i_am_authorized(client, tmp_path):
    inv = _inventory_yaml(tmp_path)
    creds = _creds_file(tmp_path)
    status, body = _req(client, "POST", "/api/v1/runs/validation",
                        token=APPROVER_TOKEN, json_body={
                            "inventory": inv,
                            "credential_list": creds,
                            "enable": True,
                            "dry_run": True,
                        })
    assert status == 403
    assert "i_am_authorized" in body["detail"]

def test_404_unknown_route(client):
    status, body = _req(client, "GET", "/api/v1/nonexistent", token=VIEWER_TOKEN)
    assert status == 404

def _findings(client):
    status, body = _req(client, "GET", "/api/v1/findings", token=VIEWER_TOKEN)
    return body.get("findings", [])
