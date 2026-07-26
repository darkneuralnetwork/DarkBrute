"""Integration tests: full CLI runs against the sample snapshots."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from darkbrute.cli import main as cli_main

REPO = Path(__file__).resolve().parent.parent
SNAPS = REPO / "snapshots"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


SCOPE_YAML = """\
name: integration
owner: tester
authorization: I am authorized to assess these assets.
allowlist:
  - 10.0.0.0/8
vendors: [mikrotik, huawei, hikvision, dahua]
"""

CONFIG_YAML = """\
platform:
  max_concurrency: 4
  task_timeout_seconds: 30
rate_limit:
  global_per_second: 50
  per_host_min_interval_seconds: 0
inspection:
  source: snapshot
  snapshot_dir: "./snapshots"
reporting:
  out_dir: "./reports"
  formats: [json, html]
"""


def _inventory_yaml(tmp_path: Path) -> Path:
    return _write(tmp_path / "inv.yaml", f"""\
assets:
  - id: mk-site-a
    host: 10.0.0.2
    vendor: mikrotik
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'mikrotik-site-a.rsc'}"
  - id: hw-edge-01
    host: 10.0.0.3
    vendor: huawei
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'huawei-edge-01.cfg'}"
  - id: hik-lobby
    host: 10.0.0.50
    vendor: hikvision
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'hikvision-lobby.json'}"
  - id: dahua-nvr
    host: 10.0.0.60
    vendor: dahua
    protocol: snapshot
    management:
      snapshot_file: "{SNAPS / 'dahua-nvr-01.json'}"
""")


def _run_cli(argv, cwd: Path) -> int:
    prev = os.getcwd()
    os.chdir(cwd)
    try:
        return cli_main(argv)
    finally:
        os.chdir(prev)


def test_audit_config_end_to_end(tmp_path, capsys):
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    # point report_out_dir into tmp
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "auditor",
         "audit-config", "--inventory", str(inv)],
        tmp_path,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Inspection complete" in out
    # Find the JSON report and validate content.
    reports = sorted((tmp_path / "reports").glob("darkbrute-report-*.json"))
    assert reports, "no JSON report written"
    data = json.loads(reports[-1].read_text(encoding="utf-8"))
    assert data["mode"] == "config_inspection"
    assert data["assets_processed"] == 4
    cats = {f["category"] for f in data["findings"]}
    # Expect weak/default creds and insecure services across the sample fleet.
    assert "default_credential" in cats or "weak_password" in cats
    assert "insecure_service" in cats
    # Audit log written.
    assert (tmp_path / "reports" / "audit.log").exists()


def test_audit_config_resume_skips_completed(tmp_path, capsys):
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    cp = tmp_path / "cp.json"
    # First run.
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "audit-config",
         "--inventory", str(inv), "--resume", "--checkpoint-file", str(cp)],
        tmp_path,
    )
    assert rc == 0
    assert cp.exists()
    import json as _json
    done = _json.loads(cp.read_text())["completed"]
    assert set(done) == {"mk-site-a", "hw-edge-01", "hik-lobby", "dahua-nvr"}
    # Second run with --resume: should skip all and note it.
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "audit-config",
         "--inventory", str(inv), "--resume", "--checkpoint-file", str(cp)],
        tmp_path,
    )
    assert rc == 0
    data = _json.loads(sorted((tmp_path / "reports").glob("darkbrute-report-*.json"))[-1].read_text())
    assert data["assets_processed"] == 0
    assert any("Resumed run" in n for n in data["notes"])


def test_validate_credentials_dry_run(tmp_path, capsys):
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    creds = _write(tmp_path / "creds.txt", "admin:admin\nadmin:12345\n")
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "approver",
         "validate-credentials", "--inventory", str(inv),
         "--credential-list", str(creds),
         "--enable-credential-validation", "--i-am-authorized",
         "--dry-run", "--min-interval-seconds", "0",
         "--outside-maintenance-window"],
        tmp_path,
    )
    assert rc == 0
    # Dry-run produces no confirmed-weak findings.
    data = json.loads(sorted((tmp_path / "reports").glob("darkbrute-report-*.json"))[-1].read_text())
    assert not any(f["category"] == "weak_credential_confirmed" for f in data["findings"])


def test_validate_credentials_blocked_without_role(tmp_path, capsys):
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    creds = _write(tmp_path / "creds.txt", "admin:admin\n")
    # auditor role cannot run credential validation.
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "auditor",
         "validate-credentials", "--inventory", str(inv),
         "--credential-list", str(creds),
         "--enable-credential-validation", "--i-am-authorized",
         "--dry-run", "--outside-maintenance-window"],
        tmp_path,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "RBAC ERROR" in err


def test_export_audit_cef(tmp_path, capsys):
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    # produce some audit events first
    _run_cli(["--config", str(cfg), "--scope", str(scope), "audit-config",
              "--inventory", str(inv)], tmp_path)
    out_file = tmp_path / "audit.cef"
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "viewer",
         "export-audit", "--format", "cef", "--out", str(out_file)],
        tmp_path,
    )
    assert rc == 0
    text = out_file.read_text(encoding="utf-8")
    assert text.startswith("CEF:0|DarkBrute|")
    assert len(text.splitlines()) >= 1


# ---------------------------------------------------------------------------
# Secrets-vault integration (end-to-end CLI)
# ---------------------------------------------------------------------------

SECRETS_CONFIG_YAML = """\
platform:
  max_concurrency: 4
  task_timeout_seconds: 30
rate_limit:
  global_per_second: 50
  per_host_min_interval_seconds: 0
reporting:
  out_dir: "./reports"
  formats: [json]
secrets:
  default_provider: auto
"""


def test_resolve_secret_cli_success(tmp_path, capsys, monkeypatch):
    cfg = _write(tmp_path / "config.yaml", SECRETS_CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    monkeypatch.setenv("DarkBrute_INTEGRATION_PW", "integration-secret")
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope),
         "resolve-secret", "env:DarkBrute_INTEGRATION_PW"],
        tmp_path,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "RESOLVED" in out
    # Never prints the value.
    assert "integration-secret" not in out


def test_resolve_secret_cli_failure(tmp_path, capsys, monkeypatch):
    cfg = _write(tmp_path / "config.yaml", SECRETS_CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    monkeypatch.delenv("DarkBrute_INTEGRATION_MISSING", raising=False)
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope),
         "resolve-secret", "env:DarkBrute_INTEGRATION_MISSING"],
        tmp_path,
    )
    assert rc != 0
    err = capsys.readouterr().err
    assert "RESOLUTION FAILED" in err


def test_validation_with_env_backed_credentials(tmp_path, capsys, monkeypatch):
    """Dry-run validation where the credential list uses env: references."""
    cfg = _write(tmp_path / "config.yaml", SECRETS_CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    monkeypatch.setenv("DarkBrute_VAL_ENV_PW", "env-resolved-password")
    creds = _write(tmp_path / "creds.txt",
                   "admin:env:DarkBrute_VAL_ENV_PW\nadmin:plainpass\n")
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "approver",
         "validate-credentials", "--inventory", str(inv),
         "--credential-list", str(creds),
         "--enable-credential-validation", "--i-am-authorized",
         "--dry-run", "--min-interval-seconds", "0",
         "--outside-maintenance-window"],
        tmp_path,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Validation complete" in out
    # The env reference was resolved (logged, value never printed).
    captured = capsys.readouterr()
    # Audit log must not contain the resolved password value.
    audit = (tmp_path / "reports" / "audit.log").read_text(encoding="utf-8")
    assert "env-resolved-password" not in audit
    assert "admin" in audit  # username is recorded


def test_validation_reference_without_provider_errors(tmp_path, capsys):
    """A credential reference with secrets disabled must error, not silently
    store the literal reference string as a password."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)  # no secrets: section
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    inv = _inventory_yaml(tmp_path)
    creds = _write(tmp_path / "creds.txt", "admin:env:SOME_UNSET_VAR\n")
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "approver",
         "validate-credentials", "--inventory", str(inv),
         "--credential-list", str(creds),
         "--enable-credential-validation", "--i-am-authorized",
         "--dry-run", "--min-interval-seconds", "0",
         "--outside-maintenance-window"],
        tmp_path,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "SECRET ERROR" in err or "no secret provider" in err


# ---- list-vulns CLI ----

def test_list_vulns_basic(tmp_path, capsys):
    """list-vulns prints catalog entries from the configured catalog."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML + """
vulnerability_feed:
  catalog_path: "./config/vuln_catalog.example.yaml"
""")
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    rc = cli_main(["--config", str(cfg), "--scope", str(scope), "list-vulns"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "CVE-2018-14847" in out
    assert "mikrotik" in out
    assert "Catalog version: 2026-07" in out


def test_list_vulns_vendor_filter(tmp_path, capsys):
    """list-vulns --vendor filters to a single vendor."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML + """
vulnerability_feed:
  catalog_path: "./config/vuln_catalog.example.yaml"
""")
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    rc = cli_main(["--config", str(cfg), "--scope", str(scope),
                   "list-vulns", "--vendor", "hikvision"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "hikvision" in out
    assert "mikrotik" not in out


def test_list_vulns_check_version(tmp_path, capsys):
    """list-vulns --check-version shows matching entries."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML + """
vulnerability_feed:
  catalog_path: "./config/vuln_catalog.example.yaml"
""")
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    rc = cli_main(["--config", str(cfg), "--scope", str(scope),
                   "list-vulns", "--vendor", "mikrotik", "--check-version", "6.35"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Matching 6.35" in out
    assert "CVE-2018-14847" in out
    # 6.35 is outside CVE-2019-3929's range (>=6.42.7,<6.44).
    assert "CVE-2019-3929" not in out.split("Matching")[1]


def test_list_vulns_no_catalog(tmp_path, capsys):
    """list-vulns without a configured catalog exits non-zero."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    rc = cli_main(["--config", str(cfg), "--scope", str(scope), "list-vulns"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "No vulnerability catalog configured" in err


def test_list_vulns_explicit_catalog(tmp_path, capsys):
    """list-vulns --catalog overrides the config path."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    catalog = _write(tmp_path / "custom-catalog.yaml", """\
catalog_version: 'custom'
vulnerabilities:
  - id: CVE-CUSTOM-1
    vendor: mikrotik
    title: 'Custom test vuln'
    severity: high
    affected_versions: '>=1.0,<2.0'
    fix_version: '2.0'
""")
    rc = cli_main(["--config", str(cfg), "--scope", str(scope),
                   "list-vulns", "--catalog", str(catalog)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "CVE-CUSTOM-1" in out
    assert "Catalog version: custom" in out


def test_audit_config_with_vuln_feed_finding(tmp_path, capsys):
    """End-to-end: audit-config produces a vulnerable_firmware finding when
    a snapshot's firmware version matches a catalog entry."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML + f"""
vulnerability_feed:
  catalog_path: "{REPO / 'config' / 'vuln_catalog.example.yaml'}"
""")
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    # A MikroTik snapshot with a vulnerable version (6.35 < 6.42.7).
    snap = _write(tmp_path / "vuln-rt.rsc",
                  "# RouterOS config\nversion: 6.35\n/user\nset admin group=full\n")
    inv = _write(tmp_path / "inv.yaml", f"""\
assets:
  - id: vuln-rt
    host: 10.0.0.99
    vendor: mikrotik
    protocol: snapshot
    management:
      snapshot_file: "{snap}"
""")
    rc = _run_cli(
        ["--config", str(cfg), "--scope", str(scope), "--role", "auditor",
         "audit-config", "--inventory", str(inv)],
        tmp_path,
    )
    assert rc == 0
    # The JSON report should contain a vulnerable_firmware finding.
    reports = sorted((tmp_path / "reports").glob("darkbrute-report-*.json"))
    assert reports, "no JSON report written"
    data = json.loads(reports[-1].read_text(encoding="utf-8"))
    cats = {f["category"] for f in data.get("findings", [])}
    assert "vulnerable_firmware" in cats


# ---- list-defaults CLI ----

def test_list_defaults_basic(tmp_path, capsys):
    """list-defaults prints all vendor default credentials."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    rc = cli_main(["--config", str(cfg), "--scope", str(scope), "list-defaults"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "MikroTik" in out
    assert "Huawei" in out
    assert "Hikvision" in out
    assert "Dahua" in out
    # Huawei's expanded catalog includes telecomadmin.
    assert "telecomadmin" in out
    assert "admintelecom" in out


def test_list_defaults_export(tmp_path, capsys):
    """list-defaults --export writes a deduplicated credential file."""
    cfg = _write(tmp_path / "config.yaml", CONFIG_YAML)
    scope = _write(tmp_path / "scope.yaml", SCOPE_YAML)
    out_file = tmp_path / "exported-creds.txt"
    rc = cli_main(["--config", str(cfg), "--scope", str(scope),
                   "list-defaults", "--export", str(out_file)])
    assert rc == 0
    text = out_file.read_text(encoding="utf-8")
    assert "admin:admin" in text
    assert "888888:888888" in text
    assert "telecomadmin:admintelecom" in text
    # Deduplicated: admin:admin should appear only once.
    assert text.count("admin:admin\n") == 1
    # Comment header present.
    assert "# Auto-generated" in text
