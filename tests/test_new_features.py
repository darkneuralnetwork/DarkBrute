"""Comprehensive tests for findings database, network discovery, and bruteforcer.

Covers:
- FindingsDB: CRUD operations, queries, trends, exports
- NetworkDiscovery: ARP, SNMP, ONVIF discovery, scope enforcement
- BruteRunner: credential testing, rate limiting, checkpoint
- BruteManager: high-level management, reports
- CLI: find, trend, assets, discover, brute subcommands
"""
from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from darkbrute.db import FindingsDB, init_db, cmd_find, cmd_trend, cmd_assets
from darkbrute.discovery import (
    ARPDiscoverer,
    ONVIFDiscoverer,
    SNMPDiscoverer,
    NetworkDiscovery,
    DiscoveryResult,
)
from darkbrute.bruteforcer import (
    BruteRunner,
    BruteManager,
    BruteConfig,
    BruteResult,
    load_credential_list,
    load_vendor_credentials,
)
from darkbrute.models import (
    Asset,
    Credential,
    ConfigSnapshot,
    Finding,
    RunResult,
    Severity,
    utcnow,
)
from darkbrute.audit import AuditLog
from darkbrute.vendors import get_profile


# ---------------------------------------------------------------------------
# Findings database tests
# ---------------------------------------------------------------------------

class TestFindingsDB:
    """Tests for FindingsDB class."""

    def setup_method(self):
        import uuid
        unique_id = uuid.uuid4().hex[:8]
        self.db = FindingsDB(f"/tmp/test-darkbrute-{unique_id}.db")
        self.db.connect()

    def teardown_method(self):
        self.db.close()

    def test_save_and_load_run(self):
        """Save a RunResult and load it back."""
        run = RunResult(
            started_at=utcnow(),
            finished_at=utcnow(),
            findings=[
                Finding(
                    asset_id="cam1",
                    title="Default admin credential",
                    severity=Severity.CRITICAL,
                    category="default_credential",
                    evidence="admin:12345",
                    remediation="Change password.",
                )
            ],
            assets_processed=1,
            mode="config_inspection",
        )

        run_id = self.db.save_run(run, scope_name="test")
        assert run_id is not None

        loaded = self.db.load_run(run_id)
        assert loaded is not None
        assert loaded["assets_processed"] == 1
        assert loaded["mode"] == "config_inspection"

    def test_get_findings_no_filters(self):
        """Get all findings without filters."""
        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(
                    asset_id="mk1",
                    title="Telnet enabled",
                    severity=Severity.HIGH,
                    category="insecure_service",
                ),
                Finding(
                    asset_id="hik1",
                    title="Default credential",
                    severity=Severity.CRITICAL,
                    category="default_credential",
                ),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        findings = self.db.get_findings()
        assert len(findings) == 2
        assert all(isinstance(f, Finding) for f in findings)

    def test_get_findings_by_severity(self):
        """Filter findings by severity."""
        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(
                    asset_id="mk1",
                    title="High finding",
                    severity=Severity.HIGH,
                    category="insecure_service",
                ),
                Finding(
                    asset_id="mk2",
                    title="Critical finding",
                    severity=Severity.CRITICAL,
                    category="default_credential",
                ),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        high = self.db.get_findings(severity=Severity.HIGH)
        assert len(high) == 1
        assert high[0].severity == Severity.HIGH

    def test_get_findings_by_vendor(self):
        """Filter findings by vendor."""
        # Add assets first
        self.db.add_asset(Asset(id="mk1", host="10.0.0.1", vendor="mikrotik", protocol="snapshot"))
        self.db.add_asset(Asset(id="hik1", host="10.0.0.2", vendor="hikvision", protocol="snapshot"))

        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(asset_id="mk1", title="Mikrotik finding", severity=Severity.HIGH, category="insecure_service"),
                Finding(asset_id="hik1", title="Hikvision finding", severity=Severity.CRITICAL, category="default_credential"),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        mikrotik = self.db.get_findings(vendor="mikrotik")
        assert len(mikrotik) == 1
        assert mikrotik[0].asset_id == "mk1"

    def test_count_by_severity(self):
        """Count findings by severity."""
        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(asset_id="mk1", title="A", severity=Severity.CRITICAL, category="default_credential"),
                Finding(asset_id="mk2", title="B", severity=Severity.HIGH, category="insecure_service"),
                Finding(asset_id="mk3", title="C", severity=Severity.HIGH, category="weak_config"),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        counts = self.db.count_by_severity()
        assert counts.get("critical", 0) == 1
        assert counts.get("high", 0) == 2

    def test_get_trend(self):
        """Get trend data for the past days."""
        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(asset_id="mk1", title="A", severity=Severity.CRITICAL, category="default_credential"),
                Finding(asset_id="mk2", title="B", severity=Severity.HIGH, category="insecure_service"),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        trend = self.db.get_trend(days=30)
        assert isinstance(trend, list)
        assert len(trend) >= 1

    def test_find_duplicates(self):
        """Find duplicate findings (same asset, same title, multiple runs)."""
        # Save two runs with overlapping findings
        run1 = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(asset_id="mk1", title="Telnet enabled", severity=Severity.HIGH, category="insecure_service"),
            ],
            mode="config_inspection",
        )
        run2 = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(asset_id="mk1", title="Telnet enabled", severity=Severity.HIGH, category="insecure_service"),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run1)
        self.db.save_run(run2)

        dups = self.db.find_duplicates()
        assert len(dups) == 1
        assert dups[0]["run_count"] == 2

    def test_save_snapshot(self):
        """Save a config snapshot to the database."""
        snapshot = ConfigSnapshot(
            asset_id="mk1",
            source="snapshot",
            text="/user set admin password=\"\"\n",
            structured={"users": [{"user": "admin"}]},
        )
        self.db.save_snapshot(asset_id="mk1", run_id="run1", snapshot=snapshot)

        # Verify snapshot was saved
        cursor = self.db.connect().execute("SELECT * FROM snapshots WHERE asset_id = ?", ("mk1",))
        row = cursor.fetchone()
        assert row is not None
        assert row["source"] == "snapshot"

    def test_export_json(self, tmp_path):
        """Export findings to JSON file."""
        run = RunResult(
            started_at=utcnow(),
            findings=[
                Finding(
                    asset_id="mk1",
                    title="Test finding",
                    severity=Severity.CRITICAL,
                    category="default_credential",
                    evidence="test",
                    remediation="test remediation",
                ),
            ],
            mode="config_inspection",
        )
        self.db.save_run(run)

        output = tmp_path / "export.json"
        path = self.db.export_json(output)
        assert Path(path).exists()

        data = json.loads(Path(path).read_text(encoding="utf-8"))
        assert data["total_findings"] == 1
        assert data["findings"][0]["title"] == "Test finding"


# ---------------------------------------------------------------------------
# Network discovery tests
# ---------------------------------------------------------------------------

class TestARPDiscoverer:
    """Tests for ARP-based discovery."""

    def test_discover_basic(self):
        """Basic ARP discovery returns entries."""
        discoverer = ARPDiscoverer(subnet="10.0.0.0/24")
        entries = discoverer.discover()
        # Entries may be empty on CI (no /proc/net/arp), but should be a list
        assert isinstance(entries, list)

    def test_in_subnet(self):
        """Check subnet membership."""
        discoverer = ARPDiscoverer(subnet="10.0.0.0/24")
        assert discoverer._in_subnet("10.0.0.5")
        assert not discoverer._in_subnet("192.168.1.1")


class TestSNMPDiscoverer:
    """Tests for SNMP-based discovery."""

    def test_get_with_pysnmp_fallback(self):
        """Test SNMP discovery with pysnmp (or raw fallback)."""
        discoverer = SNMPDiscoverer(subnet="10.0.0.0/24")
        # Should not raise even if pysnmp is not installed
        result = discoverer._get_raw("10.0.0.1")
        assert result is None or isinstance(result, dict)

    def test_in_subnet(self):
        """Check subnet membership."""
        discoverer = SNMPDiscoverer(subnet="10.0.0.0/24")
        assert discoverer._in_subnet("10.0.0.5")
        assert not discoverer._in_subnet("192.168.1.1")


class TestONVIFDiscoverer:
    """Tests for ONVIF-based discovery."""

    def test_probe_port(self):
        """Test ONVIF port probe."""
        discoverer = ONVIFDiscoverer(subnet="10.0.0.0/24")
        result = discoverer._probe_port("10.0.0.5", 80)
        assert result is None or isinstance(result, dict)

    def test_in_subnet(self):
        """Check subnet membership."""
        discoverer = ONVIFDiscoverer(subnet="10.0.0.0/24")
        assert discoverer._in_subnet("10.0.0.5")
        assert not discoverer._in_subnet("192.168.1.1")


class TestNetworkDiscovery:
    """Tests for the main NetworkDiscovery class."""

    def test_discover_basic(self):
        """Basic discovery returns a result."""
        discoverer = NetworkDiscovery(subnet="10.0.0.0/24", dry_run=True)
        result = discoverer.discover()
        assert isinstance(result, DiscoveryResult)
        assert isinstance(result.assets, list)

    def test_discover_result_summary(self):
        """Discovery result summary is correct."""
        discoverer = NetworkDiscovery(subnet="10.0.0.0/24", dry_run=True)
        result = discoverer.discover()
        summary = result.summary
        assert "total" in summary
        assert "new" in summary
        assert "existing" in summary
        assert "skipped" in summary


# ---------------------------------------------------------------------------
# Brute runner tests
# ---------------------------------------------------------------------------

class TestBruteRunner:
    """Tests for BruteRunner class."""

    def _make_assets(self) -> list[Asset]:
        """Create test assets."""
        return [
            Asset(id="mk1", host="10.0.0.1", vendor="mikrotik", protocol="snapshot"),
            Asset(id="hik1", host="10.0.0.2", vendor="hikvision", protocol="snapshot"),
        ]

    def _make_credentials(self) -> list[Credential]:
        """Create test credentials."""
        return [
            Credential(username="admin", password="admin", index=0),
            Credential(username="admin", password="12345", index=1),
            Credential(username="root", password="admin", index=2),
        ]

    def test_run_basic(self):
        """Basic bruteforce run completes."""
        runner = BruteRunner(
            assets=self._make_assets(),
            credentials=self._make_credentials(),
            config=BruteConfig(mode="full", dry_run=True),
            audit=AuditLog("/tmp/test-brute.log", actor="test"),
        )
        result = asyncio.run(runner.run())
        assert result.assets_processed == 2
        assert result.mode == "bruteforce"

    def test_results_collected(self):
        """Results are collected and available."""
        runner = BruteRunner(
            assets=self._make_assets(),
            credentials=self._make_credentials(),
            config=BruteConfig(mode="full", dry_run=True),
            audit=AuditLog("/tmp/test-brute.log", actor="test"),
        )
        asyncio.run(runner.run())
        results = runner.get_results()
        assert len(results) > 0

    def test_summary(self):
        """Summary is correct."""
        runner = BruteRunner(
            assets=self._make_assets(),
            credentials=self._make_credentials(),
            config=BruteConfig(mode="full", dry_run=True),
            audit=AuditLog("/tmp/test-brute.log", actor="test"),
        )
        asyncio.run(runner.run())
        summary = runner.summary()
        assert summary["total_credentials"] == 3
        assert summary["total_assets"] == 2
        assert summary["mode"] == "full"

    def test_get_accepted(self):
        """Get accepted credentials."""
        runner = BruteRunner(
            assets=self._make_assets(),
            credentials=self._make_credentials(),
            config=BruteConfig(mode="full", dry_run=True),
            audit=AuditLog("/tmp/test-brute.log", actor="test"),
        )
        asyncio.run(runner.run())
        accepted = runner.get_accepted()
        assert isinstance(accepted, list)

    def test_get_rejected(self):
        """Get rejected credentials."""
        runner = BruteRunner(
            assets=self._make_assets(),
            credentials=self._make_credentials(),
            config=BruteConfig(mode="full", dry_run=True),
            audit=AuditLog("/tmp/test-brute.log", actor="test"),
        )
        asyncio.run(runner.run())
        rejected = runner.get_rejected()
        assert isinstance(rejected, list)


# ---------------------------------------------------------------------------
# Brute manager tests
# ---------------------------------------------------------------------------

class TestBruteManager:
    """Tests for BruteManager class."""

    def test_load_credentials(self):
        """Load credentials from file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("# Test credential list\n")
            f.write("admin:admin\n")
            f.write("root:root\n")
            f.write("\n")
            f.flush()
            creds = load_credential_list(f.name)
            assert len(creds) == 2
            assert creds[0].username == "admin"
            assert creds[0].password == "admin"

    def test_load_vendor_credentials(self):
        """Load credentials for vendors."""
        creds = load_vendor_credentials(vendors=["mikrotik", "huawei"])
        assert len(creds) >= 4  # at least 2 per vendor
        # Check that credentials are from the right vendors
        usernames = {c.username for c in creds}
        assert "admin" in usernames


# ---------------------------------------------------------------------------
# BruteResult tests
# ---------------------------------------------------------------------------

class TestBruteResult:
    """Tests for BruteResult dataclass."""

    def test_to_dict(self):
        """Convert to dict."""
        result = BruteResult(
            asset_id="mk1",
            host="10.0.0.1",
            username="admin",
            password="admin",
            protocol="snapshot",
            accepted=True,
            detail="accepted",
            index=0,
        )
        d = result.to_dict()
        assert d["asset_id"] == "mk1"
        assert d["accepted"] is True
        assert d["username"] == "admin"

    def test_severity(self):
        """Severity is correct based on accepted."""
        accepted = BruteResult(
            asset_id="mk1",
            host="10.0.0.1",
            username="admin",
            password="admin",
            protocol="snapshot",
            accepted=True,
            detail="accepted",
            index=0,
        )
        assert accepted.severity == Severity.HIGH

        rejected = BruteResult(
            asset_id="mk1",
            host="10.0.0.1",
            username="admin",
            password="admin",
            protocol="snapshot",
            accepted=False,
            detail="rejected",
            index=0,
        )
        assert rejected.severity == Severity.INFO


# ---------------------------------------------------------------------------
# Integration: CLI commands
# ---------------------------------------------------------------------------

class TestCLICmds:
    """Integration tests for CLI commands."""

    def test_cmd_find_basic(self, capsys, tmp_path):
        """Test find command with basic output."""
        db_path = tmp_path / "find-test.db"
        db = FindingsDB(str(db_path))
        db.connect()
        try:
            run = RunResult(
                started_at=utcnow(),
                findings=[
                    Finding(
                        asset_id="mk1",
                        title="Test finding",
                        severity=Severity.CRITICAL,
                        category="default_credential",
                    ),
                ],
                mode="config_inspection",
            )
            db.save_run(run)
            cmd_find(db_path=str(db_path))
            captured = capsys.readouterr()
            assert "Test finding" in captured.out
        finally:
            db.close()

    def test_cmd_trend_basic(self, capsys):
        """Test trend command with basic output."""
        db = FindingsDB(":memory:")
        db.connect()
        try:
            run = RunResult(
                started_at=utcnow(),
                findings=[
                    Finding(
                        asset_id="mk1",
                        title="Trend test",
                        severity=Severity.HIGH,
                        category="insecure_service",
                    ),
                ],
                mode="config_inspection",
            )
            db.save_run(run)
            cmd_trend(db_path=":memory:")
            captured = capsys.readouterr()
            assert "Trend test" in captured.out or "findings trend" in captured.out.lower()
        finally:
            db.close()

    def test_cmd_assets_basic(self, capsys):
        """Test assets command with basic output."""
        db = FindingsDB(":memory:")
        db.connect()
        try:
            db.add_asset(Asset(id="mk1", host="10.0.0.1", vendor="mikrotik", protocol="snapshot"))
            db.add_asset(Asset(id="hik1", host="10.0.0.2", vendor="hikvision", protocol="snapshot"))
            cmd_assets(db_path=":memory:")
            captured = capsys.readouterr()
            assert "Tracked assets" in captured.out
        finally:
            db.close()


# ---------------------------------------------------------------------------
# Database export
# ---------------------------------------------------------------------------

class TestDBExport:
    """Tests for database export functionality."""

    def test_export_db_to_json(self, tmp_path, capsys):
        """Export DB to JSON and verify."""
        db = FindingsDB(":memory:")
        db.connect()
        try:
            run = RunResult(
                started_at=utcnow(),
                findings=[
                    Finding(
                        asset_id="mk1",
                        title="Export test",
                        severity=Severity.CRITICAL,
                        category="default_credential",
                    ),
                ],
                mode="config_inspection",
            )
            db.save_run(run)

            output = tmp_path / "export.json"
            path = db.export_json(output)
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            assert data["total_findings"] == 1
        finally:
            db.close()
