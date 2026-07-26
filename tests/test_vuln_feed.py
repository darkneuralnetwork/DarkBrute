"""Tests for the firmware/version vulnerability feed (darkbrute.vuln_feed).

Covers: version parsing, version-range matching, catalog loading, version
extraction from snapshots, and end-to-end findings through the inspector.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from darkbrute.audit import AuditLog
from darkbrute.inspectors import ConfigInspector
from darkbrute.management import ManagementCredentialStore
from darkbrute.models import Asset, ConfigSnapshot, Finding, Severity
from darkbrute.vuln_feed import (
    Vulnerability,
    VulnerabilityFeed,
    VersionRange,
    extract_version,
    load_vuln_feed,
    parse_version,
    version_eq,
    version_ge,
    version_gt,
    version_le,
    version_lt,
)


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------

class TestParseVersion:
    def test_simple(self):
        assert parse_version("5.6.6") == (5, 6, 6)

    def test_single_component(self):
        assert parse_version("5") == (5,)

    def test_two_components(self):
        assert parse_version("5.6") == (5, 6)

    def test_with_prefix(self):
        assert parse_version("V5.7.6") == (5, 7, 6)

    def test_with_suffix(self):
        assert parse_version("6.48.7 (stable)") == (6, 48, 7)

    def test_with_build(self):
        assert parse_version("v5.5.0 build 190116") == (5, 5, 0)

    def test_routeros_prefix(self):
        assert parse_version("RouterOS 6.48.7") == (6, 48, 7)

    def test_empty(self):
        assert parse_version("") is None

    def test_none(self):
        assert parse_version(None) is None  # type: ignore[arg-type]

    def test_no_digits(self):
        assert parse_version("abc") is None

    def test_none_if_no_version(self):
        assert parse_version("no version here") is None


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------

class TestVersionCompare:
    def test_eq_same(self):
        assert version_eq((5, 6, 6), (5, 6, 6))

    def test_eq_padded(self):
        assert version_eq((5, 6), (5, 6, 0))

    def test_lt(self):
        assert version_lt((5, 6, 5), (5, 6, 6))

    def test_lt_padded(self):
        assert version_lt((5, 6), (5, 6, 1))

    def test_gt(self):
        assert version_gt((5, 7), (5, 6, 9))

    def test_ge_equal(self):
        assert version_ge((5, 6, 6), (5, 6, 6))

    def test_ge_greater(self):
        assert version_ge((5, 7), (5, 6))

    def test_le_equal(self):
        assert version_le((5, 6, 6), (5, 6, 6))

    def test_le_less(self):
        assert version_le((5, 6, 5), (5, 6, 6))


# ---------------------------------------------------------------------------
# Version range matching
# ---------------------------------------------------------------------------

class TestVersionRange:
    def test_any(self):
        r = VersionRange.parse("*")
        assert r.matches((1, 0, 0))
        assert r.matches((99, 99))

    def test_exact(self):
        r = VersionRange.parse("5.6.6")
        assert r.matches((5, 6, 6))
        assert not r.matches((5, 6, 5))
        assert not r.matches((5, 6, 7))

    def test_exact_padded(self):
        r = VersionRange.parse("5.6")
        assert r.matches((5, 6, 0))
        assert r.matches((5, 6))

    def test_min_inclusive(self):
        r = VersionRange.parse(">=5.0")
        assert not r.matches((4, 9, 9))
        assert r.matches((5, 0, 0))
        assert r.matches((6, 0))

    def test_min_exclusive(self):
        r = VersionRange.parse(">5.0")
        assert not r.matches((5, 0, 0))
        assert r.matches((5, 0, 1))
        assert r.matches((6, 0))

    def test_max_exclusive(self):
        r = VersionRange.parse("<5.6.6")
        assert r.matches((5, 6, 5))
        assert not r.matches((5, 6, 6))
        assert not r.matches((5, 7))

    def test_max_inclusive(self):
        r = VersionRange.parse("<=5.6.6")
        assert r.matches((5, 6, 5))
        assert r.matches((5, 6, 6))
        assert not r.matches((5, 6, 7))

    def test_bounded_range(self):
        r = VersionRange.parse(">=5.0,<5.6.6")
        assert not r.matches((4, 9))
        assert r.matches((5, 0))
        assert r.matches((5, 6, 5))
        assert not r.matches((5, 6, 6))
        assert not r.matches((6, 0))

    def test_bounded_range_max_inclusive(self):
        r = VersionRange.parse(">=5.0,<=5.6.6")
        assert r.matches((5, 6, 6))
        assert not r.matches((5, 6, 7))

    def test_bounded_range_min_exclusive(self):
        r = VersionRange.parse(">5.0,<6.0")
        assert not r.matches((5, 0))
        assert r.matches((5, 5))
        assert not r.matches((6, 0))

    def test_mikrotik_cve_range(self):
        # CVE-2018-14847: >=6.29,<6.42.7
        r = VersionRange.parse(">=6.29,<6.42.7")
        assert not r.matches((6, 28))
        assert r.matches((6, 29))
        assert r.matches((6, 42, 6))
        assert not r.matches((6, 42, 7))
        assert not r.matches((6, 43))

    def test_hikvision_cve_range(self):
        # CVE-2017-7921: <5.4.0
        r = VersionRange.parse("<5.4.0")
        assert r.matches((5, 3, 9))
        assert r.matches((5, 0))
        assert not r.matches((5, 4, 0))
        assert not r.matches((5, 5))

    def test_invalid_empty(self):
        with pytest.raises(ValueError):
            VersionRange.parse("")

    def test_invalid_version(self):
        with pytest.raises(ValueError):
            VersionRange.parse(">=abc")

    def test_invalid_range_three_parts(self):
        with pytest.raises(ValueError):
            VersionRange.parse(">=5.0,<6.0,<7.0")

    def test_str_any(self):
        assert str(VersionRange.parse("*")) == "*"

    def test_str_exact(self):
        assert str(VersionRange.parse("5.6.6")) == "5.6.6"

    def test_str_min_inclusive(self):
        assert str(VersionRange.parse(">=5.0")) == ">=5.0"

    def test_str_min_exclusive(self):
        assert str(VersionRange.parse(">5.0")) == ">5.0"

    def test_str_max_exclusive(self):
        assert str(VersionRange.parse("<5.6.6")) == "<5.6.6"

    def test_str_max_inclusive(self):
        assert str(VersionRange.parse("<=5.6.6")) == "<=5.6.6"

    def test_str_bounded_range(self):
        assert str(VersionRange.parse(">=5.0,<5.6.6")) == ">=5.0,<5.6.6"

    def test_str_roundtrip(self):
        for expr in ("*", "5.6.6", ">=5.0", "<5.6.6", ">=5.0,<5.6.6", ">5.0,<=6.0"):
            assert str(VersionRange.parse(expr)) == expr


# ---------------------------------------------------------------------------
# Catalog loading
# ---------------------------------------------------------------------------

class TestLoadVulnFeed:
    def test_load_example_catalog(self):
        path = Path("config/vuln_catalog.example.yaml")
        feed = load_vuln_feed(path)
        assert not feed.empty
        assert feed.catalog_version == "2026-07"
        vendors = {e.vendor for e in feed.entries}
        assert "mikrotik" in vendors
        assert "hikvision" in vendors
        assert "dahua" in vendors
        assert "huawei" in vendors

    def test_load_nonexistent_returns_empty(self):
        feed = load_vuln_feed("/nonexistent/path/catalog.yaml")
        assert feed.empty
        assert feed.entries == []

    def test_load_minimal_catalog(self, tmp_path):
        p = tmp_path / "catalog.yaml"
        p.write_text(
            "catalog_version: 'test'\n"
            "source: 'test'\n"
            "vulnerabilities:\n"
            "  - id: CVE-TEST-001\n"
            "    vendor: mikrotik\n"
            "    title: 'Test vuln'\n"
            "    severity: high\n"
            "    affected_versions: '>=5.0,<6.0'\n"
            "    evidence: 'test evidence'\n"
            "    remediation: 'upgrade'\n",
            encoding="utf-8",
        )
        feed = load_vuln_feed(p)
        assert len(feed.entries) == 1
        e = feed.entries[0]
        assert e.id == "CVE-TEST-001"
        assert e.vendor == "mikrotik"
        assert e.severity == Severity.HIGH
        assert e.evidence == "test evidence"

    def test_load_skips_malformed_entries(self, tmp_path):
        p = tmp_path / "catalog.yaml"
        p.write_text(
            "vulnerabilities:\n"
            "  - id: CVE-GOOD\n"
            "    vendor: mikrotik\n"
            "    title: 'Good'\n"
            "    severity: high\n"
            "    affected_versions: '>=5.0'\n"
            "  - id: CVE-BAD\n"
            "    vendor: mikrotik\n"
            "    title: 'Bad'\n"
            "    severity: bogus\n"
            "    affected_versions: '*'\n"
            "  - id: CVE-NOVENDOR\n"
            "    title: 'No vendor'\n"
            "    severity: high\n"
            "    affected_versions: '*'\n",
            encoding="utf-8",
        )
        feed = load_vuln_feed(p)
        assert len(feed.entries) == 1
        assert feed.entries[0].id == "CVE-GOOD"

    def test_load_missing_id_raises(self, tmp_path):
        p = tmp_path / "catalog.yaml"
        p.write_text(
            "vulnerabilities:\n"
            "  - vendor: mikrotik\n"
            "    title: 'No ID'\n"
            "    severity: high\n"
            "    affected_versions: '*'\n",
            encoding="utf-8",
        )
        feed = load_vuln_feed(p)
        assert feed.empty  # malformed entry skipped

    def test_load_empty_file(self, tmp_path):
        p = tmp_path / "empty.yaml"
        p.write_text("", encoding="utf-8")
        feed = load_vuln_feed(p)
        assert feed.empty


# ---------------------------------------------------------------------------
# Feed matching
# ---------------------------------------------------------------------------

class TestFeedMatching:
    def _make_feed(self) -> VulnerabilityFeed:
        return VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-A", vendor="mikrotik", title="Vuln A",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse(">=6.29,<6.42.7"),
            ),
            Vulnerability(
                id="CVE-B", vendor="mikrotik", title="Vuln B",
                severity=Severity.HIGH,
                affected_versions=VersionRange.parse(">=6.42.7,<6.44"),
            ),
            Vulnerability(
                id="CVE-C", vendor="hikvision", title="Vuln C",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse("<5.4.0"),
            ),
        ])

    def test_match_within_range(self):
        feed = self._make_feed()
        matches = feed.match("mikrotik", "6.30")
        assert len(matches) == 1
        assert matches[0].id == "CVE-A"

    def test_match_upper_bound_excluded(self):
        feed = self._make_feed()
        matches = feed.match("mikrotik", "6.42.7")
        assert len(matches) == 1
        assert matches[0].id == "CVE-B"

    def test_match_no_match(self):
        feed = self._make_feed()
        assert feed.match("mikrotik", "7.0") == []

    def test_match_wrong_vendor(self):
        feed = self._make_feed()
        assert feed.match("huawei", "6.30") == []

    def test_match_invalid_version(self):
        feed = self._make_feed()
        assert feed.match("mikrotik", "notaversion") == []

    def test_match_vendor_case_insensitive(self):
        feed = self._make_feed()
        assert len(feed.match("MikroTik", "6.30")) == 1

    def test_findings_for(self):
        feed = self._make_feed()
        findings = feed.findings_for("rt1", "mikrotik", "6.30")
        assert len(findings) == 1
        f = findings[0]
        assert f.asset_id == "rt1"
        assert f.severity == Severity.CRITICAL
        assert f.category == "vulnerable_firmware"
        assert "6.30" in f.evidence
        assert "CVE-A" in f.evidence

    def test_findings_for_multiple_matches(self):
        feed = self._make_feed()
        # No version matches both CVE-A and CVE-B simultaneously (ranges are
        # adjacent), but test with a feed that has overlapping ranges.
        feed2 = VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-X", vendor="mikrotik", title="X",
                severity=Severity.HIGH,
                affected_versions=VersionRange.parse(">=5.0"),
            ),
            Vulnerability(
                id="CVE-Y", vendor="mikrotik", title="Y",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse("*"),
            ),
        ])
        findings = feed2.findings_for("rt1", "mikrotik", "5.5")
        assert len(findings) == 2

    def test_empty_feed(self):
        feed = VulnerabilityFeed()
        assert feed.empty
        assert feed.match("mikrotik", "6.0") == []
        assert feed.findings_for("rt1", "mikrotik", "6.0") == []


# ---------------------------------------------------------------------------
# Version extraction from snapshots
# ---------------------------------------------------------------------------

class TestExtractVersion:
    def test_mikrotik_text_version_colon(self):
        snap = ConfigSnapshot(
            asset_id="rt1", source="snapshot",
            text="# RouterOS config\nversion: 6.48.7 (stable)\n",
        )
        assert extract_version(snap, "mikrotik") == "6.48.7"

    def test_mikrotik_text_version_equals(self):
        snap = ConfigSnapshot(
            asset_id="rt1", source="snapshot",
            text="/system resource\nset version=6.42.7\n",
        )
        assert extract_version(snap, "mikrotik") == "6.42.7"

    def test_mikrotik_text_routeros_prefix(self):
        snap = ConfigSnapshot(
            asset_id="rt1", source="snapshot",
            text="RouterOS 6.48.7\n",
        )
        assert extract_version(snap, "mikrotik") == "6.48.7"

    def test_hikvision_xml_firmware(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="snapshot",
            text="<deviceInfo><firmwareVersion>V5.3.5</firmwareVersion></deviceInfo>",
        )
        assert extract_version(snap, "hikvision") == "V5.3.5"

    def test_hikvision_structured_firmware(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="api",
            text="...",
            structured={"firmware": {"version": "5.5.0", "model": "DS-2CD"}},
        )
        assert extract_version(snap, "hikvision") == "5.5.0"

    def test_structured_takes_precedence(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="api",
            text="<firmwareVersion>5.3.5</firmwareVersion>",
            structured={"firmware": {"version": "5.5.0"}},
        )
        assert extract_version(snap, "hikvision") == "5.5.0"

    def test_huawei_vrp(self):
        snap = ConfigSnapshot(
            asset_id="sw1", source="snapshot",
            text="VRP (R) software, Version 5.170 (S5300 V200R005C00)\n",
        )
        ver = extract_version(snap, "huawei")
        assert ver is not None
        assert parse_version(ver) == (5, 170)

    def test_huawei_software_version(self):
        snap = ConfigSnapshot(
            asset_id="sw1", source="snapshot",
            text="software version: V200R005C00\n",
        )
        ver = extract_version(snap, "huawei")
        assert ver is not None

    def test_dahua_firmware(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="snapshot",
            text='firmwareVersion="2.800.0000000.10"\n',
        )
        ver = extract_version(snap, "dahua")
        assert ver is not None
        assert parse_version(ver)[:2] == (2, 800)

    def test_no_version_in_text(self):
        snap = ConfigSnapshot(
            asset_id="rt1", source="snapshot",
            text="/user\nset admin group=full\n",
        )
        assert extract_version(snap, "mikrotik") is None

    def test_empty_text(self):
        snap = ConfigSnapshot(asset_id="rt1", source="snapshot")
        assert extract_version(snap, "mikrotik") is None

    def test_unknown_vendor(self):
        snap = ConfigSnapshot(
            asset_id="x", source="snapshot",
            text="version: 1.0\n",
        )
        assert extract_version(snap, "unknownvendor") is None

    def test_structured_no_firmware_key(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="api",
            text="version: 5.0\n",
            structured={"users": [{"user": "admin"}]},
        )
        # Falls back to text regex.
        assert extract_version(snap, "mikrotik") == "5.0"

    def test_structured_firmware_not_dict(self):
        snap = ConfigSnapshot(
            asset_id="cam1", source="api",
            text="version: 5.0\n",
            structured={"firmware": "not a dict"},
        )
        # Falls back to text regex.
        assert extract_version(snap, "mikrotik") == "5.0"


# ---------------------------------------------------------------------------
# End-to-end: inspector + vuln feed
# ---------------------------------------------------------------------------

class TestInspectorVulnFeed:
    def _audit(self):
        return AuditLog("/tmp/test-vuln-audit.log", actor="test")

    def test_inspector_produces_vuln_finding(self, tmp_path):
        """A MikroTik snapshot with a vulnerable version → vuln finding."""
        from darkbrute.protocols import get_adapter

        snap_file = tmp_path / "rt1.rsc"
        snap_file.write_text(
            "# RouterOS config\n"
            "version: 6.40\n"
            "/user\n"
            'set "admin" group=full\n'
            "/ip service\n"
            "set telnet disabled=no\n",
            encoding="utf-8",
        )
        feed = VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-2018-14847", vendor="mikrotik",
                title="Winbox arbitrary file read",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse(">=6.29,<6.42.7"),
                fix_version="6.42.7",
                evidence="Winbox arbitrary file read",
                remediation="Upgrade to 6.42.7+",
            ),
        ])
        inspector = ConfigInspector(self._audit(), vuln_feed=feed)
        asset = Asset(
            id="rt1", host="10.0.0.1", vendor="mikrotik", protocol="snapshot",
            port=0, management={"snapshot_file": str(snap_file)},
        )
        import asyncio
        findings = asyncio.run(inspector.inspect(asset))
        cats = {f.category for f in findings}
        assert "vulnerable_firmware" in cats
        vuln = [f for f in findings if f.category == "vulnerable_firmware"][0]
        assert "CVE-2018-14847" in vuln.evidence
        assert "6.40" in vuln.evidence
        assert vuln.severity == Severity.CRITICAL

    def test_inspector_no_finding_for_non_vulnerable_version(self, tmp_path):
        """A MikroTik snapshot with a patched version → no vuln finding."""
        snap_file = tmp_path / "rt2.rsc"
        snap_file.write_text(
            "# RouterOS config\n"
            "version: 6.45\n"
            '/user\nset "admin" group=full\n',
            encoding="utf-8",
        )
        feed = VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-2018-14847", vendor="mikrotik",
                title="Winbox arbitrary file read",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse(">=6.29,<6.42.7"),
            ),
        ])
        inspector = ConfigInspector(self._audit(), vuln_feed=feed)
        asset = Asset(
            id="rt2", host="10.0.0.2", vendor="mikrotik", protocol="snapshot",
            port=0, management={"snapshot_file": str(snap_file)},
        )
        import asyncio
        findings = asyncio.run(inspector.inspect(asset))
        cats = {f.category for f in findings}
        assert "vulnerable_firmware" not in cats

    def test_inspector_no_feed_no_vuln_findings(self, tmp_path):
        """With no feed configured, no vuln findings are produced."""
        snap_file = tmp_path / "rt3.rsc"
        snap_file.write_text(
            "# RouterOS config\nversion: 6.40\n",
            encoding="utf-8",
        )
        inspector = ConfigInspector(self._audit())
        asset = Asset(
            id="rt3", host="10.0.0.3", vendor="mikrotik", protocol="snapshot",
            port=0, management={"snapshot_file": str(snap_file)},
        )
        import asyncio
        findings = asyncio.run(inspector.inspect(asset))
        assert not any(f.category == "vulnerable_firmware" for f in findings)

    def test_inspector_no_version_no_vuln_finding(self, tmp_path):
        """A snapshot with no extractable version → no vuln finding."""
        snap_file = tmp_path / "rt4.rsc"
        snap_file.write_text(
            "# RouterOS config\n/user\nset admin group=full\n",
            encoding="utf-8",
        )
        feed = VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-X", vendor="mikrotik", title="X",
                severity=Severity.HIGH,
                affected_versions=VersionRange.parse("*"),
            ),
        ])
        inspector = ConfigInspector(self._audit(), vuln_feed=feed)
        asset = Asset(
            id="rt4", host="10.0.0.4", vendor="mikrotik", protocol="snapshot",
            port=0, management={"snapshot_file": str(snap_file)},
        )
        import asyncio
        findings = asyncio.run(inspector.inspect(asset))
        assert not any(f.category == "vulnerable_firmware" for f in findings)

    def test_inspector_multiple_vuln_findings(self, tmp_path):
        """Multiple matching catalog entries → multiple findings."""
        snap_file = tmp_path / "rt5.rsc"
        snap_file.write_text(
            "# RouterOS config\nversion: 6.35\n",
            encoding="utf-8",
        )
        feed = VulnerabilityFeed(entries=[
            Vulnerability(
                id="CVE-A", vendor="mikrotik", title="A",
                severity=Severity.CRITICAL,
                affected_versions=VersionRange.parse(">=6.29,<6.42.7"),
            ),
            Vulnerability(
                id="CVE-B", vendor="mikrotik", title="B",
                severity=Severity.HIGH,
                affected_versions=VersionRange.parse(">=6.30,<6.40"),
            ),
            Vulnerability(
                id="CVE-C", vendor="mikrotik", title="C (not matched)",
                severity=Severity.LOW,
                affected_versions=VersionRange.parse(">=7.0"),
            ),
        ])
        inspector = ConfigInspector(self._audit(), vuln_feed=feed)
        asset = Asset(
            id="rt5", host="10.0.0.5", vendor="mikrotik", protocol="snapshot",
            port=0, management={"snapshot_file": str(snap_file)},
        )
        import asyncio
        findings = asyncio.run(inspector.inspect(asset))
        vuln = [f for f in findings if f.category == "vulnerable_firmware"]
        assert len(vuln) == 2
        ids = {f.evidence for f in vuln}
        assert any("CVE-A" in e for e in ids)
        assert any("CVE-B" in e for e in ids)
        assert not any("CVE-C" in e for e in ids)


# ---------------------------------------------------------------------------
# Integration: load example catalog + match against known versions
# ---------------------------------------------------------------------------

class TestExampleCatalogIntegration:
    def test_mikrotik_vulnerable_version_matches(self):
        feed = load_vuln_feed("config/vuln_catalog.example.yaml")
        matches = feed.match("mikrotik", "6.35")
        assert len(matches) >= 1
        ids = {m.id for m in matches}
        assert "CVE-2018-14847" in ids

    def test_mikrotik_patched_version_no_match(self):
        feed = load_vuln_feed("config/vuln_catalog.example.yaml")
        matches = feed.match("mikrotik", "6.45")
        # 6.45 is >=6.42.7 and <6.44? No — 6.45 >= 6.44, so CVE-2019-3929
        # (>=6.42.7,<6.44) does not match either.
        assert matches == []

    def test_hikvision_old_version_matches(self):
        feed = load_vuln_feed("config/vuln_catalog.example.yaml")
        matches = feed.match("hikvision", "5.3.0")
        ids = {m.id for m in matches}
        assert "CVE-2017-7921" in ids
        assert "CVE-2021-36260" in ids  # wildcard match

    def test_dahua_matches_wildcard(self):
        feed = load_vuln_feed("config/vuln_catalog.example.yaml")
        matches = feed.match("dahua", "2.800")
        assert len(matches) >= 1
        ids = {m.id for m in matches}
        assert "CVE-2021-33044" in ids
