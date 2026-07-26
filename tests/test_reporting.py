import json

from darkbrute.models import Finding, RunResult, Severity, utcnow
from darkbrute.reporting import (
    ExecutiveReporter,
    HTMLReporter,
    JSONReporter,
    prioritize,
    remediation_summary,
    write_reports,
)


def _result():
    r = RunResult(started_at=utcnow(), mode="config_inspection")
    r.finished_at = utcnow()
    r.assets_processed = 3
    r.add(Finding("a1", "Default cred", Severity.CRITICAL, "default_credential",
                  "admin:admin", "Rotate the credential."))
    r.add(Finding("a2", "Telnet", Severity.HIGH, "insecure_service", "telnet", "Disable telnet."))
    r.add(Finding("a1", "Short pw", Severity.HIGH, "weak_password", "len 3", "Lengthen password."))
    return r


def test_prioritize_critical_first():
    p = prioritize(_result().findings)
    assert p[0].severity == Severity.CRITICAL


def test_remediation_summary_dedupes():
    rs = remediation_summary(_result().findings)
    assert len(rs) == len(set(rs))
    assert any("Rotate" in r for r in rs)


def test_json_reporter_valid_json():
    doc = json.loads(JSONReporter().render(_result(), "scope1"))
    assert doc["mode"] == "config_inspection"
    assert doc["severity_counts"]["critical"] == 1
    assert doc["severity_counts"]["high"] == 2
    assert len(doc["findings"]) == 3


def test_executive_reporter_posture():
    txt = ExecutiveReporter().render(_result(), "scope1")
    assert "CRITICAL" in txt or "MODERATE" in txt
    assert "EXECUTIVE SUMMARY" in txt


def test_html_reporter_contains_findings():
    html = HTMLReporter().render(_result(), "scope1")
    assert "<table>" in html
    assert "Default cred" in html


def test_write_reports(tmp_path):
    written = write_reports(_result(), str(tmp_path), ["json", "html", "executive"], "scope1")
    assert len(written) == 3
    assert all(p.endswith((".json", ".html", ".txt")) for p in written)
