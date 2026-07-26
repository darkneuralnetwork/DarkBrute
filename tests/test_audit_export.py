from darkbrute.audit import export_audit

EVENTS = [
    {
        "timestamp": "2026-07-13T12:00:00+00:00",
        "actor": "tester",
        "action": "inspect_start",
        "target": "mk1",
        "detail": "10.0.0.2",
    },
    {
        "timestamp": "2026-07-13T12:00:01+00:00",
        "actor": "tester",
        "action": "credential_attempt",
        "target": "mk1",
        "detail": "user=admin result=accepted",
        "attempt_index": 2,
    },
    {
        "timestamp": "2026-07-13T12:00:02+00:00",
        "actor": "tester",
        "action": "credential_attempt",
        "target": "mk1",
        "detail": "user=admin result=rejected",
        "attempt_index": 1,
    },
]


def test_jsonl_export_one_line_per_event():
    out = export_audit(EVENTS, "jsonl")
    lines = out.splitlines()
    assert len(lines) == 3
    import json
    assert json.loads(lines[0])["action"] == "inspect_start"


def test_cef_export_format():
    out = export_audit(EVENTS, "cef")
    lines = out.splitlines()
    assert len(lines) == 3
    assert all(line.startswith("CEF:0|DarkBrute|DarkBrute|0.1|") for line in lines)
    # Accepted credential attempt must be high severity (10).
    accepted = [l for l in lines if "result=accepted" in l]
    assert accepted
    parts = accepted[0].split("|")
    assert parts[6] == "10"
    # Attempt index carried as cn1 with label.
    assert "cn1=2 cn1Label=attempt_index" in accepted[0]


def test_cef_rejected_attempt_medium_severity():
    out = export_audit(EVENTS, "cef")
    rejected = [l for l in out.splitlines() if "result=rejected" in l]
    assert rejected
    assert rejected[0].split("|")[6] == "7"


def test_unknown_format_raises():
    import pytest
    with pytest.raises(ValueError):
        export_audit(EVENTS, "xml")
