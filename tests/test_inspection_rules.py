from darkbrute.models import ConfigSnapshot, Severity
from darkbrute.vendors import get_profile


def test_snmp_public_community_text_detected():
    snap = ConfigSnapshot(
        asset_id="mk1", source="snapshot",
        text="/snmp community set public\n/snmp set enabled=yes",
    )
    findings = get_profile("mikrotik").inspect(snap)
    assert any(f.category == "weak_snmp" and f.severity == Severity.HIGH for f in findings)


def test_snmp_private_community_text_detected():
    snap = ConfigSnapshot(
        asset_id="hw1", source="snapshot",
        text="snmp-agent community read private",
    )
    findings = get_profile("huawei").inspect(snap)
    assert any(f.category == "weak_snmp" for f in findings)


def test_structured_services_telnet_and_http_detected():
    snap = ConfigSnapshot(
        asset_id="hik1", source="snapshot",
        text="",
        structured={"services": {"telnet": True, "http": True, "https": False}},
    )
    findings = get_profile("hikvision").inspect(snap)
    cats = {f.category for f in findings}
    assert "insecure_service" in cats
    # Both telnet (HIGH) and plaintext http (MEDIUM) expected.
    titles = " ".join(f.title for f in findings)
    assert "telnet" in titles.lower()
    assert "http" in titles.lower()


def test_structured_https_only_not_flagged():
    snap = ConfigSnapshot(
        asset_id="hik2", source="snapshot",
        text="",
        structured={"services": {"telnet": False, "http": False, "https": True}},
    )
    findings = get_profile("hikvision").inspect(snap)
    assert not any(f.category == "insecure_service" for f in findings)


def test_structured_snmp_community_detected():
    snap = ConfigSnapshot(
        asset_id="hik3", source="snapshot",
        text="",
        structured={"snmp": {"community": "public"}},
    )
    findings = get_profile("hikvision").inspect(snap)
    assert any(f.category == "weak_snmp" for f in findings)


def test_clean_mikrotik_config_no_snmp_finding():
    snap = ConfigSnapshot(
        asset_id="mk2", source="snapshot",
        text='/user set admin password="A-Very-Strong-Unique-Passphrase-2026!"\n'
             '/snmp community set S0meR4nd0mC0mpl3xStr1ng\n'
             '/ ip service disable telnet\n',
    )
    findings = get_profile("mikrotik").inspect(snap)
    assert not any(f.category == "weak_snmp" for f in findings)
