from darkbrute.models import ConfigSnapshot, Severity
from darkbrute.synthesis import parse_hikvision_users_xml, synthesize_camera, synthesize_routeros
from darkbrute.vendors import get_profile


# ---- synthesize_routeros ----

def test_routeros_synthesis_includes_users_and_services():
    text, structured = synthesize_routeros(
        users=[{"name": "admin", "group": "full"}],
        services=[
            {"name": "telnet", "disabled": False},
            {"name": "www", "disabled": False},
            {"name": "ssh", "disabled": False, "strong-crypto": False},
        ],
        snmp=[{"enabled": True, "community": "public"}],
        communities=[],
    )
    assert "admin" in text
    assert "telnet" in text and "disabled=no" in text
    assert "www" in text
    assert "strong-crypto=no" in text
    assert "community=public" in text
    assert structured["services"]["telnet"] is True
    assert structured["users"][0]["user"] == "admin"
    assert structured["snmp"]["community"] == "public"


def test_routeros_synthesis_community_path():
    text, structured = synthesize_routeros(
        users=[], services=[], snmp=[{"enabled": True}],
        communities=[{"name": "public"}],
    )
    assert "/snmp community set public" in text
    assert structured["snmp"]["community"] == "public"


def test_routeros_synthesis_disabled_services():
    text, structured = synthesize_routeros(
        users=[],
        services=[{"name": "telnet", "disabled": True}],
        snmp=[], communities=[],
    )
    assert "disabled=yes" in text
    assert structured["services"]["telnet"] is False


def test_synthesized_routeros_triggers_inspector_rules():
    """The synthesized text must trigger the inspector's rules."""
    text, structured = synthesize_routeros(
        users=[{"name": "admin", "group": "full"}],
        services=[
            {"name": "telnet", "disabled": False},
            {"name": "www", "disabled": False},
        ],
        snmp=[{"enabled": True, "community": "public"}],
        communities=[],
    )
    snap = ConfigSnapshot(asset_id="mk-live", source="api", text=text, structured=structured)
    findings = get_profile("mikrotik").inspect(snap)
    cats = {f.category for f in findings}
    assert "insecure_service" in cats   # telnet + www
    assert "weak_snmp" in cats          # public


def test_clean_routeros_synthesis_no_findings():
    text, structured = synthesize_routeros(
        users=[{"name": "netadmin", "group": "full"}],
        services=[
            {"name": "telnet", "disabled": True},
            {"name": "www", "disabled": True},
            {"name": "ssh", "disabled": False, "strong-crypto": True},
        ],
        snmp=[{"enabled": True, "community": "S0meR4nd0mC0mpl3x"}],
        communities=[],
    )
    snap = ConfigSnapshot(asset_id="mk-clean", source="api", text=text, structured=structured)
    findings = get_profile("mikrotik").inspect(snap)
    cats = {f.category for f in findings}
    assert "weak_snmp" not in cats
    assert "insecure_service" not in cats


# ---- parse_hikvision_users_xml ----

def test_parse_hikvision_users_namespaced():
    xml = """<?xml version="1.0"?>
<UserList xmlns="http://www.hikvision.com/ver20/XMLSchema">
  <User>
    <userName>admin</userName>
    <userLevel>administrator</userLevel>
  </User>
  <User>
    <userName>operator</userName>
    <userLevel>operator</userLevel>
  </User>
</UserList>"""
    users = parse_hikvision_users_xml(xml)
    assert len(users) == 2
    assert users[0]["user"] == "admin"
    assert users[0]["level"] == "administrator"
    assert users[1]["user"] == "operator"


def test_parse_hikvision_users_invalid_xml():
    assert parse_hikvision_users_xml("not xml") == []


def test_parse_hikvision_users_empty():
    assert parse_hikvision_users_xml("<Users/>") == []


# ---- synthesize_camera ----

def test_synthesize_camera_includes_users_and_raw_xml():
    users = [{"user": "admin", "level": "administrator"}]
    raw = "<configuration><telnet>true</telnet></configuration>"
    text, structured = synthesize_camera(users, raw_xml=raw)
    assert "user=admin" in text
    assert "telnet" in text  # from raw XML
    assert structured["users"][0]["user"] == "admin"


def test_synthesized_camera_triggers_service_detection():
    """Camera raw XML with telnet should trigger insecure_service."""
    raw = "<config><services><telnet>true</telnet><http>true</http></services></config>"
    text, structured = synthesize_camera([], raw_xml=raw)
    snap = ConfigSnapshot(asset_id="hik-live", source="api", text=text, structured=structured)
    findings = get_profile("hikvision").inspect(snap)
    # The vendor profile's insecure_services tokens include "telnet" and "http".
    cats = {f.category for f in findings}
    assert "insecure_service" in cats
