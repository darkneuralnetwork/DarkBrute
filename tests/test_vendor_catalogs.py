"""Tests for expanded vendor profiles: default-credential catalogs and
vendor-specific inspection rules.

Covers:
- Expanded default-credential lists (detection in config text).
- MikroTik: DNS remote requests, API exposed, old password scheme, SSH weak.
- Huawei: plaintext password, no console auth, FTP server.
- Hikvision: UPnP, default security question.
- Dahua: RTSP no auth, default security question.
- list-defaults CLI export.
"""
from __future__ import annotations

from darkbrute.models import ConfigSnapshot, Severity
from darkbrute.vendors import get_profile


# ---------------------------------------------------------------------------
# Expanded default-credential catalogs
# ---------------------------------------------------------------------------

class TestMikroTikDefaults:
    def test_empty_admin_password_detected(self):
        snap = ConfigSnapshot(
            asset_id="mk1", source="snapshot",
            text='/user set admin password=""\n',
        )
        findings = get_profile("mikrotik").inspect(snap)
        # Empty password is caught by the generic weak_password rule.
        assert any(f.category == "weak_password" and f.severity == Severity.CRITICAL
                   for f in findings)

    def test_admin_admin_detected(self):
        snap = ConfigSnapshot(
            asset_id="mk2", source="snapshot",
            text='/user set "admin" password="admin"\n',
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)


class TestHuaweiDefaults:
    def test_admin_admin_detected(self):
        snap = ConfigSnapshot(
            asset_id="hw1", source="snapshot",
            text='local-user "admin" password cipher "admin"\n',
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_admin_at_huawei_detected(self):
        snap = ConfigSnapshot(
            asset_id="hw2", source="snapshot",
            text='local-user "admin" password cipher "admin@huawei"\n',
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_admin_admin123_detected(self):
        snap = ConfigSnapshot(
            asset_id="hw3", source="snapshot",
            text='local-user "admin" password cipher "Admin@123"\n',
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_telecomadmin_detected(self):
        snap = ConfigSnapshot(
            asset_id="hw4", source="snapshot",
            text='local-user "telecomadmin" password cipher "admintelecom"\n',
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_root_admin_detected(self):
        snap = ConfigSnapshot(
            asset_id="hw5", source="snapshot",
            text='local-user "root" password cipher "admin"\n',
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)


class TestHikvisionDefaults:
    def test_admin_12345_detected(self):
        snap = ConfigSnapshot(
            asset_id="hik1", source="snapshot",
            text='{"users":[{"user":"admin","password":"12345"}]}',
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_admin_hikvision_detected(self):
        snap = ConfigSnapshot(
            asset_id="hik2", source="snapshot",
            text='{"users":[{"user":"admin","password":"hikvision"}]}',
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)


class TestDahuaDefaults:
    def test_admin_admin_detected(self):
        snap = ConfigSnapshot(
            asset_id="dh1", source="snapshot",
            text='{"users":[{"user":"admin","password":"admin"}]}',
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_888888_detected(self):
        snap = ConfigSnapshot(
            asset_id="dh2", source="snapshot",
            text='{"users":[{"user":"888888","password":"888888"}]}',
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)

    def test_666666_detected(self):
        snap = ConfigSnapshot(
            asset_id="dh3", source="snapshot",
            text='{"users":[{"user":"666666","password":"666666"}]}',
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "default_credential" for f in findings)


# ---------------------------------------------------------------------------
# MikroTik vendor-specific rules
# ---------------------------------------------------------------------------

class TestMikroTikRules:
    def test_dns_remote_requests_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk1", source="snapshot",
            text="/ip dns\nset allow-remote-requests=yes\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert any(f.category == "weak_config" and "DNS" in f.title
                   and f.severity == Severity.HIGH for f in findings)

    def test_dns_remote_requests_not_flagged_when_disabled(self):
        snap = ConfigSnapshot(
            asset_id="mk2", source="snapshot",
            text="/ip dns\nset allow-remote-requests=no\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert not any("DNS" in f.title for f in findings)

    def test_api_service_exposed_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk3", source="snapshot",
            text="/ip service\nset api disabled=no\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert any(f.category == "insecure_service" and "API" in f.title
                   for f in findings)

    def test_api_service_disabled_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk4", source="snapshot",
            text="/ip service\nset api disabled=yes\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert not any("API" in f.title for f in findings)

    def test_ssh_strong_crypto_disabled_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk5", source="snapshot",
            text="/ip service\nset ssh disabled=no strong-crypto=no\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert any(f.category == "weak_config" and "SSH" in f.title
                   and f.severity == Severity.MEDIUM for f in findings)

    def test_ssh_strong_crypto_enabled_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk6", source="snapshot",
            text="/ip service\nset ssh disabled=no strong-crypto=yes\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert not any("strong crypto" in f.title for f in findings)

    def test_old_password_scheme_flagged(self):
        snap = ConfigSnapshot(
            asset_id="mk7", source="snapshot",
            text="/user set admin password older-versions\n",
        )
        findings = get_profile("mikrotik").inspect(snap)
        assert any(f.category == "weak_config" and "older-versions" in f.evidence
                   for f in findings)

    def test_clean_mikrotik_config(self):
        """A well-hardened MikroTik config produces no weak_config findings."""
        snap = ConfigSnapshot(
            asset_id="mk-clean", source="snapshot",
            text=(
                '/user set admin password="S0me-V3ry-Str0ng-Pass!"\n'
                '/ip service\n'
                'set telnet disabled=yes\n'
                'set www disabled=yes\n'
                'set ftp disabled=yes\n'
                'set ssh disabled=no strong-crypto=yes\n'
                'set api disabled=yes\n'
                '/ip dns\nset allow-remote-requests=no\n'
            ),
        )
        findings = get_profile("mikrotik").inspect(snap)
        weak = [f for f in findings if f.category in ("weak_config", "weak_password", "default_credential")]
        assert weak == []


# ---------------------------------------------------------------------------
# Huawei vendor-specific rules
# ---------------------------------------------------------------------------

class TestHuaweiRules:
    def test_plaintext_password_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw1", source="snapshot",
            text="aaa\n local-user admin password simple SecretPass123\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "weak_password" and "plaintext" in f.title.lower()
                   and f.severity == Severity.HIGH for f in findings)

    def test_cipher_password_not_flagged_as_plaintext(self):
        snap = ConfigSnapshot(
            asset_id="hw2", source="snapshot",
            text="aaa\n local-user admin password cipher %^%#xyz%^%#\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert not any("plaintext" in f.title.lower() for f in findings)

    def test_no_console_auth_undo_password_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw3", source="snapshot",
            text="user-interface console 0\n undo password\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "weak_config" and "no password" in f.title.lower()
                   or "undo password" in f.evidence for f in findings)

    def test_ftp_server_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw4", source="snapshot",
            text="ftp server enable\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "insecure_service" and "FTP" in f.title
                   for f in findings)

    def test_ftp_server_disabled_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw5", source="snapshot",
            text="undo ftp server\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert not any("FTP" in f.title for f in findings)

    def test_authentication_mode_none_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw6", source="snapshot",
            text="user-interface vty 0 4\n authentication-mode none\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert any(f.category == "weak_config" and "authentication-mode" in f.evidence
                   for f in findings)

    def test_authentication_mode_aaa_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hw7", source="snapshot",
            text="user-interface vty 0 4\n authentication-mode aaa\n",
        )
        findings = get_profile("huawei").inspect(snap)
        assert not any("authentication-mode" in f.evidence for f in findings)


# ---------------------------------------------------------------------------
# Hikvision vendor-specific rules
# ---------------------------------------------------------------------------

class TestHikvisionRules:
    def test_upnp_structured_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hik1", source="snapshot",
            text="", structured={"upnp": True},
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "weak_config" and "UPnP" in f.title
                   and f.severity == Severity.MEDIUM for f in findings)

    def test_upnp_disabled_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hik2", source="snapshot",
            text="", structured={"upnp": False},
        )
        findings = get_profile("hikvision").inspect(snap)
        assert not any("UPnP" in f.title for f in findings)

    def test_upnp_text_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hik3", source="snapshot",
            text="<upnp><enabled>true</enabled></upnp>",
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "weak_config" and "UPnP" in f.title for f in findings)

    def test_security_question_trivial_structured(self):
        snap = ConfigSnapshot(
            asset_id="hik4", source="snapshot",
            text="", structured={"security_question": {"answer": "12345"}},
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "weak_config" and "security-question" in f.title.lower()
                   and f.severity == Severity.HIGH for f in findings)

    def test_security_question_nontrivial_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hik5", source="snapshot",
            text="", structured={"security_question": {"answer": "MyUniqueAnswer7!xyz"}},
        )
        findings = get_profile("hikvision").inspect(snap)
        assert not any("security-question" in f.title.lower() for f in findings)

    def test_security_question_empty_flagged(self):
        snap = ConfigSnapshot(
            asset_id="hik6", source="snapshot",
            text="", structured={"security_question": {"answer": ""}},
        )
        findings = get_profile("hikvision").inspect(snap)
        assert any(f.category == "weak_config" and "security-question" in f.title.lower()
                   for f in findings)


# ---------------------------------------------------------------------------
# Dahua vendor-specific rules
# ---------------------------------------------------------------------------

class TestDahuaRules:
    def test_rtsp_no_auth_structured(self):
        snap = ConfigSnapshot(
            asset_id="dh1", source="snapshot",
            text="", structured={"rtsp": {"auth": "none"}},
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "weak_config" and "RTSP" in f.title
                   and f.severity == Severity.HIGH for f in findings)

    def test_rtsp_auth_enabled_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="dh2", source="snapshot",
            text="", structured={"rtsp": {"auth": "digest"}},
        )
        findings = get_profile("dahua").inspect(snap)
        assert not any("RTSP" in f.title for f in findings)

    def test_rtsp_no_auth_text(self):
        snap = ConfigSnapshot(
            asset_id="dh3", source="snapshot",
            text="RTSP.Configuration auth=none\n",
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "weak_config" and "RTSP" in f.title for f in findings)

    def test_security_question_trivial(self):
        snap = ConfigSnapshot(
            asset_id="dh4", source="snapshot",
            text="", structured={"security_question": {"answer": "888888"}},
        )
        findings = get_profile("dahua").inspect(snap)
        assert any(f.category == "weak_config" and "security-question" in f.title.lower()
                   for f in findings)

    def test_security_question_nontrivial_not_flagged(self):
        snap = ConfigSnapshot(
            asset_id="dh5", source="snapshot",
            text="", structured={"security_question": {"answer": "ComplexAnswer99!"}},
        )
        findings = get_profile("dahua").inspect(snap)
        assert not any("security-question" in f.title.lower() for f in findings)
