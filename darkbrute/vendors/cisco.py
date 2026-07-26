"""Cisco IOS/IOS-XE vendor profile.

Supports RouterOS-style config inspection with Cisco-specific rules.
Cisco devices typically use SSH for management (IOS/IOS-XE), though
some older models use Telnet or HTTP.
"""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class CiscoIOSProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Cisco",
            # Cisco defaults vary by platform. These are the most common:
            default_credentials=[
                ("admin", "admin"),
                ("cisco", "cisco"),
                ("admin", "cisco"),
                ("root", "cisco123"),
                ("cisco", "cisco123"),
                ("admin", "Cisco123"),
            ],
            insecure_services=[
                ("telnet", "telnet enabled", Severity.HIGH),
                ("http", "plaintext HTTP enabled", Severity.MEDIUM),
                ("ftp", "FTP enabled", Severity.HIGH),
                ("snmp public", "SNMP with public community", Severity.HIGH),
            ],
            rules=[
                self._rule_ssh_weak,
                self._rule_vty_password,
                self._rule_radius_tacacs,
                self._rule_logging,
            ],
        )

    @staticmethod
    def _rule_ssh_weak(snapshot: ConfigSnapshot) -> list[Finding]:
        """SSH v1 or weak crypto detected."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "ip ssh version 1" in low or "ssh version 1" in low:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="SSHv1 in use (weak encryption, susceptible to MITM)",
                severity=Severity.HIGH,
                category="weak_config",
                evidence="ip ssh version 1",
                remediation="Upgrade to SSHv2: ip ssh version 2.",
            ))
        if "ip ssh server" in low and "ip ssh authentication-retries" in low:
            retries = re.search(r"ip ssh authentication-retries\s+(\d+)", low)
            if retries and int(retries.group(1)) > 3:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title=f"High SSH authentication retries ({retries.group(1)}): brute-force risk",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence=f"ip ssh authentication-retries {retries.group(1)}",
                    remediation="Reduce SSH authentication retries: ip ssh authentication-retries 3.",
                ))
        return out

    @staticmethod
    def _rule_vty_password(snapshot: ConfigSnapshot) -> list[Finding]:
        """VTY lines without password (console accessible)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        # Match: line vty 0 4 ... no password
        if re.search(r"line\s+vty\s+\d+\s+\d+.*password\s+none", low) or \
           re.search(r"line\s+vty\s+\d+\s+\d+\n[^\n]*\n[^\n]*no\s+password", low, re.DOTALL):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="VTY lines with no password (remote login without auth)",
                severity=Severity.HIGH,
                category="weak_config",
                evidence="line vty with no password",
                remediation="Set a VTY password or use AAA authentication.",
            ))
        return out

    @staticmethod
    def _rule_radius_tacacs(snapshot: ConfigSnapshot) -> list[Finding]:
        """RADIUS/TACACS+ misconfiguration (local fallback without AAA)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "aaa authentication" in low and "radius" in low:
            # Check if TACACS+ is also configured (defense in depth)
            if "tacacs+" not in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="AAA uses RADIUS but no TACACS+ (single authentication point)",
                    severity=Severity.LOW,
                    category="weak_config",
                    evidence="aaa authentication configured with RADIUS but not TACACS+",
                    remediation="Consider adding TACACS+ for defense-in-depth.",
                ))
        return out

    @staticmethod
    def _rule_logging(snapshot: ConfigSnapshot) -> list[Finding]:
        """Logging misconfiguration (log messages without authentication)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "logging host" in low and "logging trap" in low:
            # Check if logs are sent to unencrypted transport
            if "logging source-interface" in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="Logging configured but may send plaintext log messages",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence="logging host + logging trap configured",
                    remediation="Use syslog over TLS (TCP 6514) or IPsec for log transport.",
                ))
        return out
