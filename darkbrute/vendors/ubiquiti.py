"""Ubiquiti UniFi vendor profile.

Ubiquiti UniFi access points, switches, and gateways.
Management via UniFi Controller (HTTPS) or direct device access.
"""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class UbiquitiProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Ubiquiti",
            # UniFi devices commonly ship with these defaults:
            default_credentials=[
                ("ubnt", "ubnt"),
                ("admin", "admin"),
                ("ubnt", "password"),
                ("admin", "ubnt"),
                ("root", "ubnt"),
            ],
            insecure_services=[
                ("ssh", "SSH management enabled", Severity.MEDIUM),
                ("http", "HTTP management enabled", Severity.MEDIUM),
                ("https", "HTTPS management enabled", Severity.LOW),
                ("snmp public", "SNMP with public community", Severity.HIGH),
                ("gpon", "GPON interface exposed", Severity.LOW),
            ],
            rules=[
                self._rule_ssh_version,
                self._rule_wpa2,
                self._rule_ssh_hostkey,
            ],
        )

    @staticmethod
    def _rule_ssh_version(snapshot: ConfigSnapshot) -> list[Finding]:
        """SSH version and host key strength."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "ssh server" in low or "ssh port 22" in low:
            # Check for weak host keys (DSA is deprecated)
            if "ssh-dss" in low or "ssh_host_dsa_key" in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="SSH uses deprecated DSA host key (weak, collision-prone)",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence="SSH DSA host key present",
                    remediation="Enable Ed25519 or RSA host keys; disable DSA: sshd -h host_key_ed25519.",
                ))
        return out

    @staticmethod
    def _rule_wpa2(snapshot: ConfigSnapshot) -> list[Finding]:
        """Wi-Fi security configuration (AP mode)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "wifi" in low or "wlan" in low:
            if "wpa2" in low and "wpa" in low and "wpa3" not in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="Wi-Fi using WPA2/WPA fallback (WPA3 preferred for new deployments)",
                    severity=Severity.LOW,
                    category="weak_config",
                    evidence="WPA2/WPA enabled but no WPA3",
                    remediation="Enable WPA3 for enhanced security: set wireless wpa3-enable true.",
                ))
        return out

    @staticmethod
    def _rule_ssh_hostkey(snapshot: ConfigSnapshot) -> list[Finding]:
        """SSH host key fingerprint configuration."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "ssh" in low and "host-key" in low:
            # Check for default or weak host key paths
            if "host-key-path" in low:
                match = re.search(r"host-key-path\s+(\S+)", low)
                if match:
                    key_path = match.group(1)
                    if "ubnt" in key_path.lower():
                        out.append(Finding(
                            asset_id=snapshot.asset_id,
                            title=f"SSH host key at default path ({key_path})",
                            severity=Severity.LOW,
                            category="weak_config",
                            evidence=f"host-key-path={key_path}",
                            remediation="Use a strong host key and store in a secure location.",
                        ))
        return out
