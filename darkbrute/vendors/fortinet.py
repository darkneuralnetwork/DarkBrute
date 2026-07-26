"""Fortinet FortiOS vendor profile.

Fortinet firewalls and SD-WAN appliances.
Management typically via HTTPS (port 443) with SSH as backup.
"""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class FortinetProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Fortinet",
            default_credentials=[
                ("admin", "admin"),
                ("admin", "Fortinet123"),
                ("admin", "fortinet"),
                ("admin", "FortiOS"),
                ("super_duper", "super_duper"),
                ("admin", "password"),
            ],
            insecure_services=[
                ("http enable", "HTTP management enabled", Severity.MEDIUM),
                ("https enable", "HTTPS management enabled", Severity.LOW),
                ("ssh enable", "SSH enabled", Severity.LOW),
                ("snmp enable", "SNMP enabled", Severity.HIGH),
                ("wan1", "WAN1 interface (external-facing)", Severity.MEDIUM),
            ],
            rules=[
                self._rule_https_port,
                self._rule_default_vpn,
                self._rule_ospf,
                self._rule_arp_inspection,
            ],
        )

    @staticmethod
    def _rule_https_port(snapshot: ConfigSnapshot) -> list[Finding]:
        """Check for non-standard HTTPS port or HTTP fallback."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "https" in low and "port" in low:
            port_match = re.search(r"https\s+port\s+(\d+)", low)
            if port_match:
                port = int(port_match.group(1))
                if port != 443:
                    out.append(Finding(
                        asset_id=snapshot.asset_id,
                        title=f"HTTPS on non-standard port {port} (may be missed by scanners)",
                        severity=Severity.LOW,
                        category="weak_config",
                        evidence=f"https port {port}",
                        remediation="Consider using default HTTPS port 443 or document non-standard port.",
                    ))
        return out

    @staticmethod
    def _rule_default_vpn(snapshot: ConfigSnapshot) -> list[Finding]:
        """Fortinet default VPN community (if present in config)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "config vpn" in low or "config ipsec phase1-interface" in low:
            # Check for default phase2 settings
            if "keyexchange" in low and "ikev2" not in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="IPsec using IKEv1 (older, less secure than IKEv2)",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence="IPsec configured with IKEv1",
                    remediation="Upgrade to IKEv2: set phase2 keyexchange ikev2.",
                ))
        return out

    @staticmethod
    def _rule_ospf(snapshot: ConfigSnapshot) -> list[Finding]:
        """OSPF neighbor misconfiguration (exposed management)."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "config router ospf" in low:
            if "passive-interface" not in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="OSPF not configured with passive-interface (may expose management)",
                    severity=Severity.LOW,
                    category="weak_config",
                    evidence="OSPF enabled without passive-interface",
                    remediation="Configure passive-interface for management interfaces.",
                ))
        return out

    @staticmethod
    def _rule_arp_inspection(snapshot: ConfigSnapshot) -> list[Finding]:
        """Dynamic ARP inspection (DAI) status."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "config system dhcp" in low or "config system interface" in low:
            if "dhcp-allow" in low or "dhcp-relay" in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="DHCP services enabled (potential DHCP spoofing surface)",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence="DHCP relay/allow configured",
                    remediation="Enable DHCP snooping and dynamic ARP inspection.",
                ))
        return out
