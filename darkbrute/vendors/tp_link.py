"""TP-Link vendor profile (routers, switches, access points).

TP-Link devices commonly used in SMB environments.
Management via HTTP (port 80) or SSH (port 22).
"""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class TPLinkProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="TP-Link",
            # Common TP-Link defaults across product lines:
            default_credentials=[
                ("admin", "admin"),
                ("admin", "tplink"),
                ("admin", "password"),
                ("admin", "1234"),
                ("admin", "tlwr740n"),  # specific to some models
                ("admin", "tlwr1043nd"),
            ],
            insecure_services=[
                ("http", "HTTP management enabled", Severity.MEDIUM),
                ("telnet", "Telnet enabled", Severity.HIGH),
                ("ssh", "SSH enabled", Severity.MEDIUM),
                ("dhcp", "DHCP server enabled", Severity.MEDIUM),
                ("upnp", "UPnP enabled", Severity.LOW),
            ],
            rules=[
                self._rule_http_auth,
                self._rule_wifi_security,
                self._rule_ssh_strong_crypto,
            ],
        )

    @staticmethod
    def _rule_http_auth(snapshot: ConfigSnapshot) -> list[Finding]:
        """Check HTTP authentication configuration."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        # TP-Link HTTP auth can be: basic, digest, or none
        if "http" in low and "authentication" in low:
            if "basic" in low and "digest" not in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="HTTP using basic authentication (passwords in clear text)",
                    severity=Severity.MEDIUM,
                    category="weak_config",
                    evidence="HTTP basic auth without digest",
                    remediation="Enable HTTP digest authentication: set http-auth-method digest.",
                ))
            elif "none" in low or "disabled" in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="HTTP authentication disabled (unauthenticated management access)",
                    severity=Severity.HIGH,
                    category="insecure_service",
                    evidence="HTTP auth disabled",
                    remediation="Enable HTTP authentication: set http-auth-method basic or digest.",
                ))
        return out

    @staticmethod
    def _rule_wifi_security(snapshot: ConfigSnapshot) -> list[Finding]:
        """Wi-Fi security configuration for TP-Link APs."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "wlan" in low or "wifi" in low:
            # Check WPA version
            wpa_match = re.search(r"wpa-version\s+(\S+)", low)
            if wpa_match:
                version = wpa_match.group(1).lower()
                if version == "wpa1" or version == "wpa":
                    out.append(Finding(
                        asset_id=snapshot.asset_id,
                        title="Wi-Fi using WPA1 (older, less secure than WPA2)",
                        severity=Severity.MEDIUM,
                        category="weak_config",
                        evidence=f"wpa-version={wpa_match.group(1)}",
                        remediation="Upgrade to WPA2/WPA3: set wlan wpa-version wpa2.",
                    ))
        return out

    @staticmethod
    def _rule_ssh_strong_crypto(snapshot: ConfigSnapshot) -> list[Finding]:
        """SSH strong crypto check for TP-Link devices."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "ssh" in low and "crypto" in low:
            if "strong-crypto" in low or "aes" in low:
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="SSH using strong crypto (AES encryption)",
                    severity=Severity.LOW,
                    category="weak_config",
                    evidence="SSH strong-crypto enabled",
                    remediation="",
                ))
        return out
