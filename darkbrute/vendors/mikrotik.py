"""MikroTik RouterOS vendor profile."""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class MikroTikProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="MikroTik",
            # RouterOS ships with a single 'admin' account and an empty
            # password. 'admin'/'admin' is a common weak replacement, not a
            # factory default, but is included because it is extremely
            # prevalent in the field.
            default_credentials=[
                ("admin", ""),         # RouterOS factory default
                ("admin", "admin"),    # common weak replacement
            ],
            # Heuristic tokens: in a RouterOS .rsc export these appear on
            # `/ip service set <name> disabled=no` lines.
            insecure_services=[
                ("telnet", "telnet service enabled", Severity.HIGH),
                ("www", "plaintext www service enabled", Severity.MEDIUM),
                ("ftp", "ftp service enabled", Severity.HIGH),
            ],
            rules=[
                self._rule_ssh_weak,
                self._rule_dns_remote,
                self._rule_api_exposed,
                self._rule_old_password_scheme,
            ],
        )

    @staticmethod
    def _rule_ssh_weak(snapshot: ConfigSnapshot) -> list[Finding]:
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "ssh" in low and "strong-crypto=no" in low:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="SSH strong crypto disabled",
                severity=Severity.MEDIUM,
                category="weak_config",
                evidence="/ip service ssh strong-crypto=no",
                remediation="Enable /ip service ssh set strong-crypto=yes.",
            ))
        return out

    @staticmethod
    def _rule_dns_remote(snapshot: ConfigSnapshot) -> list[Finding]:
        """DNS allow-remote-requests enabled → DNS amplification surface."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if re.search(r"allow-remote-requests\s*=\s*yes", low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="DNS recursive queries allowed from remote (amplification risk)",
                severity=Severity.HIGH,
                category="weak_config",
                evidence="/ip dns set allow-remote-requests=yes",
                remediation="Set /ip dns allow-remote-requests=no unless the device "
                            "is an authoritative DNS server; restrict to trusted subnets.",
            ))
        return out

    @staticmethod
    def _rule_api_exposed(snapshot: ConfigSnapshot) -> list[Finding]:
        """RouterOS API service enabled → extra attack surface.

        The API uses RouterOS user auth but has historically had
        vulnerabilities. Enabling it on untrusted interfaces is risky.
        """
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        # Match: /ip service set api disabled=no  (but NOT disabled=yes)
        if re.search(r"\bapi\b.*disabled\s*=\s*no", low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="RouterOS API service enabled",
                severity=Severity.MEDIUM,
                category="insecure_service",
                evidence="/ip service set api disabled=no",
                remediation="Disable the API service if not in use; restrict to "
                            "trusted management interfaces and use certificates.",
            ))
        return out

    @staticmethod
    def _rule_old_password_scheme(snapshot: ConfigSnapshot) -> list[Finding]:
        """Password stored with old (reversible) encryption.

        RouterOS 'password' command with no argument or with
        'older-versions' allows password downgrade attacks.
        """
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if "older-versions" in low and "password" in low:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Password allows older-versions (downgrade risk)",
                severity=Severity.MEDIUM,
                category="weak_config",
                evidence="password configured with older-versions compatibility",
                remediation="Remove 'older-versions' from password configuration; "
                            "require all devices to run current RouterOS versions.",
            ))
        return out
