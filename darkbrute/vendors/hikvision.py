"""Hikvision vendor profile (IP cameras / NVRs)."""
from __future__ import annotations

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class HikvisionProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Hikvision",
            # Documented defaults:
            #   Pre-V5.3.0 firmware: admin / 12345 (universal factory default)
            #   Some regional builds: admin / admin
            #   DS-NVR / DVR:         admin / 12345
            default_credentials=[
                ("admin", "12345"),
                ("admin", "admin"),
                ("admin", "hikvision"),
            ],
            insecure_services=[
                ("telnet", "telnet enabled", Severity.HIGH),
                ("http", "plaintext http management", Severity.MEDIUM),
            ],
            rules=[
                self._rule_upnp_enabled,
                self._rule_default_security_question,
            ],
        )

    @staticmethod
    def _rule_upnp_enabled(snapshot: ConfigSnapshot) -> list[Finding]:
        """UPnP enabled → allows automatic port forwarding, expanding attack surface."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        structured = snapshot.structured or {}
        # Structured form (live API / JSON snapshot).
        if isinstance(structured.get("upnp"), bool) and structured["upnp"]:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="UPnP enabled (automatic port forwarding)",
                severity=Severity.MEDIUM,
                category="weak_config",
                evidence="structured: upnp = true",
                remediation="Disable UPnP on cameras/NVRs exposed to untrusted networks; "
                            "configure port forwarding explicitly on the firewall.",
            ))
            return out
        # Text form.
        if "upnp" in low and ("enable" in low or "true" in low or "yes" in low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="UPnP enabled (automatic port forwarding)",
                severity=Severity.MEDIUM,
                category="weak_config",
                evidence="config references UPnP as enabled",
                remediation="Disable UPnP on cameras/NVRs exposed to untrusted networks; "
                            "configure port forwarding explicitly on the firewall.",
            ))
        return out

    @staticmethod
    def _rule_default_security_question(snapshot: ConfigSnapshot) -> list[Finding]:
        """Security question with a default/trivial answer → password recovery bypass.

        Hikvision cameras with firmware V5.3.0+ require a security question
        for password reset. A trivial answer defeats this control.
        """
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        structured = snapshot.structured or {}
        # Structured form.
        if isinstance(structured.get("security_question"), dict):
            sq = structured["security_question"]
            answer = str(sq.get("answer", "")).lower()
            if answer in ("", "admin", "12345", "hikvision", "123456"):
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="Default or trivial security-question answer",
                    severity=Severity.HIGH,
                    category="weak_config",
                    evidence=f"security question answer is trivial: '{sq.get('answer', '')}'",
                    remediation="Set a unique, non-guessable security-question answer; "
                                "treat it as a password.",
                ))
        # Text form: look for security-question-answer pairs with trivial values.
        import re
        for m in re.finditer(r"security[_-]?answer\s*[=:]\s*['\"]?(\S{0,8})['\"]?", low):
            val = m.group(1).strip().strip('"').strip("'")
            if val in ("", "admin", "12345", "hikvision", "123456"):
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="Default or trivial security-question answer",
                    severity=Severity.HIGH,
                    category="weak_config",
                    evidence="security answer field with trivial value",
                    remediation="Set a unique, non-guessable security-question answer.",
                ))
                break
        return out
