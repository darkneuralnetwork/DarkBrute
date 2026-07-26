"""Dahua vendor profile (IP cameras / NVRs)."""
from __future__ import annotations

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class DahuaProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Dahua",
            # Documented Dahua defaults across product lines:
            #   IPC / DVR / NVR: admin / admin (factory default)
            #   Service account: 888888 / 888888
            #   Guest account:    666666 / 666666
            default_credentials=[
                ("admin", "admin"),
                ("888888", "888888"),
                ("666666", "666666"),
            ],
            insecure_services=[
                ("telnet", "telnet enabled", Severity.HIGH),
                ("http", "plaintext http management", Severity.MEDIUM),
            ],
            rules=[
                self._rule_rtsp_no_auth,
                self._rule_default_security_question,
            ],
        )

    @staticmethod
    def _rule_rtsp_no_auth(snapshot: ConfigSnapshot) -> list[Finding]:
        """RTSP stream without authentication → unauthorized video access."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        structured = snapshot.structured or {}
        # Structured form.
        if isinstance(structured.get("rtsp"), dict):
            rtsp = structured["rtsp"]
            if rtsp.get("auth") in ("none", False, "disabled"):
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="RTSP stream without authentication",
                    severity=Severity.HIGH,
                    category="weak_config",
                    evidence="structured: rtsp.auth = none/disabled",
                    remediation="Enable digest authentication on all RTSP streams; "
                                "restrict RTSP to trusted networks.",
                ))
                return out
        # Text form.
        if "rtsp" in low and ("auth=none" in low or "no-auth" in low or "authentication=none" in low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="RTSP stream without authentication",
                severity=Severity.HIGH,
                category="weak_config",
                evidence="config references RTSP with no authentication",
                remediation="Enable digest authentication on all RTSP streams; "
                            "restrict RTSP to trusted networks.",
            ))
        return out

    @staticmethod
    def _rule_default_security_question(snapshot: ConfigSnapshot) -> list[Finding]:
        """Security question with a default/trivial answer → password recovery bypass."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        structured = snapshot.structured or {}
        # Structured form.
        if isinstance(structured.get("security_question"), dict):
            sq = structured["security_question"]
            answer = str(sq.get("answer", "")).lower()
            if answer in ("", "admin", "dahua", "888888", "123456"):
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title="Default or trivial security-question answer",
                    severity=Severity.HIGH,
                    category="weak_config",
                    evidence=f"security question answer is trivial: '{sq.get('answer', '')}'",
                    remediation="Set a unique, non-guessable security-question answer; "
                                "treat it as a password.",
                ))
        # Text form.
        import re
        for m in re.finditer(r"security[_-]?answer\s*[=:]\s*['\"]?(\S{0,8})['\"]?", low):
            val = m.group(1).strip().strip('"').strip("'")
            if val in ("", "admin", "dahua", "888888", "123456"):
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
