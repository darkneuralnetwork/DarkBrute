"""Huawei vendor profile (routers/switches/ONTs)."""
from __future__ import annotations

import re

from ..models import ConfigSnapshot, Finding, Severity
from . import VendorProfile


class HuaweiProfile(VendorProfile):
    def __init__(self) -> None:
        super().__init__(
            name="Huawei",
            # Documented defaults across product lines:
            #   AR routers:     admin / admin@huawei (older), Admin@123 (newer)
            #   S-series switch: admin / admin@huawei, root / admin
            #   HG ONTs:        telecomadmin / admintelecom, root / admin
            default_credentials=[
                ("admin", "admin"),
                ("admin", "admin@huawei"),
                ("admin", "Admin@123"),
                ("root", "admin"),
                ("admin", "huawei"),
                ("telecomadmin", "admintelecom"),
            ],
            insecure_services=[
                ("telnet server enable", "telnet server enabled", Severity.HIGH),
                ("telnet ipv6 server enable", "telnet ipv6 server enabled", Severity.HIGH),
                ("http server enable", "plaintext http server enabled", Severity.MEDIUM),
                ("http secure-server enable", "http secure-server enabled", Severity.LOW),
            ],
            rules=[
                self._rule_plaintext_password,
                self._rule_no_console_auth,
                self._rule_ftp_server,
            ],
        )

    @staticmethod
    def _rule_plaintext_password(snapshot: ConfigSnapshot) -> list[Finding]:
        """local-user with 'password simple' → plaintext password in config."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        for m in re.finditer(r"local-user\s+\S+\s+password\s+simple\s+(\S+)", low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Plaintext password in config (password simple)",
                severity=Severity.HIGH,
                category="weak_password",
                evidence=f"local-user ... password simple <redacted> (plaintext)",
                remediation="Use 'password cipher' instead of 'password simple'; "
                            "rotate the exposed credential immediately.",
            ))
        return out

    @staticmethod
    def _rule_no_console_auth(snapshot: ConfigSnapshot) -> list[Finding]:
        """Console/VTY user-interface with 'undo password' → no auth required."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        # Match: user-interface ... / undo password  or  authentication-mode none
        if re.search(r"user-interface.*\n.*undo\s+password", low, re.DOTALL):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Console/VTY interface has no password (undo password)",
                severity=Severity.HIGH,
                category="weak_config",
                evidence="user-interface configured with 'undo password'",
                remediation="Set an authentication password or AAA mode on all "
                            "user-interface lines (console and VTY).",
            ))
        if re.search(r"authentication-mode\s+(none|password)", low) and \
           not re.search(r"authentication-mode\s+aaa", low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="User-interface authentication-mode is none/password (not AAA)",
                severity=Severity.MEDIUM,
                category="weak_config",
                evidence="authentication-mode set to 'none' or 'password' instead of 'aaa'",
                remediation="Use 'authentication-mode aaa' for centralized user management "
                            "and stronger authentication.",
            ))
        return out

    @staticmethod
    def _rule_ftp_server(snapshot: ConfigSnapshot) -> list[Finding]:
        """FTP server enabled → plaintext credential transport."""
        out: list[Finding] = []
        low = (snapshot.text or "").lower()
        if re.search(r"ftp\s+server\s+enable", low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="FTP server enabled (plaintext credential transport)",
                severity=Severity.HIGH,
                category="insecure_service",
                evidence="ftp server enable",
                remediation="Disable the FTP server; use SFTP/SCP for file transfer "
                            "over SSH.",
            ))
        return out
