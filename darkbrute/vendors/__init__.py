"""Vendor profile system.

Each vendor profile supplies:
- a catalog of known default credentials (for static config inspection AND
  for the curated credential list),
- static inspection rules expressed as functions over a ConfigSnapshot.

Profiles are data + pure functions, keeping the core vendor-agnostic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from ..models import ConfigSnapshot, Finding, Severity


@dataclass
class VendorProfile:
    name: str
    # Known vendor defaults: list of (username, password). Used to flag
    # default-credential usage found in configs, and as a curated source.
    default_credentials: list[tuple[str, str]] = field(default_factory=list)
    # Insecure management services to detect in config text.
    insecure_services: list[tuple[str, str, Severity]] = field(default_factory=list)
    # Extra vendor-specific inspection rules.
    rules: list[Callable[[ConfigSnapshot], list[Finding]]] = field(default_factory=list)

    def inspect(self, snapshot: ConfigSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        text = (snapshot.text or "").lower()
        structured = snapshot.structured or {}

        # Default credential usage detection (static).
        for user, pw in self.default_credentials:
            # Heuristics: config references the default account or password.
            markers = [
                f'"{user}"' in text or f"'{user}'" in text or f"user={user}" in text,
                pw and (pw in text or f'"{pw}"' in text),
            ]
            if markers[0] and markers[1]:
                findings.append(Finding(
                    asset_id=snapshot.asset_id,
                    title=f"Default {self.name} credential appears in config",
                    severity=Severity.CRITICAL,
                    category="default_credential",
                    evidence=f"account/password matching vendor default '{user}' found in config",
                    remediation=f"Change the {user} account password immediately; "
                                f"rotate to a unique, strong, vault-managed credential.",
                ))

        # Insecure management services (text tokens).
        # When structured services data is present (e.g. from live API fetch),
        # the structured check in _generic_hardening_findings is authoritative
        # skip the crude text substring check to avoid false positives on
        # disabled services (e.g. 'set telnet disabled=yes' contains 'telnet').
        structured = snapshot.structured or {}
        has_structured_services = isinstance(structured.get("services"), dict)
        if not has_structured_services:
            for token, label, sev in self.insecure_services:
                if token in text:
                    findings.append(Finding(
                        asset_id=snapshot.asset_id,
                        title=f"Insecure service enabled: {label}",
                        severity=sev,
                        category="insecure_service",
                        evidence=f"config contains '{token}'",
                        remediation=f"Disable {label}; require encrypted management (SSH/HTTPS).",
                    ))

        # Empty / weak password detection (generic, vendor-agnostic).
        findings.extend(_weak_password_findings(snapshot))
        # Generic hardening checks (SNMP, structured services).
        findings.extend(_generic_hardening_findings(snapshot, self.name))

        # Vendor-specific rules.
        for rule in self.rules:
            findings.extend(rule(snapshot))
        return findings


def _weak_password_findings(snapshot: ConfigSnapshot) -> list[Finding]:
    """Generic static checks for empty/weak passwords in config text."""
    out: list[Finding] = []
    text = snapshot.text or ""
    low = text.lower()

    # Detect 'password' followed by an empty or very short value.
    # Capture the full quoted value or a bare token, then check length.
    for m in re.finditer(r'password\s*[=:]\s*["\']?([^"\'\s]*)', low):
        val = m.group(1).strip().strip('"').strip("'")
        if not val:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Empty password detected in config",
                severity=Severity.CRITICAL,
                category="weak_password",
                evidence="password field with empty value",
                remediation="Set a strong, non-empty password; enforce minimum length policy.",
            ))
        elif len(val) <= 4:
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Very short password detected in config",
                severity=Severity.HIGH,
                category="weak_password",
                evidence=f"password length <= 4",
                remediation="Enforce minimum password length (>= 12) and complexity.",
            ))

    # Weak/legacy hashing references.
    for tok in ("des", "md5") if "des" in low or "md5" in low else []:
        # only flag if it appears in a password/hash context
        if f"{tok}" in low and ("password" in low or "hash" in low or "encrypt" in low):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title=f"Weak/legacy crypto reference: {tok}",
                severity=Severity.MEDIUM,
                category="weak_hashing",
                evidence=f"config references '{tok}' near auth context",
                remediation="Use modern password hashing / encryption per vendor guidance.",
            ))
            break
    return out


def _generic_hardening_findings(snapshot: ConfigSnapshot, vendor_name: str) -> list[Finding]:
    """Vendor-agnostic hardening checks: SNMP communities, structured services."""
    out: list[Finding] = []
    low = (snapshot.text or "").lower()
    structured = snapshot.structured or {}

    # Weak SNMP community strings (text configs).
    # Skip when structured SNMP data is present (authoritative; avoids dupes).
    structured_snmp = structured.get("snmp") if isinstance(structured, dict) else None
    has_structured_snmp = isinstance(structured_snmp, dict) and "community" in (structured_snmp or {})
    if not has_structured_snmp:
        for comm in ("public", "private"):
            # Matches: 'community public', 'community set public' (RouterOS),
            # 'community read private' (Huawei), 'community="public"',
            # '"community":"public"'. Newline excluded to avoid cross-line matches.
            patterns = [
                rf"community[^\na-z0-9]*(?:(?:set|read|write|add)\s+)?[\"']?{comm}[\"']?\b",
                rf'"community"\s*:\s*"{comm}"',
            ]
            if any(re.search(p, low) for p in patterns):
                out.append(Finding(
                    asset_id=snapshot.asset_id,
                    title=f"Weak SNMP community string '{comm}' in use",
                    severity=Severity.HIGH,
                    category="weak_snmp",
                    evidence=f"SNMP community '{comm}' appears in config",
                    remediation="Replace default SNMP communities with unique, complex "
                                "strings; prefer SNMPv3 with authPriv; restrict by source.",
                ))
                break

    # Structured services (JSON snapshots, e.g. camera exports).
    svc = structured.get("services") if isinstance(structured, dict) else None
    if isinstance(svc, dict):
        if svc.get("telnet"):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Insecure service enabled: telnet",
                severity=Severity.HIGH,
                category="insecure_service",
                evidence="services.telnet = true",
                remediation="Disable telnet; require encrypted management (SSH/HTTPS).",
            ))
        if svc.get("http") and not svc.get("https"):
            out.append(Finding(
                asset_id=snapshot.asset_id,
                title="Plaintext HTTP management enabled (HTTPS not enabled)",
                severity=Severity.MEDIUM,
                category="insecure_service",
                evidence="services.http = true and services.https not true",
                remediation="Enable HTTPS management and disable plaintext HTTP.",
            ))

    # Weak SNMP in structured form (independent of services block).
    if isinstance(structured, dict):
        snmp = structured.get("snmp")
        if isinstance(snmp, dict):
            for comm in ("public", "private"):
                if snmp.get("community") == comm or snmp.get("community_read") == comm:
                    out.append(Finding(
                        asset_id=snapshot.asset_id,
                        title=f"Weak SNMP community string '{comm}' in use",
                        severity=Severity.HIGH,
                        category="weak_snmp",
                        evidence=f"snmp.community = {comm}",
                        remediation="Use SNMPv3 authPriv with a unique community/credential.",
                    ))
                    break
    return out


def get_profile(vendor: str) -> VendorProfile:
    v = vendor.lower()
    # Check the plugin registry first (entry points + direct registration).
    from ..plugins import get_vendor_factory
    factory = get_vendor_factory(v)
    if factory is not None:
        profile = factory()
        if isinstance(profile, VendorProfile):
            return profile
    # Built-in fallbacks.
    if v == "mikrotik":
        from .mikrotik import MikroTikProfile
        return MikroTikProfile()
    if v == "huawei":
        from .huawei import HuaweiProfile
        return HuaweiProfile()
    if v == "hikvision":
        from .hikvision import HikvisionProfile
        return HikvisionProfile()
    if v == "dahua":
        from .dahua import DahuaProfile
        return DahuaProfile()
    if v == "cisco":
        from .cisco import CiscoIOSProfile
        return CiscoIOSProfile()
    if v == "fortinet":
        from .fortinet import FortinetProfile
        return FortinetProfile()
    if v == "ubiquiti":
        from .ubiquiti import UbiquitiProfile
        return UbiquitiProfile()
    if v == "tp-link" or v == "tplink" or v == "tp_link":
        from .tp_link import TPLinkProfile
        return TPLinkProfile()
    raise ValueError(f"Unknown vendor: {vendor}")
