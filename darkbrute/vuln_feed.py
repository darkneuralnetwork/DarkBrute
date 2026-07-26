"""Firmware/version vulnerability feed.

A **local, curated** catalog of known firmware vulnerabilities, matched
against device firmware versions extracted from live config or snapshots.

Defensive-first design (ADR-002):
  - Offline-capable: the catalog is a YAML file shipped locally; the platform
    never needs network access to a CVE API at scan time. Operators update the
    catalog as a separate offline operation (download from NVD/vendor
    advisories) — the platform does not fetch CVE data automatically.
  - The feed is an additional inspector rule, not a replacement for vendor
    profiles. It produces `vulnerable_firmware` findings only when a firmware
    version is extractable AND matches a catalog entry.
  - If no catalog is configured, the feed is a no-op (platform works normally).

Version matching is pure (no I/O): `parse_version` → tuple of ints, compared
as tuples. Range expressions: `*`, exact (`5.6.6`), `>=5.0`, `<5.6.6`,
`>=5.0,<5.6.6`.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from .models import ConfigSnapshot, Finding, Severity, severity_rank

log = logging.getLogger("darkbrute.vuln_feed")


# ---------------------------------------------------------------------------
# Version parsing and comparison
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(r"(\d+)(?:\.(\d+))*")


def parse_version(s: str) -> Optional[tuple[int, ...]]:
    """Extract a numeric version tuple from a free-form string.

    Handles: "5.6.6", "V5.7.6", "RouterOS 6.48.7 (stable)",
    "v5.5.0 build 190116", "6.48.7", "5.4".
    Returns None if no numeric components are found.
    """
    if not s:
        return None
    s = s.strip()
    # Find the first run of dotted numbers in the string.
    m = re.search(r"(\d+)(?:\.(\d+))*", s)
    if not m:
        return None
    # Re-split the matched group to capture all components.
    matched = m.group(0)
    parts = [p for p in matched.split(".") if p != ""]
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Pad two version tuples to equal length with zeros."""
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def version_eq(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    a, b = _pad(a, b)
    return a == b


def version_lt(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    a, b = _pad(a, b)
    return a < b


def version_le(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    a, b = _pad(a, b)
    return a <= b


def version_gt(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    a, b = _pad(a, b)
    return a > b


def version_ge(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    a, b = _pad(a, b)
    return a >= b


# ---------------------------------------------------------------------------
# Version range matching
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VersionRange:
    """A version range expression: `*`, exact, `>=X`, `<X`, or `>=X,<Y`."""

    any_version: bool = False
    min_version: Optional[tuple[int, ...]] = None       # >= this (inclusive)
    min_exclusive: bool = False
    max_version: Optional[tuple[int, ...]] = None       # < or <= this
    max_exclusive: bool = True
    exact: Optional[tuple[int, ...]] = None

    def __str__(self) -> str:
        if self.any_version:
            return "*"
        if self.exact is not None:
            return ".".join(str(n) for n in self.exact)
        parts = []
        if self.min_version is not None:
            op = ">" if self.min_exclusive else ">="
            parts.append(op + ".".join(str(n) for n in self.min_version))
        if self.max_version is not None:
            op = "<" if self.max_exclusive else "<="
            parts.append(op + ".".join(str(n) for n in self.max_version))
        return ",".join(parts)

    @classmethod
    def parse(cls, expr: str) -> "VersionRange":
        """Parse a range expression.

        Supported syntax:
          ``*``              — any version
          ``5.6.6``          — exact version
          ``>=5.0``          — minimum (inclusive)
          ``>5.0``           — minimum (exclusive)
          ``<5.6.6``         — maximum (exclusive)
          ``<=5.6.6``        — maximum (inclusive)
          ``>=5.0,<5.6.6``   — bounded range
        """
        expr = expr.strip()
        if not expr:
            raise ValueError("empty version range expression")
        if expr == "*":
            return cls(any_version=True)

        # Bounded range: comma-separated bounds.
        if "," in expr:
            parts = [p.strip() for p in expr.split(",") if p.strip()]
            if len(parts) != 2:
                raise ValueError(f"range must have exactly two bounds: {expr!r}")
            lo = cls._parse_bound(parts[0])
            hi = cls._parse_bound(parts[1])
            return cls(
                min_version=lo[1], min_exclusive=(lo[0] == ">"),
                max_version=hi[1], max_exclusive=(hi[0] == "<"),
            )

        # Single bound.
        op, ver = cls._parse_bound(expr)
        if op == ">=":
            return cls(min_version=ver, min_exclusive=False)
        if op == ">":
            return cls(min_version=ver, min_exclusive=True)
        if op == "<":
            return cls(max_version=ver, max_exclusive=True)
        if op == "<=":
            return cls(max_version=ver, max_exclusive=False)
        # Exact (no operator).
        return cls(exact=ver)

    @staticmethod
    def _parse_bound(s: str) -> tuple[str, Optional[tuple[int, ...]]]:
        s = s.strip()
        for op in (">=", "<=", ">", "<"):
            if s.startswith(op):
                ver = parse_version(s[len(op):])
                if ver is None:
                    raise ValueError(f"invalid version in bound: {s!r}")
                return op, ver
        # No operator → exact.
        ver = parse_version(s)
        if ver is None:
            raise ValueError(f"invalid version: {s!r}")
        return "", ver

    def matches(self, version: tuple[int, ...]) -> bool:
        if self.any_version:
            return True
        if self.exact is not None:
            return version_eq(version, self.exact)
        if self.min_version is not None:
            if self.min_exclusive:
                if not version_gt(version, self.min_version):
                    return False
            else:
                if not version_ge(version, self.min_version):
                    return False
        if self.max_version is not None:
            if self.max_exclusive:
                if not version_lt(version, self.max_version):
                    return False
            else:
                if not version_le(version, self.max_version):
                    return False
        return True


# ---------------------------------------------------------------------------
# Catalog data model
# ---------------------------------------------------------------------------

@dataclass
class Vulnerability:
    """A single catalog entry: a known firmware vulnerability."""

    id: str                      # e.g., "CVE-2018-14847"
    vendor: str                  # e.g., "mikrotik"
    title: str
    severity: Severity
    affected_versions: VersionRange
    evidence: str = ""           # description of the vulnerability
    remediation: str = ""        # how to fix (upgrade to version, etc.)
    fix_version: Optional[str] = None  # version that resolves it

    def to_finding(self, asset_id: str, version: str) -> Finding:
        return Finding(
            asset_id=asset_id,
            title=f"Vulnerable firmware: {self.title}",
            severity=self.severity,
            category="vulnerable_firmware",
            evidence=f"firmware version {version} matches {self.id} "
                     f"({self.affected_versions}); {self.evidence}",
            remediation=self.remediation or "Upgrade to a non-vulnerable firmware version.",
        )


@dataclass
class VulnerabilityFeed:
    """A loaded vulnerability catalog."""

    entries: list[Vulnerability] = field(default_factory=list)
    catalog_version: str = ""
    catalog_source: str = ""

    def match(self, vendor: str, version: str) -> list[Vulnerability]:
        """Return all catalog entries matching the given vendor + version."""
        ver = parse_version(version)
        if ver is None:
            return []
        v = vendor.lower()
        return [
            e for e in self.entries
            if e.vendor.lower() == v and e.affected_versions.matches(ver)
        ]

    def findings_for(self, asset_id: str, vendor: str, version: str) -> list[Finding]:
        """Return Finding objects for all matching vulnerabilities."""
        return [v.to_finding(asset_id, version) for v in self.match(vendor, version)]

    @property
    def empty(self) -> bool:
        return not self.entries


def load_vuln_feed(path: str | Path) -> VulnerabilityFeed:
    """Load a vulnerability catalog from a YAML file.

    Schema:
        catalog_version: "2026-07"
        source: "curated internal"
        vulnerabilities:
          - id: CVE-2018-14847
            vendor: mikrotik
            title: "Winbox arbitrary file read"
            severity: critical
            affected_versions: "<6.42.7"
            fix_version: "6.42.7"
            evidence: "..."
            remediation: "..."
    """
    p = Path(path)
    if not p.exists():
        log.debug("vulnerability catalog not found: %s", path)
        return VulnerabilityFeed(catalog_source=str(path))
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    entries: list[Vulnerability] = []
    for item in raw.get("vulnerabilities", []) or []:
        try:
            entries.append(_parse_entry(item))
        except (ValueError, KeyError, TypeError) as e:
            log.warning("skipping malformed catalog entry %r: %s", item, e)
    feed = VulnerabilityFeed(
        entries=entries,
        catalog_version=str(raw.get("catalog_version", "")),
        catalog_source=str(path),
    )
    log.info("loaded %d vulnerability entries from %s", len(entries), path)
    return feed


def _parse_entry(item: dict[str, Any]) -> Vulnerability:
    vid = str(item["id"])
    vendor = str(item["vendor"])
    title = str(item["title"])
    sev_str = str(item.get("severity", "medium")).lower()
    try:
        severity = Severity(sev_str)
    except ValueError:
        raise ValueError(f"unknown severity: {sev_str!r}")
    range_expr = str(item.get("affected_versions", "*"))
    return Vulnerability(
        id=vid,
        vendor=vendor,
        title=title,
        severity=severity,
        affected_versions=VersionRange.parse(range_expr),
        evidence=str(item.get("evidence", "")),
        remediation=str(item.get("remediation", "")),
        fix_version=str(item.get("fix_version")) if item.get("fix_version") else None,
    )


# ---------------------------------------------------------------------------
# Version extraction from ConfigSnapshot
# ---------------------------------------------------------------------------

# Per-vendor regexes for extracting firmware version from config text.
# Each regex has a capture group for the version string.
_VENDOR_VERSION_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "mikrotik": [
        re.compile(r"version:\s*([0-9][0-9a-zA-Z.\-]*)", re.IGNORECASE),
        re.compile(r"version\s*=\s*([0-9][0-9a-zA-Z.\-]*)", re.IGNORECASE),
        re.compile(r"RouterOS\s+([0-9][0-9a-zA-Z.\-]*)", re.IGNORECASE),
    ],
    "hikvision": [
        re.compile(r"<firmwareVersion>\s*([^<\s]+)", re.IGNORECASE),
        re.compile(r"firmwareVersion\s*[=:]\s*['\"]?([0-9][0-9a-zA-Z.\-]*)", re.IGNORECASE),
    ],
    "dahua": [
        re.compile(r"firmwareVersion\s*[=:]\s*['\"]?([0-9][0-9a-zA-Z.\-]*)", re.IGNORECASE),
        re.compile(r"<deviceType>\s*DH[^<]*</deviceType>.*?<firmwareVersion>\s*([^<\s]+)", re.IGNORECASE | re.DOTALL),
    ],
    "huawei": [
        re.compile(r"VRP[^\d]*(\d+(?:\.\d+)*)", re.IGNORECASE),
        re.compile(r"software version\s*[=:]\s*V?(\d+(?:\.\d+)*)", re.IGNORECASE),
        re.compile(r"version\s+(\d+(?:\.\d+)*)", re.IGNORECASE),
    ],
}


def extract_version(snapshot: ConfigSnapshot, vendor: str) -> Optional[str]:
    """Extract a firmware version string from a config snapshot.

    Checks structured data first (from live API fetch), then falls back to
    per-vendor regexes over the config text.

    Returns the raw version string (e.g., "6.48.7") or None if not found.
    """
    # 1. Structured data (from live adapters).
    structured = snapshot.structured or {}
    fw = structured.get("firmware")
    if isinstance(fw, dict):
        ver = fw.get("version")
        if ver and parse_version(str(ver)):
            return str(ver)

    # 2. Per-vendor text regexes.
    text = snapshot.text or ""
    if not text:
        return None
    patterns = _VENDOR_VERSION_PATTERNS.get(vendor.lower(), [])
    for pat in patterns:
        m = pat.search(text)
        if m:
            ver = m.group(1).strip()
            if parse_version(ver):
                return ver
    return None


def extract_firmware_info(snapshot: ConfigSnapshot, vendor: str) -> dict[str, str]:
    """Extract firmware version + model from a config snapshot.

    Used by adapters to populate structured["firmware"] and by the feed.
    """
    info: dict[str, str] = {}
    ver = extract_version(snapshot, vendor)
    if ver:
        info["version"] = ver
    structured = snapshot.structured or {}
    fw = structured.get("firmware")
    if isinstance(fw, dict):
        if fw.get("model"):
            info["model"] = str(fw["model"])
        if fw.get("manufacturer"):
            info["manufacturer"] = str(fw["manufacturer"])
    return info
