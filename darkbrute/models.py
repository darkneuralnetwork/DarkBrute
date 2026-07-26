"""Typed data models shared across the platform.

These are deliberately framework-free (dataclasses + enums) so the core
remains testable without optional dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Order used for risk prioritization (higher index = more severe).
_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_rank(s: Severity) -> int:
    return _SEVERITY_ORDER.get(s, 0)


@dataclass(frozen=True)
class Asset:
    """A single target device within authorized scope."""

    id: str
    host: str
    vendor: str
    protocol: str
    port: int = 0
    management: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.id or not self.host or not self.vendor or not self.protocol:
            raise ValueError("Asset requires id, host, vendor, protocol")


@dataclass(frozen=True)
class Credential:
    """A username/password pair from a curated credential list.

    NOTE: password values are never written to logs/audit; only the username
    and an attempt index are recorded.
    """

    username: str
    password: str
    index: int = 0  # position in the supplied list, for audit reference


@dataclass
class ConfigSnapshot:
    """A captured device configuration (from API or exported file)."""

    asset_id: str
    source: str  # "api" | "snapshot"
    text: str = ""           # raw config text (e.g., MikroTik .rsc, Huawei .cfg)
    structured: dict[str, Any] = field(default_factory=dict)  # parsed JSON etc.
    fetch_error: Optional[str] = None


@dataclass
class Finding:
    """A single security observation about an asset."""

    asset_id: str
    title: str
    severity: Severity
    category: str  # e.g., "default_credential", "weak_password", "insecure_service"
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class AuditEvent:
    """An append-only audit record."""

    timestamp: datetime
    actor: str
    action: str
    target: str
    detail: str = ""
    attempt_index: Optional[int] = None  # for credential-validation attempts

    def to_dict(self) -> dict[str, Any]:
        d = {
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "detail": self.detail,
        }
        if self.attempt_index is not None:
            d["attempt_index"] = self.attempt_index
        return d


@dataclass
class RunResult:
    """Aggregate result of a platform run."""

    started_at: datetime
    finished_at: Optional[datetime] = None
    findings: list[Finding] = field(default_factory=list)
    assets_processed: int = 0
    assets_failed: int = 0
    mode: str = ""  # "config_inspection" | "credential_validation"
    notes: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def duration_seconds(self) -> float:
        end = self.finished_at or utcnow()
        return (end - self.started_at).total_seconds()

    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
