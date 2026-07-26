"""Findings database: SQLite-backed persistence for the DarkBrute.

Provides long-term storage for findings, runs, assets, and audit events
enabling trend tracking, drift detection, and historical analysis.

Features:
- Persist findings from each run (CLI, API, scheduled)
- Query by asset, vendor, severity, category, date range
- Trend tracking (findings count over time)
- Drift detection (compare snapshots over time)
- Checkpoint-aware (resume-capable)
- Export/import for audit reporting

Dependencies: stdlib `sqlite3` (no external dependencies).
"""
from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .models import Asset, AuditEvent, ConfigSnapshot, Finding, RunResult, Severity, utcnow

log = logging.getLogger("darkbrute.db")


# ---------------------------------------------------------------------------
# Database schema
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT UNIQUE NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    mode TEXT NOT NULL,
    scope_name TEXT,
    assets_processed INTEGER DEFAULT 0,
    assets_failed INTEGER DEFAULT 0,
    duration_seconds REAL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES runs(run_id),
    asset_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    evidence TEXT,
    remediation TEXT,
    timestamp TEXT NOT NULL,
    "index" INTEGER
);

CREATE INDEX IF NOT EXISTS idx_findings_asset
    ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity
    ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_category
    ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_timestamp
    ON findings(timestamp);
CREATE INDEX IF NOT EXISTS idx_findings_run
    ON findings(run_id);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT UNIQUE NOT NULL,
    host TEXT NOT NULL,
    vendor TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER DEFAULT 0,
    management TEXT,
    discovered_at TEXT,
    last_seen TEXT
);

CREATE INDEX IF NOT EXISTS idx_assets_vendor
    ON assets(vendor);
CREATE INDEX IF NOT EXISTS idx_assets_host
    ON assets(host);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES runs(run_id),
    asset_id TEXT NOT NULL,
    source TEXT NOT NULL,
    config_hash TEXT,
    config_text TEXT,
    structured TEXT,
    fetch_error TEXT,
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_asset
    ON snapshots(asset_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_run
    ON snapshots(run_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT,
    attempt_index INTEGER
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_action
    ON audit_events(action);
"""


# ---------------------------------------------------------------------------
# FindingsDB
# ---------------------------------------------------------------------------

class FindingsDB:
    """SQLite database for DarkBrute findings and metadata.

    The database is lazily initialized on first use. A single connection is
    held open for the life of the instance.
    """

    def __init__(self, path: str | Path = "darkbrute-data.db") -> None:
        self.path = Path(path)
        self._conn: Optional[sqlite3.Connection] = None

    # -- Lifecycle --

    def connect(self) -> sqlite3.Connection:
        """Open a connection (idempotent)."""
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.path))
            self._conn.row_factory = sqlite3.Row
            # Use executescript for multiple statements
            self._conn.executescript(SCHEMA_SQL)
            log.info("Opened findings DB at %s", self.path)
        return self._conn

    def close(self) -> None:
        """Close the connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "FindingsDB":
        self.connect()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # -- Internal helpers --

    def _execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        return self.connect().execute(sql, params)

    def _commit(self) -> None:
        self.connect().commit()

    # -- Save / Load runs --

    def save_run(self, run: RunResult, scope_name: str = "") -> str:
        """Persist a RunResult and its findings into the database.

        Returns the run_id used.
        """
        # Handle RunResult that may or may not have an 'id' attribute
        run_id = getattr(run, 'id', None) or utcnow().isoformat()

        self._execute(
            """INSERT OR IGNORE INTO runs
               (run_id, started_at, finished_at, mode, scope_name,
                assets_processed, assets_failed, duration_seconds, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run_id,
                run.started_at.isoformat(),
                run.finished_at.isoformat() if run.finished_at else None,
                run.mode,
                scope_name,
                run.assets_processed,
                run.assets_failed,
                round(run.duration_seconds, 2),
                json.dumps(run.notes) if run.notes else None,
            ),
        )

        for i, f in enumerate(run.findings):
            self._execute(
                """INSERT OR REPLACE INTO findings
                   (run_id, asset_id, title, severity, category,
                    evidence, remediation, timestamp, "index")
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    f.asset_id,
                    f.title,
                    f.severity.value if isinstance(f.severity, Severity) else str(f.severity),
                    f.category,
                    f.evidence or "",
                    f.remediation or "",
                    utcnow().isoformat(),
                    i,
                ),
            )

        self._commit()
        return run_id

    def load_run(self, run_id: str) -> dict | None:
        """Load a single run by ID."""
        cursor = self._execute("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        row = cursor.fetchone()
        if row:
            return dict(row)
        return None

    # -- Query findings --

    def get_findings(
        self,
        asset_id: str | None = None,
        vendor: str | None = None,
        severity: Severity | None = None,
        category: str | None = None,
        days: int | None = None,
        limit: int = 100,
        order: str = "severity",
    ) -> list[Finding]:
        """Query findings with optional filters.

        Args:
            asset_id: filter by asset
            vendor: filter by vendor (joined through assets table)
            severity: filter by severity value
            category: filter by category
            days: only findings from the last N days
            limit: max rows returned
            order: "severity" or "timestamp"

        Returns:
            List of Finding objects
        """
        sql = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []

        if asset_id:
            sql += " AND asset_id = ?"
            params.append(asset_id)
        if severity:
            sql += " AND severity = ?"
            params.append(
                severity.value if isinstance(severity, Severity) else str(severity)
            )
        if category:
            sql += " AND category = ?"
            params.append(category)
        if days:
            sql += " AND timestamp >= datetime('now', ?)"
            params.append(f"-{days} days")

        if vendor:
            sql = (
                "SELECT f.* FROM findings f "
                "INNER JOIN assets a ON f.asset_id = a.asset_id "
                "WHERE a.vendor = ? "
            )
            # Build remaining conditions
            remaining_parts: list[str] = []
            vendor_params: list[Any] = [vendor]  # Start with vendor param
            if asset_id:
                remaining_parts.append("f.asset_id = ?")
                vendor_params.append(asset_id)
            if severity:
                remaining_parts.append("f.severity = ?")
                vendor_params.append(
                    severity.value if isinstance(severity, Severity) else str(severity)
                )
            if category:
                remaining_parts.append("f.category = ?")
                vendor_params.append(category)
            if days:
                remaining_parts.append("f.timestamp >= datetime('now', ?)")
                vendor_params.append(f"-{days} days")
            
            if remaining_parts:
                sql += " AND ".join(remaining_parts)

            if order == "severity":
                sql += (
                    " ORDER BY CASE f.severity "
                    "WHEN 'critical' THEN 1 "
                    "WHEN 'high' THEN 2 "
                    "WHEN 'medium' THEN 3 "
                    "WHEN 'low' THEN 4 "
                    "WHEN 'info' THEN 5 "
                    "ELSE 6 END, f.timestamp DESC"
                )
            else:
                sql += " ORDER BY f.timestamp DESC"

            sql += f" LIMIT {limit}"
            cursor = self._execute(sql, tuple(vendor_params))
            return [
                Finding(
                    asset_id=row["asset_id"],
                    title=row["title"],
                    severity=Severity(row["severity"]),
                    category=row["category"],
                    evidence=row["evidence"] or "",
                    remediation=row["remediation"] or "",
                )
                for row in cursor.fetchall()
            ]

        # Non-vendor query
        if order == "severity":
            sql += (
                " ORDER BY CASE severity "
                "WHEN 'critical' THEN 1 "
                "WHEN 'high' THEN 2 "
                "WHEN 'medium' THEN 3 "
                "WHEN 'low' THEN 4 "
                "WHEN 'info' THEN 5 "
                "ELSE 6 END, timestamp DESC"
            )
        else:
            sql += " ORDER BY timestamp DESC"

        sql += f" LIMIT {limit}"

        cursor = self._execute(sql, params)
        return [
            Finding(
                asset_id=row["asset_id"],
                title=row["title"],
                severity=Severity(row["severity"]),
                category=row["category"],
                evidence=row["evidence"] or "",
                remediation=row["remediation"] or "",
            )
            for row in cursor.fetchall()
        ]

    def find_duplicates(self) -> list[dict]:
        """Find findings that appear in multiple runs (persistent issues)."""
        cursor = self._execute(
            """SELECT asset_id, title, COUNT(DISTINCT run_id) AS run_count,
                      MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
               FROM findings
               GROUP BY asset_id, title
               HAVING run_count > 1
               ORDER BY run_count DESC"""
        )
        return [dict(row) for row in cursor.fetchall()]

    # -- Count helpers --

    def count_by_severity(self) -> dict[str, int]:
        """Count findings by severity (all time)."""
        cursor = self._execute(
            "SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity"
        )
        return {row["severity"]: row["count"] for row in cursor.fetchall()}

    def count_by_category(self) -> dict[str, int]:
        """Count findings by category (all time)."""
        cursor = self._execute(
            "SELECT category, COUNT(*) AS count FROM findings GROUP BY category"
        )
        return {row["category"]: row["count"] for row in cursor.fetchall()}

    # -- Trend data --

    def get_trend(
        self,
        vendor: str | None = None,
        category: str | None = None,
        days: int = 30,
    ) -> list[dict]:
        """Get daily trend data for the past *days* days.

        Returns a list of dicts:
        [{date, total, critical, high, medium, low, info}, ...]
        """
        if vendor:
            sql = (
                "SELECT DATE(f.timestamp) AS date, "
                "COUNT(*) AS total, "
                "SUM(CASE WHEN f.severity='critical' THEN 1 ELSE 0 END) AS critical, "
                "SUM(CASE WHEN f.severity='high' THEN 1 ELSE 0 END) AS high, "
                "SUM(CASE WHEN f.severity='medium' THEN 1 ELSE 0 END) AS medium, "
                "SUM(CASE WHEN f.severity='low' THEN 1 ELSE 0 END) AS low, "
                "SUM(CASE WHEN f.severity='info' THEN 1 ELSE 0 END) AS info "
                "FROM findings f "
                "INNER JOIN assets a ON f.asset_id = a.asset_id "
                "WHERE a.vendor = ? AND f.timestamp >= datetime('now', ?) "
            )
            params: list[Any] = [vendor, f"-{days} days"]
        else:
            sql = (
                "SELECT DATE(timestamp) AS date, "
                "COUNT(*) AS total, "
                "SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS critical, "
                "SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END) AS high, "
                "SUM(CASE WHEN severity='medium' THEN 1 ELSE 0 END) AS medium, "
                "SUM(CASE WHEN severity='low' THEN 1 ELSE 0 END) AS low, "
                "SUM(CASE WHEN severity='info' THEN 1 ELSE 0 END) AS info "
                "FROM findings "
                "WHERE timestamp >= datetime('now', ?) "
            )
            params = [f"-{days} days"]

        if category:
            sql += "AND category = ? "
            params.append(category)

        sql += "GROUP BY DATE(timestamp) ORDER BY date"

        cursor = self._execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]

    # -- Assets --

    def add_asset(self, asset: Asset) -> None:
        """Add or update an asset record."""
        self._execute(
            """INSERT OR REPLACE INTO assets
               (asset_id, host, vendor, protocol, port, management,
                discovered_at, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))""",
            (
                asset.id,
                asset.host,
                asset.vendor,
                asset.protocol,
                asset.port,
                json.dumps(asset.management) if asset.management else None,
            ),
        )
        self._commit()

    def get_assets(
        self,
        vendor: str | None = None,
        last_seen: int | None = None,
    ) -> list[dict]:
        """Query stored assets."""
        sql = "SELECT * FROM assets WHERE 1=1"
        params: list[Any] = []

        if vendor:
            sql += " AND vendor = ?"
            params.append(vendor)
        if last_seen:
            sql += " AND last_seen >= datetime('now', ?)"
            params.append(f"-{last_seen} days")

        sql += " ORDER BY vendor, host"
        cursor = self._execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]

    def find_by_asset(self, asset_id: str) -> list[Finding]:
        """All findings for a specific asset."""
        return self.get_findings(asset_id=asset_id)

    # -- Snapshots --

    def save_snapshot(
        self,
        asset_id: str,
        run_id: str,
        snapshot: ConfigSnapshot,
    ) -> None:
        """Save a config snapshot to the database."""
        self._execute(
            """INSERT INTO snapshots
               (run_id, asset_id, source, config_hash, config_text,
                structured, fetch_error, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run_id,
                asset_id,
                snapshot.source,
                snapshot.text[:256] if snapshot.text else None,
                snapshot.text,
                json.dumps(snapshot.structured) if snapshot.structured else None,
                snapshot.fetch_error,
                utcnow().isoformat(),
            ),
        )
        self._commit()

    # -- Audit events --

    def save_audit_event(self, event: AuditEvent) -> None:
        """Persist an audit event."""
        self._execute(
            """INSERT INTO audit_events
               (timestamp, actor, action, target, detail, attempt_index)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                event.timestamp.isoformat(),
                event.actor,
                event.action,
                event.target,
                event.detail or "",
                event.attempt_index,
            ),
        )
        self._commit()

    def get_audit_events(
        self,
        action: str | None = None,
        days: int = 7,
        limit: int = 200,
    ) -> list[AuditEvent]:
        """Query audit events."""
        sql = "SELECT * FROM audit_events WHERE timestamp >= datetime('now', ?)"
        params: list[Any] = [f"-{days} days"]

        if action:
            sql += " AND action = ?"
            params.append(action)

        sql += f" ORDER BY timestamp DESC LIMIT {limit}"
        cursor = self._execute(sql, params)
        return [
            AuditEvent(
                timestamp=datetime.fromisoformat(row["timestamp"]),
                actor=row["actor"],
                action=row["action"],
                target=row["target"],
                detail=row["detail"] or "",
                attempt_index=row["attempt_index"],
            )
            for row in cursor.fetchall()
        ]

    # -- Export / Import --

    def export_json(self, path: str | Path) -> str:
        """Export findings + runs to a JSON file.

        Returns the file path written.
        """
        findings = self.get_findings(limit=10000)
        runs = [dict(r) for r in self._execute("SELECT * FROM runs").fetchall()]
        assets = [dict(a) for a in self._execute("SELECT * FROM assets").fetchall()]

        data = {
            "exported_at": utcnow().isoformat(),
            "total_findings": len(findings),
            "runs": runs,
            "assets": assets,
            "findings": [f.to_dict() for f in findings],
        }

        output = Path(path)
        output.write_text(json.dumps(data, indent=2), encoding="utf-8")
        log.info("Exported %d findings, %d runs, %d assets to %s",
                 len(findings), len(runs), len(assets), output)
        return str(output)

    # -- Helpers --

    def clear_findings(self) -> int:
        """Remove all findings (keeps runs/assets/snapshots).

        Returns the number of findings removed.
        """
        cursor = self._execute("SELECT COUNT(*) AS c FROM findings")
        count = cursor.fetchone()["c"]
        self._execute("DELETE FROM findings")
        self._commit()
        log.info("Cleared %d findings", count)
        return count


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def cmd_find(
    db_path: str = "darkbrute-data.db",
    asset_id: str | None = None,
    vendor: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    days: int | None = None,
    limit: int = 100,
    duplicates: bool = False,
) -> None:
    """List findings from the database with optional filters.

    Usage examples:
        darkbrute-find                      -- last 100 findings, any severity
        darkbrute-find --severity critical   -- only critical findings
        darkbrute-find --vendor hikvision    -- only hikvision assets
        darkbrute-find --days 30             -- last 30 days
        darkbrute-find --duplicates          -- persistent findings (multiple runs)
    """
    db = FindingsDB(db_path)
    db.connect()

    try:
        if duplicates:
            rows = db.find_duplicates()
            print(f"\nPersistent findings (seen in multiple runs):")
            print(f"{'asset_id':<20} {'title':<40} {'runs':>4} {'first_seen':>12} {'last_seen':>12}")
            for row in rows:
                print(
                    f"{row['asset_id']:<20} {row['title']:<40} {row['run_count']:>4} "
                    f"{row['first_seen']:>12} {row['last_seen']:>12}"
                )
            return

        sev_enum = Severity(severity) if severity else None
        findings = db.get_findings(
            asset_id=asset_id,
            vendor=vendor,
            severity=sev_enum,
            category=category,
            days=days,
            limit=limit,
        )

        # Print header
        print(f"\nFindings ({len(findings)} total):")
        print(f"{'severity':<8} {'asset_id':<16} {'category':<22} {findings[0].title if findings else ''}")
        print("-" * 80)

        for f in findings:
            print(
                f"{f.severity.value:<8} {f.asset_id:<16} {f.category:<22} {f.title}"
            )

        # Summary counts
        counts = db.count_by_severity()
        print("\nSeverity counts:", ", ".join(f"{s}: {c}" for s, c in counts.items()))
    finally:
        db.close()


def cmd_trend(
    db_path: str = "darkbrute-data.db",
    vendor: str | None = None,
    category: str | None = None,
    days: int = 30,
) -> None:
    """Show trend data for findings over time."""
    db = FindingsDB(db_path)
    db.connect()

    try:
        trend = db.get_trend(vendor=vendor, category=category, days=days)
        print(f"\nFindings trend (last {days} days):")
        print(f"{'date':>12} {'total':>6} {'crit':>5} {'high':>5} {'med':>5} {'low':>5} {'info':>5}")
        print("-" * 50)
        for row in trend:
            print(
                f"{row['date']:>12} {row['total']:>6} {row['critical']:>5} "
                f"{row['high']:>5} {row['medium']:>5} {row['low']:>5} {row['info']:>5}"
            )
    finally:
        db.close()


def cmd_assets(
    db_path: str = "darkbrute-data.db",
    vendor: str | None = None,
) -> None:
    """List tracked assets from the database."""
    db = FindingsDB(db_path)
    db.connect()

    try:
        assets = db.get_assets(vendor=vendor)
        print(f"\nTracked assets ({len(assets)} total):")
        print(f"{'asset_id':<20} {'host':<16} {'vendor':<12} {'protocol':<12} {'last_seen':>12}")
        print("-" * 70)
        for a in assets:
            print(
                f"{a['asset_id']:<20} {a['host']:<16} {a['vendor']:<12} "
                f"{a['protocol']:<12} {a['last_seen']:>12}"
            )
    finally:
        db.close()


def init_db(path: str | Path = "darkbrute-data.db") -> str:
    """Initialize the database (create tables if missing).

    Returns the path to the database file.
    """
    db = FindingsDB(path)
    db.connect()
    db.close()
    log.info("Initialized findings DB at %s", path)
    return str(path)


# Also import datetime for audit event parsing
from datetime import datetime  # noqa: E402 (after class def)
