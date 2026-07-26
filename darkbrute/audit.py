"""Append-only audit subsystem.

Every platform action and every credential-validation attempt is recorded.
Password values are NEVER logged — only the username and an attempt index.
"""
from __future__ import annotations

import json
from pathlib import Path
from threading import Lock

from .models import AuditEvent, utcnow


class AuditLog:
    """Append-only JSON-lines audit log."""

    def __init__(self, path: str | Path, actor: str = "operator") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.actor = actor
        self._lock = Lock()
        # Append a session marker.
        self._append_raw(
            AuditEvent(
                timestamp=utcnow(),
                actor=self.actor,
                action="session_start",
                target="-",
                detail="DarkBrute session opened",
            )
        )

    def record(
        self,
        action: str,
        target: str,
        detail: str = "",
        attempt_index: int | None = None,
    ) -> AuditEvent:
        ev = AuditEvent(
            timestamp=utcnow(),
            actor=self.actor,
            action=action,
            target=target,
            detail=detail,
            attempt_index=attempt_index,
        )
        self._append_raw(ev)
        return ev

    def record_attempt(
        self,
        target: str,
        username: str,
        attempt_index: int,
        result: str,
    ) -> AuditEvent:
        # NOTE: deliberately does NOT include the password value.
        return self.record(
            action="credential_attempt",
            target=target,
            detail=f"user={username} result={result}",
            attempt_index=attempt_index,
        )

    def _append_raw(self, ev: AuditEvent) -> None:
        line = json.dumps(ev.to_dict(), sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        out: list[dict] = []
        with self._lock:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    out.append(json.loads(line))
        return out


def export_audit(events: list[dict], fmt: str) -> str:
    """Render audit events for SIEM ingestion.

    Formats:
      - "jsonl": newline-delimited JSON (default; matches the on-disk log).
      - "cef":   Common Event Format, one event per line.

    Password values are never present in audit events, so export is safe.
    """
    if fmt == "jsonl":
        return "\n".join(json.dumps(e, sort_keys=True) for e in events)
    if fmt == "cef":
        lines: list[str] = []
        for e in events:
            action = e.get("action", "unknown")
            detail = e.get("detail", "")
            # Severity: 10 (critical) for accepted creds, 7 (medium) for
            # attempts, 3 (low) otherwise. CEF severity is 0-10.
            if "accepted" in detail and "credential_attempt" in action:
                sev = "10"
            elif "credential_attempt" in action:
                sev = "7"
            elif action in ("inspect_error", "cv_skipped"):
                sev = "5"
            else:
                sev = "3"
            # Escape pipes in extension values (CEF extension delimiter).
            ext = (
                f"rt={e.get('timestamp', '')} "
                f"suser={e.get('actor', '')} "
                f"dst={e.get('target', '')} "
                f"act={action} "
                f"msg={str(detail).replace('|', '/')}"
            )
            if e.get("attempt_index") is not None:
                ext += f" cn1={e['attempt_index']} cn1Label=attempt_index"
            lines.append(
                f"CEF:0|DarkBrute|DarkBrute|0.1|"
                f"{action}|{action}|{sev}|{ext}"
            )
        return "\n".join(lines)
    raise ValueError(f"unknown audit format: {fmt}")
