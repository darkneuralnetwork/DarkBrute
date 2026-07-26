"""Progress persistence: checkpoint completed asset IDs so runs can resume.

Single-host, file-backed, atomically flushed. This is NOT a distributed
mechanism — it exists so a large inspection/validation run interrupted by a
timeout or maintenance window can resume without re-processing assets.

A checkpoint records which asset IDs have completed (success or final
failure). On resume, the run skips those assets.
"""
from __future__ import annotations

import json
from pathlib import Path
from threading import Lock

from .models import utcnow


class Checkpoint:
    """File-backed set of completed asset IDs."""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._completed: set[str] = set()
        self._load()

    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._completed = {str(x) for x in data.get("completed", [])}
        except (json.JSONDecodeError, OSError):
            # Corrupt checkpoint -> start fresh (safe: we just re-process).
            self._completed = set()

    def is_done(self, asset_id: str) -> bool:
        with self._lock:
            return asset_id in self._completed

    def mark_done(self, asset_id: str) -> None:
        with self._lock:
            if asset_id in self._completed:
                return
            self._completed.add(asset_id)
            self._flush()

    def _flush(self) -> None:
        if self.path is None:
            return
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "completed": sorted(self._completed),
                    "updated_at": utcnow().isoformat(),
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        tmp.replace(self.path)

    def completed(self) -> list[str]:
        with self._lock:
            return sorted(self._completed)

    def reset(self) -> None:
        with self._lock:
            self._completed.clear()
            self._flush()
