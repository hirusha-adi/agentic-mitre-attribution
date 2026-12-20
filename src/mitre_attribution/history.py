"""Durable, local web runs. The attribution agent never reads this database."""

import json
import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    model TEXT NOT NULL,
    target INTEGER NOT NULL,
    preview TEXT NOT NULL,
    total INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'incomplete',
    error TEXT,
    alerts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outcomes (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    techniques INTEGER NOT NULL,
    error TEXT,
    result TEXT,
    PRIMARY KEY (run_id, position)
);
CREATE INDEX IF NOT EXISTS newest ON runs(started_at);
"""

# Keep the list view small, even for runs containing very large batches.
_SUMMARY = """
    r.id, r.started_at, r.model, r.target, r.preview, r.total, r.status,
    (SELECT count(*) FROM outcomes WHERE run_id=r.id) AS processed,
    (SELECT count(error) FROM outcomes WHERE run_id=r.id) AS failed,
    (SELECT coalesce(sum(techniques), 0) FROM outcomes WHERE run_id=r.id) AS techniques
"""

_SEARCH = """
WHERE matches(r.model) OR matches(r.alerts)
   OR EXISTS (SELECT 1 FROM outcomes WHERE run_id=r.id AND matches(result))
"""


def _preview(alert) -> str:
    fields = ("signature", "title", "message", "event_message", "alert", "rule", "event_id", "id")
    for key in fields:
        text = alert.get(key) if isinstance(alert, dict) else alert
        if isinstance(text, (str, int)) and str(text).strip():
            label = " ".join(str(text).split())
            break
    else:
        label = json.dumps(alert, ensure_ascii=False)
    return label[:119] + "…" if len(label) > 120 else label


class History:
    def __init__(self, path: Path | None = None):
        if path is None:
            base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
            path = base / "mitre-attribution" / "history.sqlite3"
        self.path = path

    @contextmanager
    def _open(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Create privately before SQLite opens the file, without changing the process umask.
        try:
            self.path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            mode = self.path.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise OSError("Expected a regular history file.")
            if stat.S_IMODE(mode) != 0o600:
                self.path.chmod(0o600)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA secure_delete = ON")
            db.executescript(_SCHEMA)
            # Read summaries and details from the same snapshot during concurrent writes.
            db.execute("BEGIN")
            yield db

    def start(self, alerts: list, model: str, target: int) -> str:
        if not alerts:
            raise ValueError("A run needs at least one alert.")
        run_id = uuid4().hex
        with self._open() as db:
            db.execute(
                """INSERT INTO runs (id, started_at, model, target, preview, total, alerts)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    datetime.now(UTC).isoformat(timespec="microseconds"),
                    model,
                    target,
                    _preview(alerts[0]),
                    len(alerts),
                    json.dumps(alerts, ensure_ascii=False, allow_nan=False),
                ),
            )
        return run_id

    def record(
        self, run_id: str, index: int, *, result: dict | None = None, error: str | None = None
    ) -> None:
        if (result is None) == (error is None):
            raise ValueError("Provide either an enriched alert or an error.")
        count = len(result["mitre_attack"]["techniques"]) if result is not None else 0
        payload = (
            json.dumps(result, ensure_ascii=False, allow_nan=False) if result is not None else None
        )
        with self._open() as db:
            # A late worker must not recreate a deleted run or change a finished one.
            db.execute(
                """INSERT INTO outcomes (run_id, position, techniques, error, result)
                   SELECT id, :position, :count, :error, :result FROM runs
                   WHERE id=:id AND status='incomplete' AND :position >= 0 AND :position < total""",
                {
                    "id": run_id,
                    "position": index,
                    "count": count,
                    "error": error,
                    "result": payload,
                },
            )

    def finish(self, run_id: str, status: str, error: str | None = None) -> None:
        if status not in {"completed", "failed", "partial", "stopped"}:
            raise ValueError("Invalid run status.")
        with self._open() as db:
            db.execute(
                "UPDATE runs SET status=?, error=? WHERE id=? AND status='incomplete'",
                (status, error, run_id),
            )

    def list(self, *, query: str = "", offset: int = 0, limit: int = 20) -> dict:
        query = query.strip().casefold()
        where = _SEARCH if query else ""
        with self._open() as db:
            if query:
                # Match both literal log text (e.g. a Windows path) and its JSON spelling.
                escaped = json.dumps(query, ensure_ascii=False)[1:-1]

                def matches(text):
                    value = (text or "").casefold()
                    return query in value or escaped in value

                db.create_function("matches", 1, matches)
            total = db.execute(f"SELECT count(*) FROM runs r {where}").fetchone()[0]
            rows = db.execute(
                f"""SELECT {_SUMMARY} FROM runs r {where}
                    ORDER BY r.started_at DESC, r.rowid DESC LIMIT ? OFFSET ?""",
                (limit, offset),
            )
            return {"runs": [dict(row) for row in rows], "total": total}

    def get(self, run_id: str) -> dict | None:
        with self._open() as db:
            row = db.execute(
                f"SELECT {_SUMMARY}, r.alerts, r.error FROM runs r WHERE r.id=?", (run_id,)
            ).fetchone()
            if row is None:
                return None
            run = dict(row)
            run["alerts"] = json.loads(run["alerts"])
            rows = db.execute(
                "SELECT position, result, error FROM outcomes WHERE run_id=? ORDER BY position",
                (run_id,),
            )
            run["outcomes"] = [
                {
                    "index": item["position"],
                    "result": json.loads(item["result"]) if item["result"] is not None else None,
                    "error": item["error"],
                }
                for item in rows
            ]
            return run

    def delete(self, run_id: str) -> bool:
        with self._open() as db:
            return db.execute("DELETE FROM runs WHERE id=?", (run_id,)).rowcount > 0

    def clear(self) -> None:
        with self._open() as db:
            db.execute("DELETE FROM runs")
