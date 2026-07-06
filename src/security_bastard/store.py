"""SQLite persistence.

Findings are JSON documents with a few extracted columns for querying. The
store also holds submission idempotency records, remediation events (the
Circuit Breaker's counting window), and global flags (kill switch, breaker).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

from .models import Finding, format_ts

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    deadline TEXT NOT NULL,
    doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_resource ON findings(resource_id);
CREATE INDEX IF NOT EXISTS idx_findings_dedup ON findings(dedup_key);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    response TEXT NOT NULL,
    ts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_kind_ts ON events(kind, ts);

CREATE TABLE IF NOT EXISTS flags (
    key TEXT PRIMARY KEY,
    doc TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: the API serves from worker threads while the
        # connection is created at startup. Single-process MVP; access is
        # request-serialized, so this is safe here.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript(_SCHEMA)
        self._db.commit()

    # -- findings ---------------------------------------------------------

    def save(self, finding: Finding):
        self._db.execute(
            "INSERT INTO findings (id, state, finding_type, resource_id, dedup_key, deadline, doc)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET state=excluded.state,"
            " deadline=excluded.deadline, doc=excluded.doc",
            (
                finding.id,
                finding.state,
                finding.finding_type,
                finding.resource["id"],
                finding.dedup_key,
                finding.deadline,
                json.dumps(finding.to_dict()),
            ),
        )
        self._db.commit()

    def get(self, finding_id: str) -> Finding | None:
        row = self._db.execute("SELECT doc FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return Finding.from_dict(json.loads(row[0])) if row else None

    def find_active_by_dedup(self, key: str, active_states: frozenset) -> Finding | None:
        marks = ",".join("?" for _ in active_states)
        row = self._db.execute(
            f"SELECT doc FROM findings WHERE dedup_key = ? AND state IN ({marks})",
            (key, *active_states),
        ).fetchone()
        return Finding.from_dict(json.loads(row[0])) if row else None

    def list(self, state: str | None = None, finding_type: str | None = None,
             resource_id: str | None = None) -> list[Finding]:
        clauses, params = [], []
        for column, value in (("state", state), ("finding_type", finding_type),
                              ("resource_id", resource_id)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT doc FROM findings{where} ORDER BY deadline", params
        ).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    def open_findings_for_resource(self, resource_id: str, active_states: frozenset) -> list[Finding]:
        marks = ",".join("?" for _ in active_states)
        rows = self._db.execute(
            f"SELECT doc FROM findings WHERE resource_id = ? AND state IN ({marks})",
            (resource_id, *active_states),
        ).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    # -- idempotency ------------------------------------------------------

    def get_submission(self, submission_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT response FROM submissions WHERE submission_id = ?", (submission_id,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def save_submission(self, submission_id: str, response: dict, now: datetime):
        self._db.execute(
            "INSERT OR IGNORE INTO submissions (submission_id, response, ts) VALUES (?, ?, ?)",
            (submission_id, json.dumps(response), format_ts(now)),
        )
        self._db.commit()

    # -- breaker events ---------------------------------------------------

    def record_event(self, kind: str, now: datetime):
        self._db.execute("INSERT INTO events (kind, ts) VALUES (?, ?)", (kind, format_ts(now)))
        self._db.commit()

    def count_events_since(self, kind: str, now: datetime, window_minutes: int) -> int:
        cutoff = format_ts(now - timedelta(minutes=window_minutes))
        row = self._db.execute(
            "SELECT COUNT(*) FROM events WHERE kind = ? AND ts >= ?", (kind, cutoff)
        ).fetchone()
        return row[0]

    # -- flags -------------------------------------------------------------

    def get_flag(self, key: str) -> dict:
        row = self._db.execute("SELECT doc FROM flags WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else {}

    def set_flag(self, key: str, doc: dict):
        self._db.execute(
            "INSERT INTO flags (key, doc) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET doc=excluded.doc",
            (key, json.dumps(doc)),
        )
        self._db.commit()
