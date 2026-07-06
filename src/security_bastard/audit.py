"""Append-only, hash-chained Audit Log (ADR 0015).

Independent of the ticket system by design: each JSONL entry embeds the hash
of its predecessor, so edits or deletions anywhere in the file break
verification. This file — not ticket history — is the record of what Security
Bastard did and when.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .models import format_ts, now_utc

_GENESIS = "0" * 64


def _entry_hash(prev: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash, self._seq = self._tail()

    def _tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return _GENESIS, 0
        last, seq = _GENESIS, 0
        with open(self.path) as fh:
            for line in fh:
                if line.strip():
                    entry = json.loads(line)
                    last, seq = entry["hash"], entry["seq"]
        return last, seq

    def append(self, event: str, finding_id: str | None = None, data: dict | None = None, at=None):
        body = {
            "seq": self._seq + 1,
            "ts": format_ts(at) if at else format_ts(now_utc()),
            "event": event,
            "finding_id": finding_id,
            "data": data or {},
            "prev": self._last_hash,
        }
        body["hash"] = _entry_hash(self._last_hash, {k: v for k, v in body.items() if k != "hash"})
        with open(self.path, "a") as fh:
            fh.write(json.dumps(body, sort_keys=True) + "\n")
        self._last_hash, self._seq = body["hash"], body["seq"]

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with open(self.path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def verify(self) -> tuple[bool, str]:
        """Walk the chain; returns (ok, detail). Any tamper breaks the walk."""
        prev = _GENESIS
        for entry in self.entries():
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("prev") != prev:
                return False, f"chain break at seq {entry.get('seq')}: prev pointer mismatch"
            if _entry_hash(prev, body) != entry.get("hash"):
                return False, f"hash mismatch at seq {entry.get('seq')}: entry was modified"
            prev = entry["hash"]
        return True, f"{self._seq} entries verified"
