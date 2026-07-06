"""Domain model: Finding, its states, and time helpers.

The Finding is the unit of work (see CONTEXT.md). It is stored as a JSON
document; this module owns its shape and the state vocabulary.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


class State:
    """Finding lifecycle states.

    OPEN is the only state with a running clock. BLOCKED_* are the
    never-fire-blind holding states (ADR 0003): the deadline has lapsed but a
    hard precondition is unmet, so enforcement is blocked and escalated
    instead of firing. All others are terminal.
    """

    OPEN = "open"
    RESOLVED = "resolved"                      # resolution checks corroborated the fix
    REMEDIATED = "remediated"                  # remediation executed successfully
    REMEDIATION_FAILED = "remediation_failed"  # execution errored; manual intervention (ADR 0013)
    SHADOW_EXPIRED = "shadow_expired"          # deadline lapsed in shadow/pilot-shadow (ADR 0012)
    FALSE_POSITIVE = "false_positive"          # dispute dismissed (ADR 0007)
    SUPPRESSED = "suppressed"                  # resource deleted by another finding (ADR 0009)
    BLOCKED_UNOWNED = "blocked_unowned"
    BLOCKED_UNDELIVERED = "blocked_undelivered"
    BLOCKED_DEFINITION = "blocked_definition"  # IaC-managed, no definition handling (ADR 0017)

    TERMINAL = frozenset(
        {RESOLVED, REMEDIATED, SHADOW_EXPIRED, FALSE_POSITIVE, SUPPRESSED}
    )
    # States a duplicate-submission check treats as "already being handled".
    ACTIVE = frozenset({OPEN, BLOCKED_UNOWNED, BLOCKED_UNDELIVERED,
                        BLOCKED_DEFINITION, REMEDIATION_FAILED})


TIERS = ("critical", "high", "medium", "low")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(value: str) -> datetime:
    """Parse an RFC 3339 timestamp; always returns an aware UTC datetime."""
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_finding_id() -> str:
    return "SB-" + uuid.uuid4().hex[:12]


@dataclass
class Finding:
    id: str
    finding_type: str
    source: dict
    resource: dict
    native_severity: dict
    severity: str                    # normalized tier (ADR 0010)
    evidence: dict
    detected_at: str
    created_at: str                  # ingestion time; the clock starts here
    deadline: str
    state: str = State.OPEN
    owner: dict | None = None
    ownership_hint: dict | None = None
    ownership_conflict: dict | None = None   # resolver vs hint disagreement, audited
    delivery: dict = field(default_factory=dict)   # channel -> {status, at, detail}
    snoozes: list = field(default_factory=list)
    extensions: list = field(default_factory=list)
    dispute: dict | None = None
    resolution_signals: dict = field(default_factory=dict)  # check_kind -> latest signal
    remediation: dict = field(default_factory=dict)         # plan/mode/executed_at/result
    reminders_sent: list = field(default_factory=list)
    suppressed_by: str | None = None
    submission_id: str = ""
    submitter: dict = field(default_factory=dict)
    dedup_key: str = ""
    closed_at: str | None = None

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    @property
    def deadline_dt(self) -> datetime:
        return parse_ts(self.deadline)

    @property
    def created_dt(self) -> datetime:
        return parse_ts(self.created_at)

    def delivered_anywhere(self) -> bool:
        """ADR 0003: at least one channel confirmed delivery."""
        return any(rec.get("status") == "delivered" for rec in self.delivery.values())


def dedup_key(finding_type: str, resource_id: str, native_finding_id: str) -> str:
    return f"{finding_type}\x1f{resource_id}\x1f{native_finding_id}"
