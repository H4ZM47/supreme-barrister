"""Circuit Breaker and Kill Switch (ADR 0008, 0013).

Volume is itself a signal: a burst of remediations — or of execution
failures — is treated as systemic failure even when every individual case
looks fine. The Kill Switch is the independent manual override.
"""

from __future__ import annotations

from datetime import datetime

from .models import format_ts
from .store import Store

FIRE = "remediation_fired"
FAILURE = "execution_failure"
_BREAKER_FLAG = "breaker"
_KILL_FLAG = "kill_switch"


class CircuitBreaker:
    def __init__(self, store: Store, window_minutes: int, max_remediations: int,
                 max_execution_failures: int):
        self._store = store
        self.window_minutes = window_minutes
        self.max_remediations = max_remediations
        self.max_execution_failures = max_execution_failures

    # -- breaker -----------------------------------------------------------

    def tripped(self) -> dict | None:
        flag = self._store.get_flag(_BREAKER_FLAG)
        return flag if flag.get("tripped") else None

    def trip(self, reason: str, now: datetime):
        self._store.set_flag(
            _BREAKER_FLAG, {"tripped": True, "reason": reason, "at": format_ts(now)}
        )

    def reset(self, by: str, now: datetime):
        self._store.set_flag(
            _BREAKER_FLAG, {"tripped": False, "reset_by": by, "at": format_ts(now)}
        )

    def allow_fire(self, now: datetime) -> bool:
        """True if one more remediation stays under the window cap."""
        if self.tripped():
            return False
        fired = self._store.count_events_since(FIRE, now, self.window_minutes)
        return fired < self.max_remediations

    def record_fire(self, now: datetime):
        self._store.record_event(FIRE, now)

    def record_failure(self, now: datetime) -> bool:
        """Record an execution failure; returns True if the cluster tripped
        the breaker (ADR 0013)."""
        self._store.record_event(FAILURE, now)
        failures = self._store.count_events_since(FAILURE, now, self.window_minutes)
        if failures >= self.max_execution_failures and not self.tripped():
            self.trip(
                f"{failures} remediation execution failures within "
                f"{self.window_minutes} minutes — possible credential/permission regression",
                now,
            )
            return True
        return False

    def window_counts(self, now: datetime) -> dict:
        return {
            "fired": self._store.count_events_since(FIRE, now, self.window_minutes),
            "failures": self._store.count_events_since(FAILURE, now, self.window_minutes),
            "window_minutes": self.window_minutes,
            "max_remediations": self.max_remediations,
            "max_execution_failures": self.max_execution_failures,
        }


class KillSwitch:
    def __init__(self, store: Store):
        self._store = store

    def engaged(self) -> dict | None:
        flag = self._store.get_flag(_KILL_FLAG)
        return flag if flag.get("engaged") else None

    def set(self, engaged: bool, by: str, reason: str, now: datetime):
        self._store.set_flag(
            _KILL_FLAG,
            {"engaged": engaged, "by": by, "reason": reason, "at": format_ts(now)},
        )
