"""Severity normalization (ADR 0010).

Every Source's native scale maps onto Security Bastard's four tiers. Unknown
schemes or values are rejected at ingest — the deadline is the wrong place to
discover a confidently-wrong guess.
"""

from __future__ import annotations

from .errors import SeverityError
from .models import TIERS

_SONARQUBE = {
    # Legacy taxonomy
    "BLOCKER": "critical",
    "CRITICAL": "high",
    "MAJOR": "medium",
    "MINOR": "low",
    "INFO": "low",
    # MQR taxonomy
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}


def normalize(scheme: str, value) -> str:
    """Return a Security Bastard tier for a Source-native severity."""
    if scheme == "tier":
        tier = str(value).strip().lower()
        if tier not in TIERS:
            raise SeverityError(f"unknown tier {value!r}; expected one of {TIERS}")
        return tier

    if scheme in ("cvss_v3", "cvss_v4"):
        try:
            score = float(value)
        except (TypeError, ValueError):
            raise SeverityError(f"{scheme} value {value!r} is not a number") from None
        if not 0.0 <= score <= 10.0:
            raise SeverityError(f"{scheme} score {score} out of range 0-10")
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    if scheme == "sonarqube":
        tier = _SONARQUBE.get(str(value).strip().upper())
        if tier is None:
            raise SeverityError(
                f"unknown sonarqube severity {value!r}; expected one of {sorted(_SONARQUBE)}"
            )
        return tier

    raise SeverityError(f"unknown severity scheme {scheme!r}")
