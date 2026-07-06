"""ADR 0004 (tiered snooze/extension) and ADR 0007 (dispute never pauses)."""

import pytest

from conftest import T0, days, envelope
from security_bastard.errors import ActionError
from security_bastard.models import State


def _medium_finding(engine, submission_id="sub-med"):
    return engine.ingest(envelope(submission_id=submission_id), now=T0)


def _critical_finding(engine, submission_id="sub-crit"):
    env = envelope(submission_id=submission_id)
    env["payload"]["finding_type"] = "test.live-deletion"
    env["payload"]["source"]["native_finding_id"] = f"native-{submission_id}"
    return engine.ingest(env, now=T0)


def test_snooze_extends_deadline_for_medium(engine):
    result = _medium_finding(engine)
    snoozed = engine.snooze(result["finding_id"], by="team-media", days=7, now=T0 + days(1))
    finding = engine.store.get(result["finding_id"])
    assert finding.deadline_dt == T0 + days(60) + days(7)
    assert snoozed["snoozes_used"] == 1
    # Logged and visible (ADR 0004): audit records it.
    assert any(e["event"] == "snoozed" for e in engine.audit.entries())


def test_snooze_forbidden_for_critical(engine):
    result = _critical_finding(engine)
    with pytest.raises(ActionError, match="cannot be snoozed"):
        engine.snooze(result["finding_id"], by="team-media", days=7, now=T0)


def test_snooze_count_bounded(engine):
    result = _medium_finding(engine)
    for i in range(3):
        engine.snooze(result["finding_id"], by="team-media", days=1, now=T0 + days(i))
    with pytest.raises(ActionError, match="snooze limit"):
        engine.snooze(result["finding_id"], by="team-media", days=1, now=T0 + days(4))


def test_snooze_duration_bounded(engine):
    result = _medium_finding(engine)
    with pytest.raises(ActionError, match="1-14 days"):
        engine.snooze(result["finding_id"], by="team-media", days=15, now=T0)


def test_extension_requires_authorized_approver(engine):
    result = _critical_finding(engine)
    with pytest.raises(ActionError, match="not an authorized Extension approver"):
        engine.extend(result["finding_id"], approver="random-person", days=7,
                      reason="please", now=T0)


def test_extension_forbidden_for_medium(engine):
    result = _medium_finding(engine)
    with pytest.raises(ActionError, match="self-service Snooze"):
        engine.extend(result["finding_id"], approver="security-team", days=7,
                      reason="n/a", now=T0)


def test_extension_by_approver_extends_critical(engine):
    result = _critical_finding(engine)
    engine.extend(result["finding_id"], approver="security-team", days=10,
                  reason="vendor patch pending", now=T0 + days(1))
    finding = engine.store.get(result["finding_id"])
    assert finding.deadline_dt == T0 + days(14) + days(10)


def test_dispute_does_not_pause_clock(engine):
    result = _medium_finding(engine)
    engine.dispute(result["finding_id"], by="team-media", reason="dead code path",
                   now=T0 + days(1))
    # Deadline unchanged; lapse still fires (ADR 0007).
    finding = engine.store.get(result["finding_id"])
    assert finding.deadline_dt == T0 + days(60)
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]


def test_dismissed_dispute_closes_as_false_positive(engine):
    result = _medium_finding(engine)
    engine.dispute(result["finding_id"], by="team-media", reason="dead code",
                   now=T0 + days(1))
    outcome = engine.resolve_dispute(result["finding_id"], by="security-team",
                                     outcome="dismissed", now=T0 + days(2))
    assert outcome["state"] == State.FALSE_POSITIVE
    # Feedback for the Source is recorded.
    assert any(e["event"] == "false_positive_feedback" for e in engine.audit.entries())
    # And nothing fires later.
    report = engine.tick(now=T0 + days(61))
    assert report["fired"] == []


def test_upheld_dispute_leaves_finding_standing(engine):
    result = _medium_finding(engine)
    engine.dispute(result["finding_id"], by="team-media", reason="disagree",
                   now=T0 + days(1))
    outcome = engine.resolve_dispute(result["finding_id"], by="security-team",
                                     outcome="upheld", now=T0 + days(2))
    assert outcome["state"] == State.OPEN
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]


def test_dispute_ruling_requires_security_role(engine):
    result = _medium_finding(engine)
    engine.dispute(result["finding_id"], by="team-media", reason="x", now=T0)
    with pytest.raises(ActionError, match="not authorized to rule"):
        engine.resolve_dispute(result["finding_id"], by="team-media",
                               outcome="dismissed", now=T0)
