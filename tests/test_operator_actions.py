"""Operator recovery actions: reopen and manual close."""

import pytest

from conftest import SETTINGS, T0, days, envelope, make_home
from security_bastard.engine import Engine
from security_bastard.errors import ActionError
from security_bastard.models import State


def test_reopen_after_fixing_delivery_channels(tmp_path):
    home = make_home(tmp_path, notify_extra='fail_channels = ["ticket", "chat"]')
    engine = Engine(home)
    result = engine.ingest(envelope(), now=T0)
    engine.tick(now=T0 + days(61))
    assert engine.store.get(result["finding_id"]).state == State.BLOCKED_UNDELIVERED

    # Operator fixes the channels (settings change requires a fresh engine).
    (home / "config" / "settings.toml").write_text(SETTINGS.format(notify_extra=""))
    engine = Engine(home)
    reopened = engine.reopen(result["finding_id"], by="security-team",
                             now=T0 + days(62))
    assert reopened["state"] == State.OPEN
    assert reopened["delivery"]["ticket"]["status"] == "delivered"

    report = engine.tick(now=T0 + days(62))
    assert result["finding_id"] in report["fired"]


def test_reopen_is_the_sanctioned_retry_after_execution_failure(engine):
    env = envelope(submission_id="sub-retry")
    env["payload"]["finding_type"] = "test.failing-execution"
    env["payload"]["source"]["native_finding_id"] = "native-retry"
    result = engine.ingest(env, now=T0)
    engine.tick(now=T0 + days(31))
    assert engine.store.get(result["finding_id"]).state == State.REMEDIATION_FAILED

    engine.reopen(result["finding_id"], by="security-team", now=T0 + days(32))
    report = engine.tick(now=T0 + days(32))
    # Executor still fails, but the retry was a deliberate human action.
    assert result["finding_id"] in report["failed"]


def test_reopen_requires_authorization_and_valid_state(engine):
    result = engine.ingest(envelope(submission_id="sub-ro"), now=T0)
    with pytest.raises(ActionError, match="cannot reopen from state 'open'"):
        engine.reopen(result["finding_id"], by="security-team", now=T0)

    env = envelope(submission_id="sub-ro2")
    env["payload"]["finding_type"] = "test.failing-execution"
    env["payload"]["source"]["native_finding_id"] = "native-ro2"
    failed = engine.ingest(env, now=T0)
    engine.tick(now=T0 + days(31))
    with pytest.raises(ActionError, match="not authorized"):
        engine.reopen(failed["finding_id"], by="team-media", now=T0 + days(32))


def test_manual_close_records_note_and_counts_as_remediation(engine):
    result = engine.ingest(envelope(submission_id="sub-close"), now=T0)
    closed = engine.close_manual(result["finding_id"], by="security-team",
                                 note="resource decommissioned", now=T0 + days(1))
    assert closed["state"] == State.REMEDIATED
    finding = engine.store.get(result["finding_id"])
    assert finding.remediation["mode"] == "manual"
    assert any(e["event"] == "closed_manual" for e in engine.audit.entries())
    # Nothing fires later.
    assert engine.tick(now=T0 + days(61))["fired"] == []

    # A recurrence after a manual close is still a Drift Revert (short clock).
    again = engine.ingest(envelope(submission_id="sub-close-2"), now=T0 + days(70))
    assert engine.store.get(again["finding_id"]).deadline_dt == T0 + days(70) + days(2)


def test_manual_close_requires_authorization_and_note(engine):
    result = engine.ingest(envelope(submission_id="sub-close-authz"), now=T0)
    with pytest.raises(ActionError, match="not authorized"):
        engine.close_manual(result["finding_id"], by="team-media", note="x", now=T0)
    with pytest.raises(ActionError, match="note explaining"):
        engine.close_manual(result["finding_id"], by="security-team", note="  ", now=T0)
