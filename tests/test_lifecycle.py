"""Core lifecycle: ingest -> warn -> resolve or remediate."""

import pytest

from conftest import T0, days, envelope, resolution
from security_bastard.errors import ActionError, SeverityError
from security_bastard.models import State


def test_ingest_creates_open_finding_with_tier_table_deadline(engine):
    result = engine.ingest(envelope(), now=T0)
    assert result["duplicate"] is False
    assert result["severity"] == "medium"
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.OPEN
    # ADR 0014: medium -> 60 days from ingestion (clock starts at ingestion).
    assert finding.deadline_dt == T0 + days(60)
    assert finding.owner["id"] == "team-media"
    # ADR 0003: warning delivery recorded per channel.
    assert finding.delivered_anywhere()


def test_unknown_finding_type_rejected(engine):
    with pytest.raises(ActionError, match="centrally governed"):
        engine.ingest(envelope(finding_type="not.registered"), now=T0)


def test_source_mismatch_rejected(engine):
    env = envelope()
    env["payload"]["source"]["id"] = "wrong-source"
    with pytest.raises(ActionError, match="fed by source"):
        engine.ingest(env, now=T0)


def test_unknown_severity_rejected_not_guessed(engine):
    env = envelope(submission_id="sub-sev")
    env["payload"]["finding_type"] = "test.normalized"
    env["payload"]["native_severity"] = {"scheme": "cvss_v3", "value": "not-a-number"}
    with pytest.raises(SeverityError):
        engine.ingest(env, now=T0)


def test_scheme_restriction_enforced(engine):
    env = envelope(submission_id="sub-scheme")
    env["payload"]["finding_type"] = "test.normalized"
    env["payload"]["native_severity"] = {"scheme": "sonarqube", "value": "BLOCKER"}
    with pytest.raises(SeverityError, match="accepts severity schemes"):
        engine.ingest(env, now=T0)


def test_idempotent_replay_returns_original_response(engine):
    first = engine.ingest(envelope(submission_id="same-id"), now=T0)
    replay = engine.ingest(envelope(submission_id="same-id"), now=T0 + days(1))
    assert replay["finding_id"] == first["finding_id"]
    assert replay["idempotent_replay"] is True
    assert len(engine.store.list()) == 1


def test_duplicate_open_finding_not_recreated(engine):
    first = engine.ingest(envelope(submission_id="sub-a"), now=T0)
    dup = engine.ingest(envelope(submission_id="sub-b"), now=T0 + days(1))
    assert dup["duplicate"] is True
    assert dup["finding_id"] == first["finding_id"]
    assert len(engine.store.list()) == 1


def test_recurrence_after_close_gets_fresh_finding_and_clock(engine):
    first = engine.ingest(envelope(submission_id="sub-a"), now=T0)
    engine.ingest(resolution(first["finding_id"]), now=T0 + days(1))
    assert engine.store.get(first["finding_id"]).state == State.RESOLVED

    again = engine.ingest(envelope(submission_id="sub-c"), now=T0 + days(10))
    assert again["duplicate"] is False
    assert again["recurrence"] is True
    fresh = engine.store.get(again["finding_id"])
    assert fresh.deadline_dt == T0 + days(10) + days(60)


def test_resolution_signal_closes_before_deadline(engine):
    result = engine.ingest(envelope(), now=T0)
    response = engine.ingest(resolution(result["finding_id"]), now=T0 + days(5))
    assert response["state"] == State.RESOLVED
    # Deadline tick afterwards does nothing.
    report = engine.tick(now=T0 + days(61))
    assert report["fired"] == []


def test_multi_check_corroboration_required(engine):
    env = envelope(submission_id="sub-del")
    env["payload"]["finding_type"] = "test.live-deletion"
    env["payload"]["source"]["native_finding_id"] = "native-del"
    result = engine.ingest(env, now=T0)

    # Deletion type requires source_poll AND rescan (Question 3: combined).
    one = engine.ingest(resolution(result["finding_id"], "source_poll",
                                   submission_id="r1"), now=T0 + days(1))
    assert one["state"] == State.OPEN

    both = engine.ingest(resolution(result["finding_id"], "rescan",
                                    submission_id="r2"), now=T0 + days(2))
    assert both["state"] == State.RESOLVED


def test_still_open_signal_reopens_check_requirement(engine):
    env = envelope(submission_id="sub-del2")
    env["payload"]["finding_type"] = "test.live-deletion"
    env["payload"]["source"]["native_finding_id"] = "native-del2"
    result = engine.ingest(env, now=T0)
    fid = result["finding_id"]

    engine.ingest(resolution(fid, "source_poll", submission_id="r3"), now=T0 + days(1))
    engine.ingest(resolution(fid, "rescan", result="still_open", submission_id="r4"),
                  now=T0 + days(2))
    assert engine.store.get(fid).state == State.OPEN


def test_deadline_lapse_fires_remediation(engine):
    result = engine.ingest(envelope(), now=T0)
    report = engine.tick(now=T0 + days(60) + days(1))
    assert result["finding_id"] in report["fired"]
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.REMEDIATED
    assert finding.remediation["mode"] == "live"


def test_late_resolution_signal_after_remediation_changes_nothing(engine):
    result = engine.ingest(envelope(), now=T0)
    engine.tick(now=T0 + days(61))
    response = engine.ingest(resolution(result["finding_id"], submission_id="late"),
                             now=T0 + days(62))
    assert "already closed" in response["note"]
    assert engine.store.get(result["finding_id"]).state == State.REMEDIATED
