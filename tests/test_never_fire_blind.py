"""ADR 0003: owner + confirmed delivery are hard preconditions for firing."""

from conftest import T0, days, envelope, make_home
from security_bastard.engine import Engine
from security_bastard.models import State


def test_unowned_resource_blocks_instead_of_firing(engine):
    env = envelope(submission_id="sub-unowned")
    env["payload"]["resource"]["id"] = "arn:something:no-rule-matches"
    env["payload"]["resource"]["type"] = "aws.lambda.function"
    # No rule matches this id? The fixture pattern is arn:aws:lambda:* — use a
    # non-matching id.
    env["payload"]["resource"]["id"] = "unmatched:resource:id"
    result = engine.ingest(env, now=T0)
    assert result["owner"] is None

    report = engine.tick(now=T0 + days(61))
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.BLOCKED_UNOWNED
    assert result["finding_id"] in report["blocked"]
    assert report["fired"] == []

    # Escalated at ingest, not just at deadline.
    events = [e["event"] for e in engine.audit.entries()]
    assert "unowned_escalated" in events


def test_assigning_owner_unblocks_and_next_tick_fires(engine):
    env = envelope(submission_id="sub-unowned2")
    env["payload"]["resource"]["id"] = "unmatched:resource:id2"
    result = engine.ingest(env, now=T0)
    engine.tick(now=T0 + days(61))
    assert engine.store.get(result["finding_id"]).state == State.BLOCKED_UNOWNED

    engine.assign_owner(result["finding_id"], "team-media", by="security-team",
                        now=T0 + days(62))
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.OPEN
    assert finding.delivered_anywhere()  # re-warned on assignment

    report = engine.tick(now=T0 + days(62))
    assert result["finding_id"] in report["fired"]


def test_all_channels_failed_blocks_instead_of_firing(tmp_path):
    home = make_home(tmp_path, notify_extra='fail_channels = ["ticket", "chat"]')
    engine = Engine(home)
    result = engine.ingest(envelope(), now=T0)
    finding = engine.store.get(result["finding_id"])
    assert not finding.delivered_anywhere()

    report = engine.tick(now=T0 + days(61))
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.BLOCKED_UNDELIVERED
    assert report["fired"] == []


def test_one_delivered_channel_is_sufficient(tmp_path):
    home = make_home(tmp_path, notify_extra='fail_channels = ["chat"]')
    engine = Engine(home)
    result = engine.ingest(envelope(), now=T0)
    finding = engine.store.get(result["finding_id"])
    assert finding.delivery["chat"]["status"] == "failed"
    assert finding.delivery["ticket"]["status"] == "delivered"

    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]


def test_ownership_conflict_is_audited_but_resolver_wins(engine):
    env = envelope(submission_id="sub-conflict")
    env["payload"]["ownership_hint"] = {"owner_id": "someone-else", "kind": "individual"}
    result = engine.ingest(env, now=T0)
    finding = engine.store.get(result["finding_id"])
    assert finding.owner["id"] == "team-media"
    assert finding.ownership_conflict == {"resolver": "team-media", "hint": "someone-else"}
    events = [e["event"] for e in engine.audit.entries()]
    assert "ownership_conflict" in events
