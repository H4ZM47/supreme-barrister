"""ADR 0008 (circuit breaker + kill switch), ADR 0013 (execution failures),
ADR 0012 (shadow/pilot gating), ADR 0009 (deletion suppresses siblings)."""

from conftest import T0, days, envelope
from security_bastard.models import State


def _ingest_n(engine, n, finding_type="test.live-deactivation", resource_prefix="arn:aws:lambda:r"):
    ids = []
    for i in range(n):
        env = envelope(submission_id=f"sub-{finding_type}-{i}")
        env["payload"]["finding_type"] = finding_type
        env["payload"]["resource"]["id"] = f"{resource_prefix}{i}"
        env["payload"]["source"]["native_finding_id"] = f"native-{finding_type}-{i}"
        ids.append(engine.ingest(env, now=T0)["finding_id"])
    return ids


def test_breaker_trips_on_remediation_volume(engine):
    # Fixture cap: 3 remediations / 60 min.
    ids = _ingest_n(engine, 5)
    report = engine.tick(now=T0 + days(61))
    assert len(report["fired"]) == 3
    assert len(report["halted"]) >= 1
    assert engine.breaker.tripped()
    # Un-fired findings stay OPEN, not lost.
    states = {engine.store.get(i).state for i in ids}
    assert State.OPEN in states and State.REMEDIATED in states


def test_breaker_reset_allows_resumption(engine):
    _ingest_n(engine, 5)
    engine.tick(now=T0 + days(61))
    assert engine.breaker.tripped()
    engine.reset_breaker(by="security-team", now=T0 + days(61) + days(1))
    # Next window: remaining findings fire.
    report = engine.tick(now=T0 + days(62))
    assert len(report["fired"]) == 2


def test_execution_failure_fails_loud_no_silent_retry(engine):
    env = envelope(submission_id="sub-fail-1")
    env["payload"]["finding_type"] = "test.failing-execution"
    env["payload"]["source"]["native_finding_id"] = "native-fail-1"
    result = engine.ingest(env, now=T0)

    report = engine.tick(now=T0 + days(31))
    assert result["finding_id"] in report["failed"]
    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.REMEDIATION_FAILED
    # No retry on next tick — automated attempts halted (ADR 0013).
    report2 = engine.tick(now=T0 + days(32))
    assert report2.get("failed", []) == []
    assert engine.store.get(result["finding_id"]).state == State.REMEDIATION_FAILED


def test_failure_cluster_trips_breaker(engine):
    # Fixture cap: 2 execution failures / 60 min.
    _ingest_n(engine, 2, finding_type="test.failing-execution")
    engine.tick(now=T0 + days(31))
    tripped = engine.breaker.tripped()
    assert tripped
    assert "execution failures" in tripped["reason"]


def test_kill_switch_halts_everything(engine):
    result = engine.ingest(envelope(submission_id="sub-kill"), now=T0)
    engine.set_kill_switch(True, by="security-team", reason="investigating", now=T0 + days(60))
    report = engine.tick(now=T0 + days(61))
    assert "kill_switch" in report
    assert report["fired"] == []
    assert engine.store.get(result["finding_id"]).state == State.OPEN

    engine.set_kill_switch(False, by="security-team", reason="all clear", now=T0 + days(61))
    report = engine.tick(now=T0 + days(62))
    assert result["finding_id"] in report["fired"]


def test_shadow_mode_logs_but_never_fires(shadow_engine):
    result = shadow_engine.ingest(envelope(submission_id="sub-shadow"), now=T0)
    report = shadow_engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["shadow_expired"]
    finding = shadow_engine.store.get(result["finding_id"])
    assert finding.state == State.SHADOW_EXPIRED
    assert finding.remediation["mode"] == "shadow"
    assert "executed_at" not in finding.remediation
    assert any(e["event"] == "would_have_fired" for e in shadow_engine.audit.entries())


def test_pilot_fires_only_for_opted_in_team(engine):
    env_in = envelope(submission_id="sub-pilot-in")
    env_in["payload"]["finding_type"] = "test.pilot"
    env_in["payload"]["resource"] = {"type": "pilot.resource", "id": "pilot/one"}
    env_in["payload"]["source"]["native_finding_id"] = "native-pilot-in"
    in_scope = engine.ingest(env_in, now=T0)

    env_out = envelope(submission_id="sub-pilot-out")
    env_out["payload"]["finding_type"] = "test.pilot"
    env_out["payload"]["resource"] = {"type": "pilot.resource", "id": "other/one"}
    env_out["payload"]["source"]["native_finding_id"] = "native-pilot-out"
    out_of_scope = engine.ingest(env_out, now=T0)

    report = engine.tick(now=T0 + days(91))
    assert in_scope["finding_id"] in report["fired"]
    assert out_of_scope["finding_id"] in report["shadow_expired"]
    assert (engine.store.get(out_of_scope["finding_id"]).remediation["mode"]
            == "pilot_shadowed")


def test_deletion_suppresses_sibling_findings_on_resource(engine):
    shared_resource = "arn:aws:lambda:us-east-1:0:function:shared"

    env_deact = envelope(submission_id="sub-sib-1")
    env_deact["payload"]["resource"]["id"] = shared_resource
    env_deact["payload"]["source"]["native_finding_id"] = "native-sib-1"
    sibling = engine.ingest(env_deact, now=T0)

    env_del = envelope(submission_id="sub-sib-2")
    env_del["payload"]["finding_type"] = "test.live-deletion"
    env_del["payload"]["resource"]["id"] = shared_resource
    env_del["payload"]["source"]["native_finding_id"] = "native-sib-2"
    deletion = engine.ingest(env_del, now=T0)

    # Critical (14d) lapses long before medium (60d).
    report = engine.tick(now=T0 + days(15))
    assert deletion["finding_id"] in report["fired"]
    assert sibling["finding_id"] in report["suppressed"]
    suppressed = engine.store.get(sibling["finding_id"])
    assert suppressed.state == State.SUPPRESSED
    assert suppressed.suppressed_by == deletion["finding_id"]


def test_warning_mentions_sibling_findings(engine):
    shared = "arn:aws:lambda:us-east-1:0:function:multi"
    env1 = envelope(submission_id="sub-multi-1")
    env1["payload"]["resource"]["id"] = shared
    env1["payload"]["source"]["native_finding_id"] = "native-multi-1"
    first = engine.ingest(env1, now=T0)

    env2 = envelope(submission_id="sub-multi-2")
    env2["payload"]["finding_type"] = "test.live-deletion"
    env2["payload"]["resource"]["id"] = shared
    env2["payload"]["source"]["native_finding_id"] = "native-multi-2"
    engine.ingest(env2, now=T0 + days(1))

    # Combined picture (ADR 0009): second warning references the first finding.
    ticket_dir = engine.home / "var" / "tickets"
    tickets = list(ticket_dir.glob("SB-*.md"))
    assert len(tickets) == 2
    newest = max(tickets, key=lambda p: p.stat().st_mtime)
    assert first["finding_id"] in newest.read_text()
