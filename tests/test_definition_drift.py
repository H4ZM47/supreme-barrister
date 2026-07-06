"""ADR 0017: remediate the Definition, not just the live instance.

The 'terraform apply: I fixed it' gap — a live-only mutation of an
IaC-managed resource gets reverted by the next deploy, and the recurrence
would otherwise earn a silent fresh clock."""

import pytest

from conftest import T0, days, envelope, resolution
from security_bastard.contract import validate_envelope
from security_bastard.errors import ContractError, PolicyError
from security_bastard.models import State

TF_DEFINITION = {
    "managed_by": "terraform",
    "repo": "github.com/coursera/infra-live",
    "path": "services/demo/lambda.tf",
}


def _env(submission_id, finding_type, definition=None, native_id=None):
    env = envelope(submission_id=submission_id)
    env["payload"]["finding_type"] = finding_type
    env["payload"]["source"]["native_finding_id"] = native_id or f"native-{submission_id}"
    if definition:
        env["payload"]["resource"]["definition"] = definition
    return env


# -- blocking: known-IaC + no definition handling ---------------------------

def test_iac_managed_without_definition_handling_blocks(engine):
    result = engine.ingest(
        _env("sub-tf-block", "test.live-deactivation", TF_DEFINITION), now=T0)
    report = engine.tick(now=T0 + days(61))

    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.BLOCKED_DEFINITION
    assert result["finding_id"] in report["blocked"]
    assert report["fired"] == []
    events = [e["event"] for e in engine.audit.entries()]
    assert "blocked_definition" in events


def test_unmanaged_resource_direct_mutation_proceeds(engine):
    result = engine.ingest(
        _env("sub-none", "test.live-deactivation", {"managed_by": "none"}), now=T0)
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]


def test_unknown_management_proceeds_backstopped_by_drift_detection(engine):
    result = engine.ingest(
        _env("sub-unknown", "test.live-deactivation", {"managed_by": "unknown"}),
        now=T0)
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]


# -- definition-aware firing -------------------------------------------------

def test_definition_aware_type_opens_definition_pr_at_ingest(engine):
    result = engine.ingest(
        _env("sub-defpr", "test.definition-aware", TF_DEFINITION), now=T0)
    finding = engine.store.get(result["finding_id"])
    pr_path = finding.remediation["definition_plan"]["pr"]
    content = open(pr_path).read()
    assert "infra-live" in content            # targets the deploy config
    # The warning tells the owner about the deploy-config PR.
    ticket = (engine.home / "var" / "tickets" / f"{result['finding_id']}.md").read_text()
    assert "deploy-config remediation PR" in ticket


def test_definition_aware_fire_executes_definition_then_live(engine):
    result = engine.ingest(
        _env("sub-deffire", "test.definition-aware", TF_DEFINITION), now=T0)
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]

    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.REMEDIATED
    assert finding.remediation["definition_result"]["ok"] is True
    assert finding.remediation["result"]["ok"] is True
    # Definition PR was auto-merged.
    assert "Auto-merged" in open(finding.remediation["definition_plan"]["pr"]).read()


def test_definition_aware_without_definition_info_fires_live_only(engine):
    result = engine.ingest(_env("sub-nodef", "test.definition-aware"), now=T0)
    report = engine.tick(now=T0 + days(61))
    assert result["finding_id"] in report["fired"]
    finding = engine.store.get(result["finding_id"])
    assert "definition_result" not in finding.remediation


def test_definition_failure_skips_live_mutation_and_fails_loud(engine):
    result = engine.ingest(
        _env("sub-deffail", "test.definition-failing", TF_DEFINITION), now=T0)
    report = engine.tick(now=T0 + days(61))

    finding = engine.store.get(result["finding_id"])
    assert finding.state == State.REMEDIATION_FAILED
    assert result["finding_id"] in report["failed"]
    assert finding.remediation["definition_result"]["ok"] is False
    # Live mutation never ran: a live-only change would revert anyway.
    assert "result" not in finding.remediation


# -- drift revert backstop ----------------------------------------------------

def test_drift_revert_gets_short_clock_and_escalates(engine):
    first = engine.ingest(_env("sub-drift-1", "test.live-deactivation",
                               native_id="native-drift"), now=T0)
    engine.tick(now=T0 + days(61))
    assert engine.store.get(first["finding_id"]).state == State.REMEDIATED

    # Deploy re-creates the bad state; submitter reports it again.
    t1 = T0 + days(65)
    again = engine.ingest(_env("sub-drift-2", "test.live-deactivation",
                               native_id="native-drift"), now=t1)
    assert again["recurrence"] is True
    fresh = engine.store.get(again["finding_id"])
    # Short revert clock (2d in fixtures), NOT a fresh 60d tier clock.
    assert fresh.deadline_dt == t1 + days(2)
    events = [e["event"] for e in engine.audit.entries()]
    assert "drift_revert_detected" in events


def test_recurrence_after_resolution_keeps_full_clock(engine):
    first = engine.ingest(_env("sub-fix-1", "test.live-deactivation",
                               native_id="native-fix"), now=T0)
    engine.ingest(resolution(first["finding_id"], submission_id="res-fix"),
                  now=T0 + days(5))
    assert engine.store.get(first["finding_id"]).state == State.RESOLVED

    t1 = T0 + days(30)
    again = engine.ingest(_env("sub-fix-2", "test.live-deactivation",
                               native_id="native-fix"), now=t1)
    fresh = engine.store.get(again["finding_id"])
    assert fresh.deadline_dt == t1 + days(60)   # legitimate regression, full clock
    events = [e["event"] for e in engine.audit.entries()]
    assert "drift_revert_detected" not in events


# -- contract & policy validation ---------------------------------------------

def test_contract_definition_requires_managed_by():
    env = envelope()
    env["payload"]["resource"]["definition"] = {"repo": "x"}
    with pytest.raises(ContractError, match="managed_by"):
        validate_envelope(env)


def test_definition_executor_forbidden_on_pr_mechanism(tmp_path):
    from security_bastard.policy import FindingTypeRegistry
    d = tmp_path / "types"
    d.mkdir()
    (d / "bad.toml").write_text("""
key = "bad.type"
title = "T"
source_id = "s"
resource_type = "r"
[remediation]
primitive = "deactivation"
mechanism = "remediation_pr"
executor = "log.remediation_pr"
definition_executor = "log.remediation_pr"
[resolution]
required_checks = ["source_poll"]
[launch]
state = "shadow"
[governance]
approved_by = "security-team"
""")
    with pytest.raises(PolicyError, match="definition_executor"):
        FindingTypeRegistry.load(d)
