"""Contract validation, severity normalization, governance validation, and
audit chain integrity (ADR 0005, 0010, 0015, 0016)."""

import pytest

from conftest import T0, envelope, make_home
from security_bastard import severity
from security_bastard.contract import validate_envelope
from security_bastard.engine import Engine
from security_bastard.errors import ContractError, PolicyError, SeverityError
from security_bastard.policy import FindingTypeRegistry


# -- contract ------------------------------------------------------------

def test_valid_envelope_passes():
    validate_envelope(envelope())


def test_missing_required_fields_named_in_error():
    env = envelope()
    del env["payload"]["source"]["native_finding_id"]
    with pytest.raises(ContractError, match=r"\$\.payload\.source\.native_finding_id"):
        validate_envelope(env)


def test_wrong_contract_version_rejected():
    env = envelope()
    env["contract_version"] = "2.0"
    with pytest.raises(ContractError, match="contract_version"):
        validate_envelope(env)


def test_bad_timestamp_rejected():
    env = envelope()
    env["payload"]["detected_at"] = "yesterday"
    with pytest.raises(ContractError, match="RFC 3339"):
        validate_envelope(env)


def test_resolution_ref_requires_id_or_triple():
    env = envelope(kind="resolution_signal", payload={
        "finding_ref": {"resource_id": "only-this"},
        "check_kind": "source_poll",
        "result": "resolved",
        "observed_at": "2026-07-01T00:00:00Z",
    })
    with pytest.raises(ContractError, match="finding_id or all of"):
        validate_envelope(env)


def test_unknown_extra_fields_tolerated():
    env = envelope()
    env["future_field"] = {"anything": True}
    env["payload"]["another"] = 1
    validate_envelope(env)


# -- severity (ADR 0010) ---------------------------------------------------

@pytest.mark.parametrize("scheme,value,tier", [
    ("cvss_v3", 9.8, "critical"),
    ("cvss_v3", 7.0, "high"),
    ("cvss_v3", 5.5, "medium"),
    ("cvss_v3", 1.2, "low"),
    ("cvss_v4", "9.1", "critical"),
    ("sonarqube", "BLOCKER", "critical"),
    ("sonarqube", "CRITICAL", "high"),
    ("sonarqube", "MAJOR", "medium"),
    ("sonarqube", "INFO", "low"),
    ("tier", "High", "high"),
])
def test_normalization_table(scheme, value, tier):
    assert severity.normalize(scheme, value) == tier


@pytest.mark.parametrize("scheme,value", [
    ("cvss_v3", 11.0),
    ("cvss_v3", "NaN-ish"),
    ("sonarqube", "SEVERE"),
    ("tier", "urgent"),
    ("unknown-scheme", "x"),
])
def test_normalization_rejects_never_guesses(scheme, value):
    with pytest.raises(SeverityError):
        severity.normalize(scheme, value)


# -- governance (ADR 0005, 0002) -------------------------------------------

def _write_type(tmp_path, body):
    d = tmp_path / "types"
    d.mkdir(exist_ok=True)
    (d / "t.toml").write_text(body)
    return d


BASE_TYPE = """
key = "x.y"
title = "T"
source_id = "s"
resource_type = "r"
[remediation]
primitive = "{primitive}"
mechanism = "direct_mutation"
executor = "log.direct_mutation"
{extra_remediation}
[resolution]
required_checks = ["source_poll"]
[launch]
state = "shadow"
{governance}
"""


def test_type_without_approval_refuses_to_load(tmp_path):
    d = _write_type(tmp_path, BASE_TYPE.format(
        primitive="deactivation", extra_remediation="", governance=""))
    with pytest.raises(PolicyError, match="centrally governed"):
        FindingTypeRegistry.load(d)


def test_deletion_without_justification_refuses_to_load(tmp_path):
    d = _write_type(tmp_path, BASE_TYPE.format(
        primitive="deletion", extra_remediation="",
        governance='[governance]\napproved_by = "security-team"'))
    with pytest.raises(PolicyError, match="deletion_justification"):
        FindingTypeRegistry.load(d)


def test_deletion_with_justification_loads(tmp_path):
    d = _write_type(tmp_path, BASE_TYPE.format(
        primitive="deletion",
        extra_remediation='deletion_justification = "because reasons"',
        governance='[governance]\napproved_by = "security-team"'))
    registry = FindingTypeRegistry.load(d)
    assert registry.get("x.y").primitive == "deletion"


# -- audit log (ADR 0015) ---------------------------------------------------

def test_audit_chain_verifies_and_detects_tampering(tmp_path):
    engine = Engine(make_home(tmp_path))
    engine.ingest(envelope(), now=T0)
    engine.ingest(envelope(submission_id="sub-2",
                           payload=None), now=T0)  # duplicate -> more entries

    result = engine.verify_audit()
    assert result["ok"], result["detail"]

    # Tamper with one entry: verification must fail.
    path = engine.home / "var" / "audit.jsonl"
    lines = path.read_text().splitlines()
    lines[0] = lines[0].replace("ingested", "REWRITTEN")
    path.write_text("\n".join(lines) + "\n")
    ok, detail = engine.audit.verify()
    assert not ok
    assert "seq" in detail


def test_audit_records_full_lifecycle(tmp_path):
    from conftest import days, resolution
    engine = Engine(make_home(tmp_path))
    result = engine.ingest(envelope(), now=T0)
    engine.snooze(result["finding_id"], by="team-media", days=3, now=T0 + days(1))
    engine.ingest(resolution(result["finding_id"]), now=T0 + days(2))

    events = [e["event"] for e in engine.audit.entries()]
    for expected in ("ingested", "warned", "snoozed", "resolution_signal", "resolved"):
        assert expected in events, f"missing {expected} in {events}"
