"""Test fixtures: a self-contained Security Bastard home per test, with a
deterministic clock. Deadlines measured in days are exercised in
milliseconds by passing explicit `now` values."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_bastard.engine import Engine  # noqa: E402

T0 = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)


def days(n: float) -> timedelta:
    return timedelta(days=n)


SETTINGS = """
[deadlines]
critical = 14
high = 30
medium = 60
low = 90

[snooze]
allowed_tiers = ["low", "medium"]
max_count = 3
max_days_each = 14

[extension]
allowed_tiers = ["high", "critical"]
max_days_each = 30
approvers = ["security-team", "risk-acceptance"]

[breaker]
window_minutes = 60
max_remediations = 3
max_execution_failures = 2

[drift]
revert_deadline_days = 2

[reminders]
fractions = [0.5, 0.9]

[notify]
security_channel = "#sec-ops"
{notify_extra}
"""

OWNERS = """
[[rule]]
resource_type = "aws.lambda.function"
pattern = "arn:aws:lambda:*"
[rule.owner]
id = "team-media"
kind = "team"
chat_channel = "#team-media"

[[rule]]
resource_type = "repo.dependency"
pattern = "github.com/coursera/*"
[rule.owner]
id = "team-platform"
kind = "team"
chat_channel = "#team-platform"

[[rule]]
resource_type = "pilot.resource"
pattern = "pilot/*"
[rule.owner]
id = "team-pilot"
kind = "team"
chat_channel = "#team-pilot"

[[rule]]
resource_type = "pilot.resource"
pattern = "other/*"
[rule.owner]
id = "team-other"
kind = "team"
chat_channel = "#team-other"
"""

TYPE_LIVE_DEACTIVATION = """
key = "test.live-deactivation"
title = "Live deactivation type"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
override = "medium"

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "log.direct_mutation"
params = {{ action = "set_concurrency_zero" }}

[resolution]
required_checks = ["source_poll"]

[launch]
state = "{launch_state}"
{launch_extra}

[governance]
approved_by = "security-team"
"""

TYPE_LIVE_DELETION = """
key = "test.live-deletion"
title = "Live deletion type"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
override = "critical"

[remediation]
primitive = "deletion"
mechanism = "direct_mutation"
executor = "log.direct_mutation"
params = { action = "delete_function" }
deletion_justification = "test justification"

[resolution]
required_checks = ["source_poll", "rescan"]

[launch]
state = "live"

[governance]
approved_by = "security-team"
"""

TYPE_FAILING = """
key = "test.failing-execution"
title = "Type whose executor always fails"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
override = "high"

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "test.failing"

[resolution]
required_checks = ["source_poll"]

[launch]
state = "live"

[governance]
approved_by = "security-team"
"""

TYPE_DEFINITION_AWARE = """
key = "test.definition-aware"
title = "Direct mutation paired with definition PR (ADR 0017)"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
override = "medium"

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "log.direct_mutation"
definition_executor = "log.remediation_pr"

[resolution]
required_checks = ["source_poll"]

[launch]
state = "live"

[governance]
approved_by = "security-team"
"""

TYPE_DEFINITION_FAILING = """
key = "test.definition-failing"
title = "Definition executor that always fails"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
override = "medium"

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "log.direct_mutation"
definition_executor = "test.failing"

[resolution]
required_checks = ["source_poll"]

[launch]
state = "live"

[governance]
approved_by = "security-team"
"""

TYPE_NORMALIZED = """
key = "test.normalized"
title = "Type using severity normalization (no override)"
source_id = "testsource"
resource_type = "aws.lambda.function"

[severity]
schemes = ["cvss_v3"]

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "log.direct_mutation"

[resolution]
required_checks = ["source_poll"]

[launch]
state = "live"

[governance]
approved_by = "security-team"
"""

TYPE_PILOT = """
key = "test.pilot"
title = "Pilot-scoped type"
source_id = "testsource"
resource_type = "pilot.resource"

[severity]
override = "low"

[remediation]
primitive = "deactivation"
mechanism = "direct_mutation"
executor = "log.direct_mutation"

[resolution]
required_checks = ["source_poll"]

[launch]
state = "pilot"
pilot_owner_ids = ["team-pilot"]

[governance]
approved_by = "security-team"
"""


def make_home(tmp_path: Path, launch_state="live", notify_extra="",
              launch_extra="") -> Path:
    home = tmp_path / "sbhome"
    (home / "config").mkdir(parents=True)
    (home / "finding-types").mkdir()
    (home / "config" / "settings.toml").write_text(
        SETTINGS.format(notify_extra=notify_extra))
    (home / "config" / "owners.toml").write_text(OWNERS)
    (home / "finding-types" / "deactivation.toml").write_text(
        TYPE_LIVE_DEACTIVATION.format(launch_state=launch_state,
                                      launch_extra=launch_extra))
    (home / "finding-types" / "deletion.toml").write_text(TYPE_LIVE_DELETION)
    (home / "finding-types" / "failing.toml").write_text(TYPE_FAILING)
    (home / "finding-types" / "pilot.toml").write_text(TYPE_PILOT)
    (home / "finding-types" / "normalized.toml").write_text(TYPE_NORMALIZED)
    (home / "finding-types" / "definition-aware.toml").write_text(TYPE_DEFINITION_AWARE)
    (home / "finding-types" / "definition-failing.toml").write_text(TYPE_DEFINITION_FAILING)
    return home


@pytest.fixture
def engine(tmp_path):
    return Engine(make_home(tmp_path))


@pytest.fixture
def shadow_engine(tmp_path):
    return Engine(make_home(tmp_path, launch_state="shadow"))


def envelope(kind="finding", submission_id="sub-1", payload=None, **payload_overrides):
    if payload is None:
        payload = {
            "finding_type": "test.live-deactivation",
            "source": {"id": "testsource", "native_finding_id": "native-1"},
            "resource": {
                "type": "aws.lambda.function",
                "id": "arn:aws:lambda:us-east-1:0:function:demo",
                "display_name": "demo lambda",
            },
            "native_severity": {"scheme": "tier", "value": "medium"},
            "evidence": {"summary": "test finding"},
            "detected_at": "2026-07-01T00:00:00Z",
        }
        payload.update(payload_overrides)
    return {
        "contract_version": "1.0",
        "submission_id": submission_id,
        "submitted_at": "2026-07-01T12:00:00Z",
        "submitter": {"id": "tester@coursera.org", "kind": "manual"},
        "kind": kind,
        "payload": payload,
    }


def resolution(finding_id, check_kind="source_poll", result="resolved",
               submission_id="res-1"):
    return {
        "contract_version": "1.0",
        "submission_id": submission_id,
        "submitted_at": "2026-07-02T12:00:00Z",
        "submitter": {"id": "tester@coursera.org", "kind": "manual"},
        "kind": "resolution_signal",
        "payload": {
            "finding_ref": {"finding_id": finding_id},
            "check_kind": check_kind,
            "result": result,
            "observed_at": "2026-07-02T11:00:00Z",
        },
    }
