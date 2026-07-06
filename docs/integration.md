# Integration Guide

How to onboard a new Source end-to-end, author a Finding Type, and extend the
system with real executors, notifiers, and owner resolvers.

## Onboarding a new Source

Security Bastard never talks to a Source directly (ADR 0016) — "onboarding a
Source" means building a **submitter** for it and defining the **Finding
Types** it feeds. The checklist:

1. **Characterize the Source.** For each finding class you want enforced:
   a stable `native_finding_id`? (mandatory — dedup and resolution correlation
   hang off it), the native severity scheme (CVSS? tool-specific levels?),
   the resource identifier and type, and whether the Source knows ownership
   or IaC-management facts (both help; neither is required).
2. **Propose the Finding Type(s).** Write the TOML (below); anyone can
   propose, only the security team approves (ADR 0005). The review decides:
   severity normalization vs. override, deactivation vs. deletion (deletion
   needs written justification, ADR 0002), remediation mechanism and executor,
   required resolution checks, and definition handling for IaC-managed
   resource types (ADR 0017).
3. **Cover ownership.** Verify the owner rules (or production resolvers)
   resolve the resources this Source reports. Unowned findings block and
   escalate — a Source whose resources mostly don't resolve will mostly
   generate escalations, not enforcement.
4. **Build the submitter pipeline** against the
   [ingestion guide](ingestion.md): poll/subscribe to the Source, map to the
   contract, submit findings, and — critical — submit resolution signals for
   every required check kind. The pipeline lives *outside* Security Bastard's
   core, deployed and owned like any other service.
5. **Shadow Mode.** Watch a full cycle: owner-resolution accuracy,
   `would_have_fired` correctness, dispute rate, deadline fit. Tune, then
   graduate to pilot, then live (ADR 0012).

## Authoring a Finding Type

One TOML file in `finding-types/`. Complete reference
([live examples](../finding-types/)):

```toml
key = "source.finding-class"          # globally unique; referenced by submissions
title = "Human-readable title"
description = """Shown to owners in context."""
source_id = "my-source"               # submissions must match
resource_type = "aws.lambda.function" # submissions must match; drives owner resolution

[severity]
# Pick ONE of:
override = "high"                     # fixed tier for this class (ADR 0010 override)
# schemes = ["cvss_v3"]               # or: normalize, restricted to these schemes

[remediation]
primitive = "deactivation"            # or "deletion" (requires justification)
mechanism = "direct_mutation"         # or "remediation_pr"
executor = "log.direct_mutation"      # must exist in the executor registry
definition_executor = "log.remediation_pr"  # direct_mutation only: pairs a deploy-config
                                            # change with the live mutation (ADR 0017)
params = { action = "set_reserved_concurrency_zero" }   # passed to the executor
# deletion_justification = """Required prose when primitive = "deletion"."""

[resolution]
required_checks = ["source_poll"]     # subset of: source_poll, source_event, rescan
                                      # ALL listed kinds must corroborate to resolve

[launch]
state = "shadow"                      # shadow -> pilot -> live, never skip (ADR 0012)
# pilot_owner_ids = ["team-x"]        # required when state = "pilot"

[governance]
proposed_by = "you@coursera.org"
approved_by = "security-team"         # registry refuses to load without this
approved_at = "2026-07-06"
```

The registry validates at startup and refuses the whole load on any violation
(unapproved type, unjustified deletion, unknown executor, bad check kinds) —
an ungoverned type can never become silently enforceable.

## Extension points

All four seams are small interfaces. Dev implementations write files under
`var/`; production implementations do the real thing behind the same
signatures.

### Custom executors (real remediation)

```python
from security_bastard.remediation import Executor, ExecutionResult

class LambdaConcurrencyExecutor(Executor):
    key = "aws.lambda.set_concurrency_zero"

    def plan(self, finding, params, now):
        return None   # direct mutation: nothing to stage at ingest

    def execute(self, finding, params, now):
        # Use a credential scoped to EXACTLY this action (ADR 0006).
        arn = finding.resource["id"]
        ...  # PutFunctionConcurrency(arn, 0)
        return ExecutionResult(True, f"reserved concurrency set to 0 on {arn}")
```

For `remediation_pr` executors, `plan()` runs at Finding creation and must
open the PR (return `{"pr": <url>, "opened_at": ...}` — the warning links it);
`execute()` is the deadline auto-merge.

Wire in by constructing the engine with an extended registry (the stock CLI
uses defaults, so production deployments use a small entrypoint):

```python
from security_bastard.remediation import default_registry
executors = default_registry(home / "var")
executors[LambdaConcurrencyExecutor.key] = LambdaConcurrencyExecutor()
engine = Engine(home, executors=executors)
```

Return `ExecutionResult(False, detail)` on any failure — the engine handles
fail-loud, breaker counting, and halting retries (ADR 0013). Never raise for
expected failures; never retry internally.

### Custom notifiers (Jira, Slack)

Implement the two-method interface in `notify.py`:

```python
class Notifier:
    channel: str                                    # "ticket" or "chat"
    def deliver(self, finding, subject, body, now) -> DeliveryResult: ...
    def notify_security(self, subject, body, now): ...
```

`deliver()` must return an honest `DeliveryResult(status="delivered"|"failed",
detail=...)` — delivery confirmation gates firing (ADR 0003), so "I posted to
a channel that might not exist" must be `failed`, not `delivered`. Notifiers
are constructed in `Engine.__init__` (`engine.py`) — swap the classes there;
a config-driven notifier registry is listed in the README production gaps.

### Custom owner resolvers (tags, CODEOWNERS, service catalog)

```python
from security_bastard.owners import OwnerResolver, Owner

class ServiceCatalogResolver(OwnerResolver):
    def resolve(self, resource: dict) -> Owner | None:
        ...  # confident answer or None — None blocks enforcement, never guess
```

Wired in `Engine.__init__`. The contract is confident-or-nothing: a wrong
owner is worse than no owner (the warning goes to someone who ignores it, and
the remediation still fires).

### New severity schemes

Three places, kept in sync: `severity.py` (the mapping — reject unknown
values, never guess), `contract.py` `SEVERITY_SCHEMES`, and
`contracts/schemas/finding-submission.v1.schema.json`. Add normalization
tests in `tests/test_contract_and_audit.py`.

## Testing an integration

- Unit-test executors/notifiers against their interfaces (see
  `tests/conftest.py` for the fixture-home pattern — a throwaway home with
  your types in `finding-types/`).
- Run the full lifecycle in dev with a simulated clock:
  `sb ingest ... --now T0`, then `sb tick --now T0+61d` and inspect
  `var/tickets/`, `var/prs/`, `var/remediations.log`, and the audit log.
- In staging, run your real submitter against a shadow-state type and compare
  `would_have_fired` decisions to what you'd expect by hand.
