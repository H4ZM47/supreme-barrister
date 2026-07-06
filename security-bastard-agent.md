# Security Bastard Agent (working title)

## Problem

Security work carries a structural tax. Getting findings fixed costs social and political capital, and the team spends much of its time hounding owners to remediate and fighting fires. No amount of preventative control fully eliminates this load, because risk isn't always knowable in advance: new vulnerabilities and flaws get discovered, runtimes and dependencies reach end of life, and so on. There will always be a baseline of reactive remediation work.

## Solution

An agentic enforcement layer that converts unresolved security Findings into automatic, deadline-triggered Remediation against the offending Resource. The destructiveness is the point: a credible threat of breakage motivates engineering teams to react faster and prioritize the fix, instead of letting findings sit.

This flips the default posture from "negotiate and chase" to "remediate by default." Rather than debating priority, the offending resource is deactivated or deleted unless the Owner fixes it first.

Security Bastard is a **pure enforcer, not a detector** ([ADR 0001](docs/adr/0001-pure-enforcer-not-detector.md)). It never runs its own scanning or analysis — it only consumes Findings already produced by existing, trusted scanners (SAST, SCA, cloud security posture, etc.), each called a **Source**. Onboarding a Source is what creates the opportunity to define new **Finding Types** against it; Finding Types aren't picked independently of what's available to ingest.

Security Bastard never calls out to a Source's own API. It exposes one generic **Ingestion Contract** — a stable Finding schema (resource identifier, Finding Type key, native severity, evidence/link back to the Source) — and only receives Findings (and later, Resolution check results) pushed in through it. Whatever talks to a given Source is somebody else's problem: a person hand-assembling a Finding for dev/test today, an automated pipeline in production later, both submitting through the exact same contract. ([ADR 0016](docs/adr/0016-push-based-ingestion-contract.md))

## How it works

1. A Source reports a Finding — a bad condition on a specific Resource (one Lambda on an EOL runtime, one reachable critical CVE in one repo's dependency tree).
2. Security Bastard resolves a confident **Owner** for the Resource (tags, CODEOWNERS, service catalog — whichever is authoritative for that resource type, with an independent lookup as a tie-breaker if sources disagree) and computes a **Severity** (normalized programmatically from the Source's native scale by default, with an explicit override available per Finding Type when the automatic mapping doesn't fit).
3. The agent sends a **Warning** to the Owner stating the deadline and what will happen if it lapses. The deadline scales with Severity — higher risk, shorter window:

   | Severity | Deadline |
   |---|---|
   | Critical | 14 days |
   | High | 30 days |
   | Medium | 60 days |
   | Low | 90 days |

   Every Finding Type's deadline comes from this same fixed table, keyed by severity tier ([ADR 0014](docs/adr/0014-fixed-severity-deadline-tiers.md)) — the day counts themselves are a starting proposal, tuned during Shadow Mode/Pilot Scope, not fixed forever. For example:
   - **End-of-life Lambda runtime (medium severity):** "This Lambda function uses an end-of-life runtime and will be deactivated in 60 days. To keep it running, migrate to a supported runtime before the deadline."
   - **Reachable critical dependency vulnerability (critical severity):** "This dependency has a critical vulnerability and static analysis shows the code path is reachable. The dependency will be removed from your project in 14 days to remediate it."
4. If a **Resolution check** (Source polling, a Source-pushed close event, or a triggered re-scan — combined as needed per Finding Type for reliability) confirms the Finding is fixed before the deadline, the Warning is cancelled. As with the original Finding, Security Bastard never performs this check itself — whatever submitted the Finding does the polling/listening/re-scanning against the Source and pushes the result back through the Ingestion Contract.
5. Otherwise, **Remediation** fires: the Resource is either **Deactivated** (reversible — concurrency to 0, role suspended, flag killed) or **Deleted** (irreversible), per what that Finding Type specifies. Deactivation is the default for every new Finding Type; Deletion is opt-in and must be explicitly justified at authoring time ([ADR 0002](docs/adr/0002-default-remediation-primitive-is-reversible.md)).

### Never fire blind

Remediation never fires without two confirmed preconditions ([ADR 0003](docs/adr/0003-never-fire-blind.md)):

- **A confident Owner is resolved.** A Finding on an unowned Resource can't reach enforcement — it escalates as its own problem instead.
- **The Warning is confirmed delivered** on at least one channel. The deadline clock still starts at ingestion, but if every channel fails, Remediation is blocked and escalated rather than silently expiring.

### Where the Owner sees and acts on a Finding

The Warning and every subsequent action (Snooze, Extension request, Dispute) go out across all three surfaces at once, all writing back to one underlying Finding record:

- **Ticket** — the durable, queryable record of the Finding's full lifecycle.
- **Chat** — the actual attention-getting nudge, with inline actions to act immediately.
- **Dashboard** — the consolidated view across all of an Owner's (or a Resource's) open Findings.

### When a Remediation execution itself fails

A failure to fire (the delete API errors, a PR auto-merge hits a branch-protection conflict, a Direct Mutation half-completes) is distinct from being *blocked* from firing — and is treated as its own signal, not a transient error to retry quietly. A single execution failure fails loud immediately: it pages security, marks that Finding "remediation failed — needs manual intervention," and halts further automated attempts on that Finding. A cluster of execution failures across different Findings in a short window escalates further into the same systemic-failure posture as the Circuit Breaker below, since it likely means a credential or permission regression is breaking every Finding of one resource type the same way. ([ADR 0013](docs/adr/0013-execution-failures-feed-circuit-breaker.md))

### Escape valves

Three ways a Finding can avoid Remediation without it becoming a loophole for the program's core premise:

- **Snooze** — self-service, bounded, logged and visible to security leadership. Available only on low/medium-severity Findings.
- **Extension** — a deadline extension on high/critical-severity Findings, grantable only by an approver outside the Owner's own chain. Never self-service, so the threat stays credible exactly where it matters most. ([ADR 0004](docs/adr/0004-escape-valve-tiered-by-severity.md))
- **Dispute** — a claim that the Finding is simply wrong (dead code path, resource already being decommissioned), not just inconveniently timed. Always available and reviewed by the security team, but filing one does **not** pause the deadline — only an upheld dispute resolved before the deadline cancels Remediation. This keeps disputing honest rather than becoming a free stealth-snooze. ([ADR 0007](docs/adr/0007-dispute-does-not-pause-deadline.md))

### Execution mechanism

How Remediation is actually carried out depends on the Resource type, to keep Security Bastard's own credential footprint as narrow as possible ([ADR 0006](docs/adr/0006-remediation-execution-pr-or-direct-mutation.md)):

- **Remediation PR** — for repo- or IaC-defined resources, Security Bastard opens the PR at Finding-creation time (not at the deadline), so the Owner can see the exact diff and resolve the Finding by merging it early. Auto-merges at the deadline if untouched.
- **Direct Mutation** — for everything else (a running Lambda's live config, an IAM role), Security Bastard calls the resource's own API directly, using credentials scoped as tightly as possible to the exact action the Finding Type needs — never broader.

**Remediate the Definition, not just the instance** ([ADR 0017](docs/adr/0017-remediate-the-definition-not-just-the-instance.md)): a Direct Mutation against an IaC-managed resource is a no-op — the next `terraform apply` re-creates the deleted resource from its unchanged deploy config, and the recurrence would otherwise earn a fresh full clock, silently neutering enforcement. So:

- Submissions can carry `resource.definition` (how the resource is materialized: terraform, CloudFormation, etc.).
- Direct-mutation Finding Types declare a **definition executor**: when the Definition is known, a deploy-config remediation PR opens at Finding creation alongside the Warning; at the deadline, the Definition change lands *first*, then the live mutation. If the Definition step fails, the live step is skipped and the failure is loud — a live-only change would just revert.
- A resource *known* to be IaC-managed hitting a Finding Type with no definition handling **blocks and escalates** instead of firing an ineffective remediation — same fail-loud family as never-fire-blind.
- **Drift Revert backstop** for resources whose management is unknown: a Finding recurring after a prior *Remediation* (unlike after a Resolution, which legitimately gets a fresh clock) escalates to security and gets a short revert deadline (days, not a fresh tier window).

### Resource-level coordination

A single Resource can carry multiple open Findings at once, from the same or different Finding Types. Security Bastard tracks these with Resource-level awareness rather than treating each Finding as fully isolated: an Owner sees one combined picture of a Resource's open Findings instead of separate uncoordinated Warnings, and a Deletion suppresses any other Findings still pending against the same now-gone Resource. ([ADR 0009](docs/adr/0009-resource-level-finding-coordination.md))

### Systemic safety net

Every mechanism above operates per-Finding. None of them catch a systemic failure — a deadline-calculation bug, mass false positives from a Source, or compromised credentials — where many individually-plausible Remediations fire in a burst. Two independent backstops sit above the per-Finding machinery ([ADR 0008](docs/adr/0008-circuit-breaker-and-kill-switch.md)):

- **Circuit Breaker** — an automatic, system-wide cap on destructive Remediations per time window. Breaching it halts all further Remediation and pages security, treating volume itself as a signal even when no single Finding looks wrong.
- **Kill Switch** — a manual, immediate, org-wide halt, independent of the Circuit Breaker, for when a human notices a problem before volume alone would trip it.

### Audit trail

Every Finding's state transitions (ingested → warned → snoozed/extended/disputed → resolved/remediated/failed) are written to a dedicated, append-only Audit Log independent of the ticket system, so the record survives even a compromised or misconfigured ticket. Visible to the security team and engineering leadership — not org-wide, since the log is effectively a map of every resource with a known weakness and exactly when it'll be acted on. ([ADR 0015](docs/adr/0015-dedicated-audit-log.md))

## Governance

- **Finding Types are centrally governed.** Anyone may propose one, but only the security team can approve it going live — regardless of whose resources it would target. There's no self-service authoring sandboxed to a team's own resources, which would create an obvious incentive to author a toothless version of a Finding Type for exactly the findings biting that team. ([ADR 0005](docs/adr/0005-finding-types-centrally-governed.md))
- **A one-time, org-level Charter is required before any Finding Type can exist at all.** Engineering leadership signs off, once, on the underlying premise — a security team's bot may deactivate or delete other teams' production resources — rather than this being a unilateral security-team decision or something re-litigated per Finding Type. ([ADR 0011](docs/adr/0011-org-charter-required-once.md))

## Rollout

Every Finding Type launches through two gated stages before going fully live org-wide ([ADR 0012](docs/adr/0012-shadow-mode-then-pilot-scope.md)):

1. **Shadow Mode** — everything runs live (ingestion, ownership resolution, real Warnings with real deadlines) except the final Remediation, which is suppressed and logged as "would have fired." Validates that the mechanism itself is correct before any resource is at risk.
2. **Pilot Scope** — fully live, including real Remediation, but restricted to one opted-in team or org unit. Validates the social and political dynamics of a real countdown with real teeth on a contained, consenting audience before wider rollout.

Which Finding Type goes through this first isn't a strategic choice — it falls out of whichever Source gets onboarded first.

## Summary

A reactive enforcement layer for security findings, built around a deliberately narrow contract: Security Bastard never detects, only enforces; it never fires without a confirmed Owner and a confirmed Warning; its destructive primitive defaults to reversible; its escape valves are tiered so they relieve pressure without recreating the negotiate-and-chase loop it exists to replace; and it never goes live on a new class of finding without first proving itself in Shadow Mode and a contained Pilot. Org-wide, an Owner who lets a deadline lapse with no Snooze, Extension, or upheld Dispute gets exactly what the Warning said they would.

See [CONTEXT.md](CONTEXT.md) for the full glossary and [docs/adr/](docs/adr/) for the architectural decisions behind this design.

## Implementation

A working MVP lives in this repo — see [README.md](README.md) for the quickstart, architecture map, documentation index (installation, deployment, operations, ingestion, integration, and owner guides under [docs/](docs/)), and the deliberate production gaps. The [Ingestion Contract v1](contracts/INGESTION-CONTRACT.md) is specified with JSON Schemas under [contracts/schemas/](contracts/schemas/); the engine, CLI (the manual dev/test ingestion path), and HTTP API are under [src/security_bastard/](src/security_bastard/), with three seed Finding Types under [finding-types/](finding-types/) and a test suite proving each ADR's invariant under [tests/](tests/). Run `./demo.sh` for the full lifecycle on sample data, including a real SonarQube finding.
