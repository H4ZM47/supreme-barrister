# Security Bastard

A deadline-triggered enforcement layer for security findings. Feed it Findings
from your existing scanners; it warns the Owner, runs the clock, and — unless
the Finding is fixed, snoozed, extended, or successfully disputed — remediates
by deactivating or deleting the offending resource. The default posture flips
from "negotiate and chase" to "remediate by default."

- **Design:** [security-bastard-agent.md](security-bastard-agent.md) (PRD)
- **Vocabulary:** [CONTEXT.md](CONTEXT.md) (glossary — the terms below are defined there)
- **Decisions:** [docs/adr/](docs/adr/) (17 ADRs; the code cites them inline)
- **Submission format:** [contracts/INGESTION-CONTRACT.md](contracts/INGESTION-CONTRACT.md)

## Documentation

| Guide | Audience | Covers |
|---|---|---|
| [Installation](docs/installation.md) | anyone | prerequisites, install, the home directory, full config reference |
| [Deployment](docs/deployment.md) | platform/security eng | production topology, state & backup, mandatory hardening, environments, rollout |
| [Operations](docs/operations.md) | security team | daily runbook, playbook for every escalation state, breaker/kill-switch procedures, audit queries |
| [Ingestion](docs/ingestion.md) | submitters (human or pipeline) | building submissions, idempotency, resolution signals, rejection reference |
| [Integration](docs/integration.md) | source/tool integrators | onboarding a Source, Finding Type authoring reference, custom executors/notifiers/resolvers |
| [Owner guide](docs/owner-guide.md) | engineers who get warnings | what the warning means, fix/snooze/extend/dispute, FAQ |

## Quickstart

```bash
python3.14 -m venv .venv
.venv/bin/pip install -e ".[api,dev]"   # core has zero runtime dependencies
.venv/bin/python -m pytest              # 86 tests, one per ADR invariant
./demo.sh                               # full lifecycle walkthrough on sample data
```

The demo ingests three sample Findings (including a real SonarQube issue),
shows Warnings landing (tickets + chat), a remediation PR opening at ingest,
Snooze being refused on a critical Finding, an Extension being granted, a
resolution signal closing a Finding, and shadow mode logging "would have
fired" without touching anything — then verifies the audit chain.

## How it fits together

```
                      Ingestion Contract v1 (ADR 0016)
  manual dev/test  ─────────────┐
  submissions (CLI)             ▼
                        ┌───────────────┐     warnings: ticket + chat + dashboard
  automated prod   ───► │    Engine     │ ──► delivery tracked per channel (ADR 0003)
  pipeline (HTTP)       │  (engine.py)  │
                        └───────┬───────┘
        Finding Types           │ tick (the clock)
        finding-types/*.toml    ▼
        (governed, ADR 0005) ┌──────────────────────────────────────┐
                             │ deadline lapsed?                     │
                             │  ├─ no owner ──────► BLOCKED + page  │
                             │  ├─ no delivery ───► BLOCKED + page  │
                             │  ├─ IaC-managed, no │                │
                             │  │  definition path► BLOCKED + page  │
                             │  ├─ shadow/pilot ──► logged only     │
                             │  ├─ breaker/kill ──► halted          │
                             │  └─ live ──► definition change first,│
                             │              then live mutation      │
                             │       ├─ ok: REMEDIATED (+ suppress  │
                             │       │        siblings on deletion) │
                             │       └─ fail: LOUD + breaker count  │
                             └──────────────────────────────────────┘
```

A Finding that recurs after a prior *remediation* (a deploy re-created the
bad state — "terraform apply: I fixed it") is a **Drift Revert**: escalated,
short revert deadline, never a silent fresh clock (ADR 0017).

| Piece | File | ADRs |
|---|---|---|
| Ingestion Contract validation | `src/security_bastard/contract.py` | 0016 |
| Severity normalization | `src/security_bastard/severity.py` | 0010, 0014 |
| Finding Type registry (governance) | `src/security_bastard/policy.py` | 0002, 0005, 0012 |
| Owner resolution | `src/security_bastard/owners.py` | 0003 |
| Warning delivery (ticket/chat) | `src/security_bastard/notify.py` | 0003 |
| Remediation executors (PR / direct / definition) | `src/security_bastard/remediation.py` | 0006, 0017 |
| Lifecycle engine | `src/security_bastard/engine.py` | all of them |
| Circuit breaker + kill switch | `src/security_bastard/breaker.py` | 0008, 0013 |
| Hash-chained audit log | `src/security_bastard/audit.py` | 0015 |
| CLI (manual ingest path) | `src/security_bastard/cli.py` | 0016 |
| HTTP API (dashboard + automated path) | `src/security_bastard/api.py` | 0016 |

## Day-to-day (CLI)

```bash
sb ingest finding.json            # submit a Finding or resolution signal
sb list --state open              # what's on the clock
sb show SB-xxxx                   # full detail
sb resource <resource-id>         # combined picture per resource (ADR 0009)
sb snooze SB-xxxx --by <owner> --days 7          # low/medium only
sb extend SB-xxxx --approver security-team --days 10 --reason "..."
sb dispute SB-xxxx --by <owner> --reason "..."   # clock keeps running
sb dispute-resolve SB-xxxx --by security-team --outcome dismissed
sb assign-owner SB-xxxx --owner team-x --by <you>   # unblocks blocked_unowned
sb reopen SB-xxxx --by <you>          # return blocked/failed finding to the clock
sb close SB-xxxx --by <you> --note "..."            # manual remediation/decommission
sb tick [--now 2026-08-01T00:00:00Z]  # advance the clock (cron in prod, manual in dev)
sb kill-switch on --by <you> --reason "..."      # org-wide halt
sb breaker-reset --by <you>
sb audit-verify                   # hash-chain integrity check
sb status
sb serve --port 8400              # HTTP API / dashboard
```

`--now` on ingest/tick simulates the clock, so a 60-day deadline is testable
in seconds. In production, `tick` runs on a schedule and `--now` is never used.

## Adding a Finding Type

1. Anyone proposes: write `finding-types/<key>.toml` (copy an existing one).
2. Security team reviews and fills `[governance] approved_by` — the registry
   refuses to load unapproved types, and refuses a `deletion` primitive
   without a written `deletion_justification`.
3. It launches in `state = "shadow"`, graduates to `pilot` (with
   `pilot_owner_ids`), then `live`. Never skip stages (ADR 0012).

## Production gaps (deliberate, in priority order)

This MVP is complete for shadow-mode operation on manually-ingested data. To
go further:

- **Real executors** — `remediation.py` ships logging simulators; production
  needs an AWS executor (scoped IAM per Finding Type action) and a GitHub PR
  executor. The interface is in place.
- **Real notifiers** — `notify.py` writes files; production wants Jira +
  Slack behind the same two-method interface.
- **Automated ingestion pipeline** — the other implementation of the
  Ingestion Contract (per-Source pollers/webhook receivers living *outside*
  the core, per ADR 0016).
- **AuthN/Z on the API** — `/admin/*` and the action endpoints trust their
  `by`/`approver` fields; production needs identity from SSO, not the request
  body.
- **Owner resolvers** — the static rule file stands in for tags/CODEOWNERS/
  service-catalog lookups.
- **Scheduled tick** — cron/EventBridge calling `sb tick` or `POST /admin/tick`.
