# Installation

## Prerequisites

- **Python ≥ 3.11** (the core uses stdlib `tomllib`; no other runtime dependencies)
- Optional extras: `fastapi` + `uvicorn` for the HTTP API, `pytest` + `httpx` for the test suite

## Install

```bash
git clone <repo> security-bastard && cd security-bastard
python3 -m venv .venv
.venv/bin/pip install -e ".[api,dev]"    # or plain `pip install -e .` for CLI-only
```

This installs the `sb` console command into the venv.

## Verify

```bash
.venv/bin/python -m pytest    # 86 tests; every ADR invariant has one
./demo.sh                     # full lifecycle walkthrough on sample data
```

## The home directory

Every `sb` command takes `--home` (default: current directory). A home is a
directory with this layout:

```
<home>/
├── config/
│   ├── settings.toml      # deadlines, escape-valve policy, breaker caps, channels
│   └── owners.toml        # owner resolution rules (dev stand-in for prod resolvers)
├── finding-types/         # one governed TOML per Finding Type
│   └── *.toml
└── var/                   # created on first use — ALL runtime state lives here
    ├── sb.db              # findings, idempotency records, breaker events, flags
    ├── audit.jsonl        # append-only hash-chained Audit Log (ADR 0015)
    ├── tickets/           # dev ticket notifier output (one .md per finding)
    ├── chat.log           # dev chat notifier output
    ├── prs/               # simulated remediation PRs
    └── remediations.log   # simulated direct mutations
```

This repo is itself a working home (its `config/` and `finding-types/` are the
seed configuration). For a separate environment, copy `config/` and
`finding-types/` into a new directory and point `--home` at it.

## Configuration reference (`config/settings.toml`)

| Section | Key | Meaning |
|---|---|---|
| `[deadlines]` | `critical/high/medium/low` | Days until remediation, per severity tier (ADR 0014). Tune during Shadow Mode. |
| `[snooze]` | `allowed_tiers`, `max_count`, `max_days_each` | Self-service snooze policy (ADR 0004). |
| `[extension]` | `allowed_tiers`, `max_days_each`, `approvers` | Approver-gated extension policy. `approvers` is also the authorization list for dispute rulings, reopen, and manual close. |
| `[breaker]` | `window_minutes`, `max_remediations`, `max_execution_failures` | Circuit breaker caps (ADR 0008/0013). |
| `[drift]` | `revert_deadline_days` | Deadline for a Finding that recurs after a remediation (ADR 0017). |
| `[reminders]` | `fractions` | When to re-nudge, as fractions of the deadline window elapsed (e.g. `[0.5, 0.9]`). |
| `[notify]` | `security_channel` | Where escalations go. |
| `[notify]` | `fail_channels` | Dev/test only: simulate channel outages (`["chat"]`, `["ticket", "chat"]`). |

Settings are read at engine startup — restart the API / rerun the CLI after
changes.

## Owner rules (`config/owners.toml`)

First matching rule wins; no match = no confident owner = enforcement blocked
(ADR 0003). Each rule matches on `resource_type` (exact) and `pattern`
(glob against the resource id):

```toml
[[rule]]
resource_type = "aws.lambda.function"
pattern = "arn:aws:lambda:*:function:subtitles-*"
[rule.owner]
id = "team-media"
kind = "team"
chat_channel = "#team-media-alerts"
escalation_contact = "media-eng-manager@coursera.org"
```

In production this file is replaced by real resolvers (tags, CODEOWNERS,
service catalog) behind the same interface — see the
[integration guide](integration.md).
