# Deployment Guide

How to run Security Bastard beyond a laptop. The MVP is a single-process
service with file/SQLite state; this guide covers the topology, the hardening
that is **mandatory** before live enforcement, and the rollout sequence.

## Topology

One process owns everything:

```
┌──────────────────────── host / container ────────────────────────┐
│  sb serve (uvicorn)  ── owns ──►  <home>/var/  (sb.db, audit.jsonl)│
│        ▲                                                          │
│        │ POST /ingest            scheduler ──► POST /admin/tick   │
│        │ (submitters)            (cron / EventBridge, e.g. 5 min) │
└───────────────────────────────────────────────────────────────────┘
```

- **API**: `sb serve --port 8400` binds `127.0.0.1` — put a reverse proxy with
  SSO in front. For an ASGI deployment, build the app directly:

  ```python
  from pathlib import Path
  from security_bastard.engine import Engine
  from security_bastard.api import build_app

  app = build_app(Engine(Path("/srv/security-bastard")))
  ```

- **The clock**: production ticks come from a scheduler calling
  `POST /admin/tick` (every 5–15 minutes is plenty; deadlines are measured in
  days). Use the API, **not** `sb tick`, in production — a single process
  should own the SQLite database. The CLI `tick --now` is for dev/test only;
  never pass `--now` in production.

- **One instance.** SQLite + in-process state means no horizontal replicas.
  That's a deliberate MVP constraint; findings volume is low (hundreds, not
  millions). If it ever matters, the `Store` class is the seam to swap for
  Postgres.

## State, backup, and the Audit Log

Everything durable lives in `<home>/var/`:

| File | What | Handling |
|---|---|---|
| `var/sb.db` | Findings, idempotency records, breaker events, flags | Back up like any small database (file copy while quiesced, or sqlite `.backup`). |
| `var/audit.jsonl` | The hash-chained Audit Log (ADR 0015) | **Ship a copy off-host continuously** (log shipper, S3 sync). It's the tamper-evident record of what the system did; an attacker who owns the host shouldn't own the only copy. Verify integrity on a schedule: `sb audit-verify` (exit code 2 on failure — alert on it). |
| `var/tickets/`, `var/chat.log`, `var/prs/` | Dev notifier/executor output | Replaced by real integrations in production; no backup needed. |

Restrict `var/` file permissions to the service user. Audit Log visibility is
security-team-and-leadership only (ADR 0015) — do not export it broadly; it is
a map of every resource with a known weakness and when it will be acted on.

## Mandatory hardening before any Finding Type leaves Shadow Mode

The MVP trusts its callers in three places. All three must be closed before
live enforcement — [README "Production gaps"](../README.md#production-gaps-deliberate-in-priority-order)
tracks the same list:

1. **AuthN/Z.** Action endpoints take `by`/`approver` from the request body,
   and `/admin/*` is open. Front everything with SSO at the proxy; derive
   identity from the session, not the body; restrict `/admin/*` and
   `/findings/*/close|reopen|dispute/resolution` to the security team. The
   `[extension] approvers` list is authorization *policy*, not
   *authentication* — it only works if identity is real.
2. **Real executors with scoped credentials** (ADR 0006). The shipped
   executors simulate. Production executors get one narrowly-scoped credential
   per Finding Type action (e.g. an IAM role that can only
   `PutFunctionConcurrency` on tagged functions) — never a broad role.
3. **Real notifiers** (Jira/Slack). Delivery confirmation must reflect actual
   delivery, since it gates firing (ADR 0003).

## Environments

| Env | Purpose | Clock | Notes |
|---|---|---|---|
| dev | contract/policy iteration | `sb tick --now …` | `demo.sh`, sample data |
| staging | pipeline integration tests | scheduled tick | real submitters, `fail_channels` drills |
| prod | enforcement | scheduled tick | hardening above complete |

Keep separate homes per environment. Finding Type TOMLs promote through
environments like any config change — via review (ADR 0005 makes this a
governance step, not just a code review).

## Rollout sequence

Per the Charter (ADR 0011 — granted) and ADR 0012, per Finding Type:

1. **Shadow** (`launch.state = "shadow"`): real ingestion, real warnings, real
   deadlines; remediation logged as `would_have_fired`. Exit criteria: owner
   resolution is accurate, dispute rate is acceptable, `would_have_fired`
   decisions all look correct, deadline tuning done.
2. **Pilot** (`state = "pilot"` + `pilot_owner_ids`): live remediation for the
   opted-in team only; everyone else stays shadowed.
3. **Live** (`state = "live"`): org-wide.

Never edit a type straight to `live` — the registry can't stop you, the
process must (the TOML change is what security review approves).

## Upgrades

- `pip install -e .` (or the new wheel) and restart. The SQLite schema is
  additive (`CREATE TABLE IF NOT EXISTS`); the Audit Log continues appending —
  never rewrite it (that's the point).
- Settings and Finding Types are read at startup; restart after changes.
