# Operations Guide (security team runbook)

Day-to-day operation and the playbook for every escalation the system can
produce. All operator actions require an identity in `[extension] approvers`
(settings.toml).

## Daily

```bash
sb status          # counts by state, breaker window, kill switch
sb audit-verify    # hash-chain integrity; exit 2 = tampering — treat as an incident
sb list --state open
```

Watch the security channel (`[notify] security_channel`) and
`var/tickets/_security-escalations.md` — every escalation below lands in both.

## Escalation playbook

### `blocked_unowned` — no confident owner
Escalates **at ingest** (not just at deadline) and again at lapse. Enforcement
is blocked until fixed.

1. Find the real owner (service catalog, git history, asking around).
2. `sb assign-owner SB-xxxx --owner <team> --by <you>` — re-warns, returns the
   finding to the clock; if the deadline already lapsed, the next tick fires.
3. Fix the root cause: add the missing rule to `config/owners.toml` (or the
   production resolver's source data) so the next finding on that resource
   resolves.

### `blocked_undelivered` — no warning channel confirmed delivery
The clock ran out but no channel ever confirmed the Warning (ADR 0003).

1. Diagnose: `sb show SB-xxxx` → `delivery` shows per-channel status/detail
   (bad chat channel? ticket system outage?).
2. Fix the channel (owner's `chat_channel` in owner rules, notifier config).
3. `sb reopen SB-xxxx --by <you>` — re-warns and returns it to the clock. If
   delivery fails again, it re-blocks with a fresh escalation.

### `blocked_definition` — IaC-managed resource, no definition handling
Firing would be reverted by the next deploy (ADR 0017).

1. Either add a `definition_executor` to the Finding Type (this is a policy
   change — security review, same as any Finding Type edit), then
   `sb reopen SB-xxxx --by <you>`;
2. or coordinate a manual fix with the owner and
   `sb close SB-xxxx --by <you> --note "manually remediated: <what>"`.

### `remediation_failed` — the execution itself errored
Fails loud immediately; automated retries are halted (ADR 0013).

1. Read the failure: `sb show SB-xxxx` → `remediation.result.detail` (or
   `definition_result` if the definition step failed).
2. **One failure**: likely transient or resource-specific. Fix the cause, then
   `sb reopen SB-xxxx --by <you>` — the sanctioned human retry (next tick
   re-fires) — or remediate by hand and `sb close … --note "..."`.
3. **Several failures / breaker tripped on failure cluster**: assume a
   credential or permission regression, not coincidence. Investigate the
   executor's credentials before reopening anything.

### `drift_revert_detected` — a deploy re-created a remediated resource
"terraform apply: I fixed it." The new finding carries a short revert deadline
(`[drift] revert_deadline_days`), not a fresh full clock.

1. Contact the owner: the fix must land in the **definition** (deploy config),
   not the live resource.
2. If this Finding Type hits IaC-managed resources regularly, give it a
   `definition_executor` so the definition gets remediated in the first place.

### Dispute filed
The clock **keeps running** during review (ADR 0007) — slow review of a valid
dispute means a wrong remediation fires. Treat pending disputes as
deadline-priority work:

```bash
sb dispute-resolve SB-xxxx --by <you> --outcome dismissed   # finding was wrong → closed as false positive
sb dispute-resolve SB-xxxx --by <you> --outcome upheld      # finding stands, clock unchanged
```

Dismissals are recorded as `false_positive_feedback` in the audit log — feed
them back to the Source's owner to fix detection.

### Circuit breaker tripped
All remediation is halted; the reason says which cap:

- **Volume cap**: many deadlines lapsed together. Verify they're all
  legitimate (`sb list --state open`, audit log) — a mass-lapse can be a
  deadline bug or a Source flooding false findings. If legitimate,
  `sb breaker-reset --by <you>`; remaining lapsed findings fire on subsequent
  ticks, cap-per-window at a time.
- **Failure cluster**: see `remediation_failed` above — investigate
  credentials first, reset after fixing.

### Kill switch
The manual, org-wide halt — reach for it whenever something looks wrong and
you want time to think:

```bash
sb kill-switch on  --by <you> --reason "why"
sb kill-switch off --by <you> --reason "resolution"
```

While engaged, ticks do nothing (audited as `tick_skipped_kill_switch`).
Findings keep their deadlines; on release, lapsed findings fire on the next
tick, subject to the breaker cap.

## Escape-valve oversight

Snoozes are self-service but visible by design (ADR 0004). Periodically:

```bash
grep '"event": "snoozed"' var/audit.jsonl | less    # who's snoozing what
grep '"event": "extended"' var/audit.jsonl
```

Chronic snoozers (same team, same finding class, max snoozes every time) are a
conversation, not a config change — the valve is working as designed; the
pattern is the signal.

## Manual close

For decommissioned resources or human-executed fixes:

```bash
sb close SB-xxxx --by <you> --note "resource decommissioned in <change ref>"
```

A manual close **counts as a remediation** — if the finding recurs, it gets
the Drift Revert short clock, not a fresh deadline.

## Tuning

- **Deadlines** (`[deadlines]`): tune per tier during Shadow Mode. The tier
  table is fixed policy (ADR 0014); the numbers are yours to adjust.
- **Breaker caps** (`[breaker]`): size `max_remediations` to your believable
  worst honest hour. Too high and it never trips; too low and routine
  operation halts. Start conservative — a spurious trip costs one reset.
- Settings changes require an engine restart.

## What the audit log answers

`var/audit.jsonl`, one hash-chained JSON entry per line — `sb audit-verify`
before trusting it. Events worth knowing: `ingested`, `warned`, `snoozed`,
`extended`, `disputed`, `dispute_resolved`, `resolution_signal`, `resolved`,
`would_have_fired`, `remediated`, `remediation_failed`, `suppressed`,
`blocked_*`, `drift_revert_detected`, `duplicate_submission`,
`ownership_conflict`, `breaker_tripped`, `breaker_reset`, `kill_switch`,
`reopened`, `closed_manual`, `false_positive_feedback`, `reminder_sent`,
`late_resolution_signal`, `submission_rejected`.

"Why did SB-xxxx fire?" is always answerable:
```bash
grep 'SB-xxxx' var/audit.jsonl | .venv/bin/python -m json.tool --json-lines
```
