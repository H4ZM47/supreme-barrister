# Owner Guide — "I got a Security Bastard warning, what now?"

You got a ticket and/or a chat message saying a resource your team owns has a
security finding, with a deadline and a stated consequence. This page is what
to do about it.

## What the warning means

A security scanner (not Security Bastard itself) found a bad condition on a
resource you own. Security Bastard tracked it, resolved your team as the
owner, and started a clock. The deadline is computed from severity — critical
14 days, high 30, medium 60, low 90 (current defaults). **If the finding
isn't fixed, snoozed, extended, or successfully disputed by the deadline, the
stated remediation executes automatically** — typically deactivating or
deleting the resource. That's not a threat; it's the documented behavior.

The warning tells you:
- the finding and its evidence (with a link back to the scanner),
- the deadline and what fires on lapse,
- whether a **remediation PR is already open** — and if so, that's your
  fastest path: review it, merge it, done,
- other open findings on the same resource, so you see one picture.

You'll be re-nudged as the deadline approaches (currently at 50% and 90% of
the window).

## Your options, in order of preference

### 1. Fix it
Fix the actual condition (migrate the runtime, upgrade the dependency, patch
the code). The submitter's next resolution check confirms it against the
scanner and the finding closes — you don't need to tell anyone. If a
remediation PR is open, merging it (possibly amended) **is** the fix.

Important: if the resource is Terraform/CloudFormation-managed, fix the
**deploy config**, not the live resource. A console fix gets reverted by your
next deploy — and if the finding comes back after a remediation, it returns
with a ~2-day deadline, not a fresh clock.

### 2. Need more time? Depends on severity.
- **Low/medium**: self-service snooze, no approval needed:
  `sb snooze SB-xxxx --by <your-team> --days N` (or the API/dashboard).
  Bounded (currently max 3 snoozes, 14 days each) and visible to security
  leadership — snoozing is legitimate; chronic snoozing is a conversation.
- **High/critical**: no self-service. Request an **Extension** from the
  security team with a concrete reason ("vendor patch lands on the 15th").
  Approval must come from outside your own chain, deliberately.

### 3. Think the finding is wrong? Dispute it — early.
Dead code path, resource already being decommissioned, scanner false positive:

```bash
sb dispute SB-xxxx --by <your-team> --reason "TemplateRenderer.render is dead code, removed in PR #123"
```

**The clock does not stop while your dispute is reviewed.** This is by design
— disputing can't be a free snooze. So dispute the moment you believe the
finding is wrong, not on deadline day. A dismissed finding closes entirely
(and the false positive gets fed back to the scanner). An upheld dispute
leaves the deadline exactly where it was.

### 4. Resource is being decommissioned?
Tell the security team — they can close the finding manually with a note.
Don't let the deadline race your decommission.

## What happens if you do nothing

Exactly what the warning said. At the deadline, with a confirmed owner (you)
and a delivered warning (this one), the remediation executes: reversible
deactivation (concurrency to zero, role suspended) or — for finding types
that explicitly justified it — deletion, via an auto-merged PR or a scoped
API call. The action, its executor, and its result are all recorded in an
audit log.

If the finding type is still in **shadow mode** (rollout phase), the warning
says so — the remediation is logged rather than executed. Don't learn the
wrong lesson from shadow mode; the same finding goes live later.

## FAQ

**Who decided my resource could be deleted?** Engineering leadership chartered
the program org-wide; each finding type (the specific "condition → consequence"
rule) is reviewed and approved by the security team. The rules are in the
`finding-types/` registry — readable, versioned, reviewable.

**The warning went to the wrong team.** Tell security — they'll reassign the
finding and fix the ownership rule. Ownership accuracy is a hard precondition
for enforcement, so this matters to them.

**Three findings on one resource — three deletions?** No. Findings on the
same resource are coordinated: you see one combined picture, and if one
finding's remediation deletes the resource, the others are suppressed as moot.

**Can I just recreate the resource after it's deactivated?** The system
detects recurrence after remediation ("drift revert") — the finding comes
back with a days-long deadline and security gets paged. Fix the condition.

**I merged the remediation PR — am I done?** Yes. The scanner's next check
confirms and the finding closes. The PR was opened at finding creation
precisely so merging it early is self-service resolution.
