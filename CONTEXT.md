# Security Bastard

An agentic enforcement layer that converts unresolved security findings into automatic, deadline-triggered actions against the offending resource — flipping the default from "negotiate and chase" to "remediate by default."

## Language

**Resource**:
The concrete thing a Finding is about (one Lambda function, one dependency entry in one repo's manifest, one IAM role). A single Resource can carry multiple open Findings at once, from the same or different Finding Types — Security Bastard tracks these with Resource-level awareness rather than treating each Finding as fully isolated: an Owner sees one combined picture of a Resource's open Findings rather than separate, uncoordinated Warnings, and a Remediation that removes a Resource entirely (Deletion) suppresses any other Findings still pending against it.
_Avoid_: Asset, object, entity

**Finding**:
A specific instance of a bad condition detected on a specific Resource (e.g., one Lambda function on an EOL runtime; one reachable critical CVE in one repo's dependency tree). The unit of work the agent tracks and eventually acts on. Security Bastard never originates Findings itself — it only consumes them from a Source, against the rules its Finding Type declares.
_Avoid_: Issue, vulnerability (vulnerability is the underlying flaw class; a Finding is its occurrence on a specific Resource)

**Finding Type**:
The policy object declaring how Security Bastard handles one class of bad condition: which Source/query feeds it, its severity, its deadline schedule, its Remediation primitive (Deactivation or Deletion), and its Resolution check(s). Anyone may propose one, but it only goes live after security-team review — the destructive lever stays centrally governed regardless of who's asking or whose resources it would target. Finding Types are seeded by whichever Source gets onboarded — onboarding a Source is what creates the opportunity to define one, not the other way around.
_Avoid_: Policy, rule, definition

**Source**:
An existing, already-trusted scanner or detection system (SAST, SCA, cloud security posture, etc.) that produces Findings. Security Bastard is a pure consumer of Sources — it has no detection logic of its own; it only tracks deadlines and remediates against what a Source already reported. Security Bastard never calls out to a Source's own API — it only receives Findings pushed in through the Ingestion Contract, by whatever mechanism (manual, automated) is responsible for talking to that particular Source.
_Avoid_: Scanner, detector, feed (when referring to Security Bastard itself — those terms describe Sources, never Security Bastard)

**Ingestion Contract**:
The one generic, stable schema (resource identifier, Finding Type key, native severity, evidence/link back to the Source) through which every Finding — and every Resolution check signal — enters Security Bastard. Whether the submitter is a person hand-assembling a Finding for dev/test, or an automated production pipeline polling/webhook-listening/re-scan-triggering a Source, it submits through this same contract. Security Bastard's core never knows or cares how any individual Source was reached; that integration work lives entirely outside it.
_Avoid_: Ingestion API, webhook (those are possible transports for the contract, not the contract itself)

**Definition**:
The IaC/deploy-config source (Terraform, CloudFormation, CDK, etc.) that materializes a Resource. When a Resource has a Definition, the Definition — not the live instance — is the real thing to remediate: mutating only the live instance gets reverted by the next deploy. A Resource with no Definition (hand-created, unmanaged) can be safely remediated by Direct Mutation alone.
_Avoid_: Deploy config, IaC source, template

**Drift Revert**:
The failure mode where a deploy pipeline re-creates a destructively-remediated Resource from its unremediated Definition — "terraform apply: I fixed it." Detected by a Finding recurring after a prior Remediation on the same dedup key; treated as a signal that enforcement was reverted, escalated to security, and given a short revert deadline rather than a fresh full clock.
_Avoid_: Recurrence (a recurrence after a *Resolution* is legitimate; Drift Revert specifically means recurrence after a *Remediation*)

**Resolution check**:
The mechanism that confirms a Finding has been fixed before its deadline, so the scheduled Remediation can be cancelled. Each Finding Type declares which check(s) apply — Source polling, a Source-pushed close event, or triggering a targeted re-scan — and a type may require more than one to corroborate before remediation is called off. Security Bastard itself never performs the check directly: whatever submitted the original Finding (manual or automated) is also responsible for performing the check against the Source and pushing the result back in through the Ingestion Contract. The goal is certainty proportional to the cost of being wrong (acting on a stale Finding).
_Avoid_: Verification, recheck

**Owner**:
The person or team accountable for a Finding's resource, resolved per resource type from the most authoritative source available for that type (tags, CODEOWNERS, service catalog), with an independent ownership lookup used only to break ties when type-specific resolution and the Source's own ownership data disagree. A confident Owner is a hard precondition for scheduling Remediation — a Finding on an unowned resource can never reach enforcement; it escalates as its own problem instead.
_Avoid_: Assignee, responsible party

**Snooze**:
A self-service deadline extension an Owner can grant themselves, bounded in count/duration, logged and visible to security leadership. Available only for lower-severity Findings — the escape valve is tiered by severity, not universal.
_Avoid_: Extension (reserved for the human-gated form, below), defer, postpone

**Extension**:
A deadline extension for a high/critical-severity Finding, grantable only by an approver outside the Owner's own chain (e.g., the security team or a risk-acceptance role) — never self-service. The escape valve exists, but stays expensive exactly where the threat needs to stay credible.
_Avoid_: Snooze (reserved for the self-service form, above), exception, waiver

**Warning**:
The notice sent to a Finding's Owner once it's ingested, stating the deadline and what will happen if it lapses. Surfaced through all three available channels at once — a ticket (the durable, queryable record), chat (the actual attention-getting nudge, with inline actions), and the dashboard (the consolidated view of all open Findings) — with Snooze, Extension, and Dispute actionable from any of the three against one underlying Finding record. The deadline clock starts at ingestion regardless of delivery outcome, but confirmed delivery on at least one channel is a hard precondition for Remediation to ever fire — a Finding whose Warning failed on every channel is blocked from enforcement and escalates instead of silently expiring.
_Avoid_: Notification, alert

**Remediation**:
The automated action the agent takes against a Finding's resource once its deadline lapses unresolved. Every Finding's definition specifies which primitive — Deactivation or Deletion — applies to it, and how it's executed: as a Remediation PR for repo/IaC-native resources, or as a Direct Mutation for everything else.
_Avoid_: Fix, enforcement action

**Remediation PR**:
For repo- or IaC-defined resources, the mechanism by which Remediation happens: Security Bastard opens the PR doing the remediation at Finding-creation time (not at the deadline), so the Owner can see the exact diff and resolve the Finding simply by merging it early. If untouched, it auto-merges at the deadline. Preferred over Direct Mutation whenever the resource is expressible as a diff.
_Avoid_: Auto-PR, bot PR

**Direct Mutation**:
For resources with no repo/IaC representation (a running Lambda's live config, an IAM role), the fallback mechanism: Security Bastard calls the resource's own API directly, using credentials scoped as tightly as possible to the exact action a given Finding Type needs (e.g., only "set this Lambda's concurrency to 0"), never broader.
_Avoid_: API call, direct action

**Shadow Mode**:
A Finding Type's launch state where everything runs live — ingestion, ownership resolution, real Warnings with real deadlines — except the final Remediation step, which is suppressed and logged as "would have fired" instead of executed. Exists to validate a new Finding Type's mechanical correctness (right owners, accurate Resolution checks) before any resource is actually put at risk.
_Avoid_: Dry run, test mode

**Pilot Scope**:
A Finding Type's launch state after Shadow Mode: fully live, including real Remediation, but restricted to one opted-in team/org unit before wider rollout. Validates the social/political dynamics of a real countdown with real teeth on a contained, consenting audience before the Finding Type goes org-wide.
_Avoid_: Beta, rollout phase

**Dispute**:
An Owner's claim that a Finding is simply wrong (not just inconvenient on a deadline) — e.g., the flagged code path is dead, the resource is already being decommissioned. Always available, reviewed by the security team, and resolved as upheld (Finding stands) or dismissed (Finding closed, fed back as a Source false-positive) — but filing one does not pause the deadline. Distinct from Snooze/Extension, which concede the Finding is real and only ask for time.
_Avoid_: Appeal, objection, contest

**Circuit Breaker**:
A system-wide, automatic cap on how many destructive Remediations may fire within a time window, independent of any single Finding's own validity. Treats an unusual burst of Remediations — or an unusual burst of Remediation execution failures, such as a credential/permission regression breaking every Finding of one resource type the same way — as a signal of systemic failure even when each individual case looks correct or merely unlucky in isolation. Tripping it halts all further Remediation and pages security. A single execution failure on one Finding doesn't trip the Breaker by itself, but does fail loud immediately (pages security, marks that Finding "remediation failed — needs manual intervention," halts further automated attempts on it) rather than retrying silently.
_Avoid_: Rate limit, throttle (those describe the mechanism; Circuit Breaker is the safety concept)

**Kill Switch**:
A manual, immediate, one-action halt on all Remediation org-wide, available to the security team as an override independent of the Circuit Breaker — for the case where a human notices a problem before volume alone would trip the automatic cap.
_Avoid_: Emergency stop, panic button

**Deactivation**:
A reversible Remediation primitive: the resource still exists but is turned off (e.g., Lambda concurrency set to 0, IAM role suspended, flag killed). The default primitive for new Finding types unless explicitly justified otherwise.
_Avoid_: Disable, suspend, quarantine

**Deletion**:
An irreversible Remediation primitive: the resource is permanently removed (e.g., the Lambda function itself, a dependency entry in a manifest). Reserved for Finding types where a real trade-off justifies forgoing the undo button.
_Avoid_: Remove, purge

**Severity**:
Security Bastard's own tier for a Finding, used to compute its deadline and which escape valves (Snooze vs. Extension) apply. Computed by default via programmatic normalization from the Source's native scale (CVSS, a tool's own High/Medium/Low, etc.), but a Finding Type's author can set an explicit override at authoring time when the automatic mapping doesn't fit that category of problem.
_Avoid_: Priority, risk level

**Charter**:
The one-time, org-level sign-off from engineering leadership establishing that Security Bastard is allowed to operate this way in principle — a precondition for the capability to exist at all. Individual Finding Types still don't need their own per-instance leadership approval beyond this; that authority stays with the security team (see Finding Type).
_Avoid_: Mandate, policy, approval

**Audit Log**:
A dedicated, append-only record of every Finding's state transitions (ingested → warned → snoozed/extended/disputed → resolved/remediated/failed), independent of the ticket system so it survives even a compromised or misconfigured ticket. Visible to the security team and engineering leadership, not org-wide — broader visibility would turn the log into a map of exactly which resources have known weaknesses and when they'll be acted on.
_Avoid_: History, activity log (when referring to this dedicated record specifically, as opposed to a ticket's own incidental history)
