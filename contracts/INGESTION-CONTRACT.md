# Ingestion Contract v1

The single interface through which anything enters Security Bastard ([ADR 0016](../docs/adr/0016-push-based-ingestion-contract.md)). Security Bastard never calls out to a Source's API. Whatever talks to a Source — a person hand-assembling a submission for dev/test, or an automated pipeline in production — submits through this contract. Both are implementations of the same interface, not two systems.

Two kinds of submission flow through one envelope:

1. **Finding submission** — a Source detected a bad condition on a Resource.
2. **Resolution signal** — the result of a Resolution check performed against the Source for an existing Finding.

Machine-readable schemas: [schemas/envelope.v1.schema.json](schemas/envelope.v1.schema.json), [schemas/finding-submission.v1.schema.json](schemas/finding-submission.v1.schema.json), [schemas/resolution-signal.v1.schema.json](schemas/resolution-signal.v1.schema.json).

## Envelope

```json
{
  "contract_version": "1.0",
  "submission_id": "b5f9c1e2-7a34-4d0f-9c1a-2e8f6d4b7a01",
  "submitted_at": "2026-07-01T18:22:00Z",
  "submitter": { "id": "ahaslach@coursera.org", "kind": "manual" },
  "kind": "finding",
  "payload": { }
}
```

| Field | Type | Notes |
|---|---|---|
| `contract_version` | string | Must be `"1.0"`. Breaking changes bump the major version; a new major is a new schema file. |
| `submission_id` | string | Submitter-generated idempotency key (UUID recommended). Re-submitting the same `submission_id` returns the original response verbatim — it never double-processes. |
| `submitted_at` | RFC 3339 timestamp | When the submitter sent this. |
| `submitter.id` | string | Who/what submitted. A person's email for manual submissions; a pipeline identifier for automated ones. |
| `submitter.kind` | `manual` \| `automated` | Recorded in the Audit Log. No behavioral difference — that's the point of the contract. |
| `kind` | `finding` \| `resolution_signal` | Discriminates the payload. |
| `payload` | object | See below. |

Unknown extra fields are accepted and ignored (forward compatibility). Missing/invalid required fields reject the whole submission with a path-specific error; nothing partial is ever ingested.

## Finding submission (`kind: "finding"`)

```json
{
  "finding_type": "sonarqube.sast-critical",
  "source": {
    "id": "sonarqube",
    "native_finding_id": "AZ7R17tIV3z-HiUPFt9S",
    "url": "https://sonarcloud.io/project/issues?id=webedx-spark_subtitles-jobs"
  },
  "resource": {
    "type": "sonarqube.file",
    "id": "webedx-spark_subtitles-jobs:src/main/java/org/coursera/subtitles/managers/VideoTranscriptionManagerImpl.java",
    "display_name": "VideoTranscriptionManagerImpl.java (subtitles-jobs)",
    "metadata": { "rule": "java:S5443", "line": 178 }
  },
  "native_severity": { "scheme": "sonarqube", "value": "CRITICAL" },
  "evidence": {
    "summary": "Make sure publicly writable directories are used safely here.",
    "url": "https://sonarcloud.io/project/issues?id=webedx-spark_subtitles-jobs&open=AZ7R17tIV3z-HiUPFt9S"
  },
  "ownership_hint": { "owner_id": "elin@coursera.org", "kind": "individual" },
  "detected_at": "2026-06-16T19:04:56Z"
}
```

| Field | Required | Notes |
|---|---|---|
| `finding_type` | yes | Must reference a registered, security-team-approved Finding Type ([ADR 0005](../docs/adr/0005-finding-types-centrally-governed.md)). Unknown types are rejected — the contract is not a way to smuggle in ungoverned enforcement. |
| `source.id` | yes | Which Source this came from. Must match the Finding Type's declared Source. |
| `source.native_finding_id` | yes | The Finding's stable identifier *inside the Source*. Used for dedup and to correlate later resolution signals. |
| `source.url` | no | Link back into the Source. |
| `resource.type` | yes | Resource taxonomy key (e.g. `aws.lambda.function`, `sonarqube.file`, `repo.dependency`). Must match the Finding Type's declared resource type. Drives Owner resolution. |
| `resource.id` | yes | Canonical identifier of the Resource. Findings sharing a `resource.id` get Resource-level coordination ([ADR 0009](../docs/adr/0009-resource-level-finding-coordination.md)). |
| `resource.display_name` | no | Human-friendly name for Warnings. |
| `resource.metadata` | no | Freeform object; carried through to Warnings and executors. |
| `resource.definition` | no | How the resource is materialized: `{ "managed_by": "terraform" \| "cloudformation" \| "cdk" \| "pulumi" \| "helm" \| "none" \| "unknown", "repo", "path", "url" }`. If the resource is IaC-managed, remediation must change the Definition, not just the live instance — a live-only mutation gets reverted by the next deploy ([ADR 0017](../docs/adr/0017-remediate-the-definition-not-just-the-instance.md)). Submitters that know this SHOULD say so; a known-IaC-managed resource on a Finding Type without definition handling blocks enforcement rather than firing an ineffective remediation. |
| `native_severity.scheme` | yes | `cvss_v3`, `cvss_v4`, `sonarqube`, or `tier`. Normalized to Security Bastard's own tier ([ADR 0010](../docs/adr/0010-severity-normalized-with-override.md)) unless the Finding Type declares an override. Unknown scheme/value rejects the submission — the deadline is the wrong place to discover a bad guess. |
| `native_severity.value` | yes | The Source's own rating, verbatim. |
| `evidence.summary` | yes | One-line statement of the bad condition, quoted in the Warning. |
| `evidence.detail`, `evidence.url` | no | Longer detail / link back to the Source's view of the Finding. |
| `ownership_hint` | no | The Source's own ownership claim. **Never authoritative** — Owner resolution uses the resource type's authoritative source; the hint is recorded, used only for deconfliction, and audited when it disagrees. |
| `detected_at` | yes | When the Source first detected the condition. The deadline clock starts at *ingestion*, not detection ([ADR 0003](../docs/adr/0003-never-fire-blind.md)). |

### Dedup and recurrence

The dedup key is `(finding_type, resource.id, source.native_finding_id)`.

- An **open** Finding with the same dedup key already exists → the submission returns that Finding's id with `"duplicate": true` and is audited. No second Finding, no reset clock.
- A **closed** Finding (resolved/remediated/false-positive) with the same dedup key → a **new** Finding is created and audited as a recurrence. A fix that regressed gets a fresh clock, not a resurrected stale one.

## Resolution signal (`kind: "resolution_signal"`)

```json
{
  "finding_ref": { "finding_id": "SB-3f2a9c1b7e04" },
  "check_kind": "source_poll",
  "result": "resolved",
  "observed_at": "2026-07-10T09:00:00Z",
  "evidence": { "summary": "Issue AZ7R17tIV3z-HiUPFt9S no longer present in latest SonarQube analysis of main." }
}
```

| Field | Required | Notes |
|---|---|---|
| `finding_ref` | yes | Either `{ "finding_id": "SB-..." }` or the dedup triple `{ "finding_type", "resource_id", "native_finding_id" }`. |
| `check_kind` | yes | `source_poll`, `source_event`, or `rescan` — which Resolution check this result is from. |
| `result` | yes | `resolved` or `still_open`. |
| `observed_at` | yes | When the check was performed against the Source. |
| `evidence` | no | What the check saw. |

### Resolution semantics

Each Finding Type declares its required Resolution check kinds. A Finding closes as **Resolved** only when the *latest* signal for **every required check kind** says `resolved` — a Finding Type requiring both `source_poll` and `rescan` needs both to corroborate before Remediation is called off. A later `still_open` for any kind reopens that kind's requirement. Signals for already-closed Findings are recorded in the Audit Log but change nothing.

The submitter that pushed the original Finding is responsible for performing the checks against the Source and pushing results back through this same contract — Security Bastard never polls anything itself ([ADR 0016](../docs/adr/0016-push-based-ingestion-contract.md)).

## What the contract deliberately does NOT carry

- **Severity in Security Bastard's own tiers** — submitters report the Source's native rating; normalization policy is Security Bastard's, not the submitter's.
- **Deadlines** — computed from the tier table ([ADR 0014](../docs/adr/0014-fixed-severity-deadline-tiers.md)), never submitter-supplied.
- **Remediation instructions** — what happens on lapse is the Finding Type's declaration, governed by security-team review. A submission can never escalate its own consequences.
- **Owner assignments** — resolution is Security Bastard's job from authoritative per-resource-type sources; `ownership_hint` is a hint, nothing more.
