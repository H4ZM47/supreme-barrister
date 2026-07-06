# Ingestion Guide (for submitters)

How to get findings into Security Bastard — whether you're a human pasting
JSON during dev/test or a pipeline running in production. Both use the exact
same interface: the [Ingestion Contract v1](../contracts/INGESTION-CONTRACT.md)
(ADR 0016). Security Bastard never calls your Source's API; you push.

Machine-readable schemas: [contracts/schemas/](../contracts/schemas/).

## The two things you submit

1. **Finding submission** — "Source X says resource Y has bad condition Z."
2. **Resolution signal** — "I checked the Source; that finding is fixed
   (or still there)."

**You own both.** Whoever submits a finding is also responsible for performing
its resolution checks against the Source and pushing the results back. If you
never send resolution signals, findings can only end in remediation.

## Submitting a finding

CLI (dev/test):
```bash
sb ingest my-finding.json            # or `sb ingest -` for stdin
```

HTTP (production):
```bash
curl -X POST https://<host>/ingest -H 'Content-Type: application/json' -d @my-finding.json
```

A complete envelope ([sample](../samples/finding-eol-lambda.json)):

```json
{
  "contract_version": "1.0",
  "submission_id": "cloud-posture-poller-lambda-eol-subtitles-2026-07-06",
  "submitted_at": "2026-07-06T08:00:00Z",
  "submitter": { "id": "cloud-posture-poller", "kind": "automated" },
  "kind": "finding",
  "payload": {
    "finding_type": "aws.lambda-eol-runtime",
    "source": { "id": "cloud-posture", "native_finding_id": "lambda-eol-subtitles-transcode-python38" },
    "resource": {
      "type": "aws.lambda.function",
      "id": "arn:aws:lambda:us-east-1:000000000000:function:subtitles-transcode",
      "display_name": "subtitles-transcode (python3.8)",
      "definition": { "managed_by": "terraform", "repo": "github.com/coursera/infra-live", "path": "services/subtitles/lambda.tf" }
    },
    "native_severity": { "scheme": "tier", "value": "medium" },
    "evidence": { "summary": "Lambda runtime python3.8 reached end-of-life 2024-10-14; no security patches." },
    "detected_at": "2026-07-06T07:55:00Z"
  }
}
```

Field-by-field reference: [contracts/INGESTION-CONTRACT.md](../contracts/INGESTION-CONTRACT.md).
Registered Finding Types and their requirements: `sb types` or `GET /finding-types`.

### The response

```json
{
  "finding_id": "SB-4dccaaa00b71",
  "duplicate": false,
  "recurrence": false,
  "state": "open",
  "severity": "medium",
  "deadline": "2026-09-04T08:00:00Z",
  "owner": "team-media"
}
```

- `finding_id` — **store this**; you need it (or the dedup triple) for
  resolution signals.
- `duplicate: true` — an open finding with the same dedup key
  `(finding_type, resource.id, native_finding_id)` already exists; you got its
  id back. Nothing was created, no clock reset. Safe to see routinely if you
  re-submit everything the Source currently reports.
- `recurrence: true` — the same finding existed before and was closed. If it
  was closed by *remediation*, the new finding has a **short revert deadline**
  (drift revert, ADR 0017), not a fresh full clock.
- `owner: null` — no confident owner resolved; security was escalated.
  Enforcement is blocked until a human assigns one. Include an
  `ownership_hint` if your Source knows one — it's recorded (never
  authoritative) and helps the human.
- `idempotent_replay: true` — you resent a `submission_id` the system already
  processed; this is the original response verbatim.

### Choosing `submission_id` (idempotency)

Same `submission_id` → same response, no reprocessing, forever. Make it
deterministic per *submission attempt semantics*:

- Polling pipeline: `"<pipeline>-<native_finding_id>-<scan-run-id>"` — a new
  scan run re-submits (harmlessly deduped), a crashed run retries safely.
- Manual: anything unique (`"manual-<you>-<date>-001"`); UUIDs are fine.

Don't reuse a `submission_id` for *different* content — you'll get the old
response back and the new content is ignored.

### `resource.definition` — say how the resource is managed

If your Source knows the resource is IaC-managed (Terraform, CloudFormation,
CDK, …), include `resource.definition`. This is how remediation targets the
deploy config instead of just the live instance (ADR 0017). Omitting it when
management is unknown is fine — drift-revert detection is the backstop. Use
`"managed_by": "none"` when you positively know it's hand-created.

## Submitting resolution signals

Each Finding Type declares `required_checks` (see `sb types`): some subset of
`source_poll`, `source_event`, `rescan`. The finding closes as resolved only
when the **latest** signal for **every** required kind is `resolved`.

```json
{
  "contract_version": "1.0",
  "submission_id": "cloud-posture-poller-resolution-lambda-eol-run-4412",
  "submitted_at": "2026-07-20T08:00:00Z",
  "submitter": { "id": "cloud-posture-poller", "kind": "automated" },
  "kind": "resolution_signal",
  "payload": {
    "finding_ref": { "finding_id": "SB-4dccaaa00b71" },
    "check_kind": "source_poll",
    "result": "resolved",
    "observed_at": "2026-07-20T07:58:00Z",
    "evidence": { "summary": "Function no longer reported by cloud-posture scan run 4412." }
  }
}
```

- `finding_ref` alternative if you didn't store the id:
  `{ "finding_type": "...", "resource_id": "...", "native_finding_id": "..." }`.
- Send `"result": "still_open"` when the check finds the condition still
  present — it re-arms that check kind if an earlier signal said resolved.
- Signals for already-closed findings are recorded in the audit log and change
  nothing (you'll get a note saying so). Safe to send.
- **Poll cadence**: daily is fine far from deadline; check more often as
  deadlines approach. The check is your last chance to stop a remediation.

## A minimal polling pipeline

```
every N hours:
    results = query_source()                         # your Source's API
    for r in results:
        submit(finding_envelope(r))                  # dedup makes this idempotent
    for f in my_open_findings():                     # GET /findings?state=open (filter to your types)
        if f.native_finding_id not in results:
            submit(resolution_signal(f, "source_poll", "resolved"))
        else:
            submit(resolution_signal(f, "source_poll", "still_open"))   # optional but honest
```

## Rejections you'll see

Every rejection is a 422 (HTTP) / non-zero exit (CLI) with a path-specific
message. Nothing partial is ever ingested.

| Message contains | Meaning | Fix |
|---|---|---|
| `unknown finding type` | Type not registered/approved (ADR 0005) | Propose it to the security team — see [integration guide](integration.md) |
| `is fed by source` | Your `source.id` ≠ the type's declared Source | Use the right Finding Type |
| `targets resource type` | Your `resource.type` ≠ the type's declared resource type | Fix the mapping |
| `accepts severity schemes` | Scheme not allowed for this type | Check `sb types` → `severity_schemes` |
| `unknown ... severity` / `not a number` | Value not normalizable (ADR 0010: reject, never guess) | Send the Source's value verbatim in a supported scheme |
| `$.payload.<path>: required field missing` | Contract violation | The path tells you exactly where |
| `no finding matches` | Resolution signal for an unknown finding | Check the ref; the finding may never have been submitted |
