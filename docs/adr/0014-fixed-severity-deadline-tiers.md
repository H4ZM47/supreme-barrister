# Deadlines come from a fixed severity tier table, not free-form per Finding Type

Severity (ADR 0010) needs to drive a deadline somehow, and leaving the exact day-count fully free-form per Finding Type would let deadline policy drift independently of severity tier — undermining the point of normalizing severity in the first place. Deadlines are instead set from a fixed table keyed by Security Bastard's four severity tiers (Critical/High/Medium/Low), with the same tier always producing the same deadline regardless of which Finding Type or Source produced the Finding. The specific day-count values are a tunable parameter, expected to be adjusted during Shadow Mode and Pilot Scope — it's the fixed-tier *structure* that's the decision, not any particular number.

**Considered Options**
- Free-form day-count set per Finding Type at authoring time, informed by severity but not mechanically derived from it (rejected — lets deadline policy drift independently of the severity normalization work in ADR 0010, recreating the inconsistency that ADR was meant to remove).
- Fewer, coarser tiers (e.g., just Standard/Urgent) (rejected — loses the granularity needed to make response time proportionate to risk).
