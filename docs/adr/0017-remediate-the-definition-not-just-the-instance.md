# Remediate the Definition, not just the live instance

Direct Mutation against an IaC-managed resource is ineffective within one deploy cycle: the unchanged definition (Terraform, CloudFormation, CDK) re-materializes the deleted/deactivated resource on the next apply — and under the recurrence rule, the re-created resource would return as a fresh Finding with a fresh full clock, silently neutering enforcement forever. Three changes close this:

1. **The Ingestion Contract carries an optional `resource.definition`** (`managed_by`, repo, path) so submitters that know how a resource is managed can say so.
2. **Direct-mutation Finding Types may declare a `definition_executor`.** When the definition is known, a definition-remediation PR opens at Finding creation (same early-merge-to-resolve semantics as ADR 0006); at the deadline the definition change executes *first*, then the live mutation — a definition-step failure aborts the live step and fails loud (ADR 0013). A resource *known* to be IaC-managed hitting a Finding Type with no definition handling blocks (`blocked_definition`) and escalates instead of firing an ineffective remediation — the same fail-loud family as never-fire-blind (ADR 0003).
3. **Drift Revert detection as the backstop for unknown management:** a Finding recurring after a prior *Remediation* (as opposed to after a Resolution, which legitimately gets a fresh clock) is escalated to security and given a short revert deadline (config, default 2 days) instead of a fresh tier deadline. Prevention where management is known, detection where it isn't.

**Considered Options**
- Live-only remediation with drift detection alone (rejected — knowingly ineffective when the resource's management is already known at ingest; burns a full warn-and-fire cycle to learn what the submission already said).
- Definition-only remediation, no live mutation (rejected — waits a full deploy cycle to neutralize live risk, and plenty of resources aren't IaC-managed at all).
- Blocking on `managed_by: unknown` as well as known-IaC (rejected — most findings would block; unknown proceeds and the Drift Revert backstop catches the ones that revert).
