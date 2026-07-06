# Remediation execution failures fail loud and feed the Circuit Breaker

Every prior safety mechanism governs whether Remediation is *allowed* to fire; none of them cover what happens when an allowed Remediation actually fails to execute (a delete API errors, a PR auto-merge hits a branch-protection conflict, a Direct Mutation half-completes). A single execution failure fails loud immediately — pages security, marks that Finding "remediation failed — needs manual intervention," and stops further automated attempts on it rather than retrying silently. A cluster of execution failures across different Findings in a short window is treated as the same category of systemic signal as the Circuit Breaker (ADR 0008), since it likely means a credential or permission regression is breaking every Finding of one resource type the same way, not that several unrelated API calls happened to be flaky at once.

**Considered Options**
- Retry with backoff, silently, escalating only once retries are exhausted (rejected — delays noticing a systemic credential/permission break, since each individual failure looks like ordinary infra flakiness).
- Fail loud per-Finding only, with no aggregation across Findings (rejected — misses the pattern that distinguishes "one flaky API call" from "this whole resource type just lost a permission").
