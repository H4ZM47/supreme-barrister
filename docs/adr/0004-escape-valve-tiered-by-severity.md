# Escape valve is tiered by severity

A truly zero-tolerance system risks one bad deletion ending the whole program; a uniformly available escape valve risks rebuilding the "negotiate and chase" loop the program exists to kill. We tier the escape valve by severity: low/medium-severity Findings get self-service Snooze (bounded, logged, visible to security leadership); high/critical Findings only get Extension, human-gated by an approver outside the Owner's own chain. This keeps flexibility where being wrong is cheap, and keeps the threat credible exactly where it matters most.

**Considered Options**
- No escape valve at all, for any severity.
- Uniform self-service snoozing regardless of severity (rejected — defeats the credible-threat property for exactly the findings where it matters most).
