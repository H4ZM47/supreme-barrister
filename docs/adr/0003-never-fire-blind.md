# Never fire blind: ownership and delivery are hard preconditions for Remediation

Two independent gaps could let the system destroy something without the responsible human ever having a fair chance to react: an unresolved Owner, or a Warning that failed to deliver on every channel. Both are treated as hard preconditions for Remediation — if no confident Owner is resolved, or if the Warning can't be confirmed delivered anywhere, Remediation is blocked and escalated as its own problem rather than silently firing or silently expiring. An unowned or unwarned resource being destroyed is a worse failure than the original Finding, because nobody will even know to expect or fix the fallout.

**Considered Options**
- Best-effort notification with no delivery guarantee before the deadline can fire.
- Silently skip enforcement on unowned resources (rejected — creates an incentive to leave resources deliberately unowned to dodge enforcement).
