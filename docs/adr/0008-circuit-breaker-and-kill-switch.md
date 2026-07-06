# System-wide Circuit Breaker plus manual Kill Switch

Every other safety mechanism (ownership/delivery preconditions, Snooze/Extension, Dispute) operates per-Finding, and none of them catch a systemic failure — a deadline-calculation bug, mass false positives from one Source, or compromised credentials — where many individually-plausible-looking Remediations fire in a burst. We add an automatic, system-wide cap on destructive Remediations per time window that halts all further Remediation and pages security if breached, plus an independent manual Kill Switch for a human who notices a problem before volume alone would trip the cap. Anomalous volume is itself a signal that no per-Finding check can catch, since each individual action in a systemic-failure burst can look correct in isolation.

**Considered Options**
- Rely solely on per-Finding safety checks (rejected — doesn't protect against systemic failure).
- Manual Kill Switch only, no automatic cap (rejected — depends entirely on a human noticing in time).
