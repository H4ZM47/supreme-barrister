# Disputing a Finding does not pause its deadline

A dispute mechanism for "the Source is just wrong" is necessary, but if disputing paused the clock, it would become a de facto unlimited free Snooze with extra paperwork. Disputes are always available and reviewed by the security team, but the deadline keeps running in parallel; only a dispute upheld before the deadline lapses cancels Remediation. This keeps disputing cheap and honest — dispute early if you believe it, don't dispute late as a delay tactic — without creating a stealth escape valve that undermines the severity-tiered one (ADR 0004).

**Considered Options**
- Freezing the clock pending dispute review (rejected — functionally indistinguishable from an unlimited free Snooze, since anyone facing a deadline has every incentive to dispute first and argue later).
