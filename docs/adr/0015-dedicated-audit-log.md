# Dedicated, append-only Audit Log, security-team-and-leadership visibility

Ticket history (Question 16's system of record) is a natural candidate for the audit trail, but tickets can in principle be edited, deleted, or have their workflow reconfigured by anyone with ticket-system admin access — the wrong trust boundary for the literal record of when a destructive security tool acted. Every Finding state transition is instead written to a dedicated, immutable log independent of the ticket system, visible to the security team and engineering leadership (consistent with how Finding Type governance and the Charter already scope decision-making authority), but not broadly visible org-wide.

**Considered Options**
- Treat ticket history as the audit trail, with no separate log (rejected — doesn't survive a compromised or misconfigured ticket system, and ticket workflows aren't designed to be tamper-evident).
- Org-wide visibility into the log as a transparency mechanism (rejected for now — the log is effectively a map of every resource with a known weakness and exactly when it will be acted on, which is itself sensitive; org-wide visibility adds exposure this stage of the program doesn't need).
