# Security Bastard is a pure enforcer, not a detector

Security Bastard needs Findings to act on, but it never runs its own detection — it only consumes Findings already produced by existing, trusted scanners (a Source), and limits itself to tracking deadlines and remediating. Coursera already has scanners producing reasonably-trusted findings; building new detection on top of an already-risky destructive-action system would compound it with the risk of an unproven detector, and would slow time-to-trust for the whole program.

**Considered Options**
- Security Bastard runs its own detection logic (e.g., its own EOL-runtime scan, its own reachability analysis).
- Hybrid: pure enforcer for most Finding Types, native detection only for gaps existing tools don't cover well (e.g., reachability analysis).
