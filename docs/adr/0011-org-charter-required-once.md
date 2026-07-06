# Org-wide Charter required once, before any Finding Type may go live

The program's premise — a security team's bot unilaterally deleting or disabling other teams' production resources — is a significant grant of power that the rest of engineering leadership may reasonably expect a say in, independent of whether the mechanism itself is safe. A one-time, org-level Charter from engineering leadership establishes that Security Bastard may operate this way in principle; individual Finding Types still don't need separate per-instance leadership approval beyond that — that authority stays with the security team per ADR 0005. This negotiates organizational buy-in for the underlying premise exactly once, rather than re-litigating "should bots be allowed to delete our stuff" on every new Finding Type.

**Considered Options**
- Security team's unilateral call, with no broader mandate (rejected — the most likely path to the program getting shut down after an incident that surprises leadership who never agreed to the premise).
- Per-Finding-Type sign-off from each affected org (rejected — re-opens the org-buy-in question repeatedly instead of settling it once).
