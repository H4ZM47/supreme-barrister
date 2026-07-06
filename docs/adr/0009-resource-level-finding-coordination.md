# Resource-level Finding coordination, not fully independent Findings

One Resource (e.g., one Lambda) can carry multiple open Findings from different Finding Types at once. Security Bastard tracks these with Resource-level awareness: an Owner sees one combined picture rather than separate, uncoordinated Warnings, and a Deletion suppresses any other Findings still pending against the same now-gone Resource. Fully independent per-Finding tracking would spam Owners with redundant warnings on one Resource and let pointless post-deletion Remediations fire, undercutting the credibility of every individual Warning.

**Considered Options**
- Fully independent Findings with no cross-awareness.
- Dedup limited to same-Finding-Type-on-same-Resource only, with no broader coordination.
