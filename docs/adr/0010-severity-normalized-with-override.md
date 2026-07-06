# Severity is normalized programmatically, with per-Finding-Type override

The deadline-scales-with-severity mechanic only works as a coherent policy if "severity" means the same thing across every Finding Type, even though each Finding Type's Source may use an incompatible native scale (CVSS, a tool's own High/Medium/Low, etc.). Severity is computed by default via programmatic normalization from the Source's native scale, but a Finding Type's author can set an explicit override at authoring time when the automatic mapping misfits that category of problem. This keeps severity computation scalable as new Sources are onboarded, while leaving a deliberate human override for the cases where the formula gets it wrong.

**Considered Options**
- Trust each Source's native severity label as-is (rejected — inconsistent across Sources sharing one deadline policy).
- Fully manual, Finding-Type-author-set severity with no programmatic default (rejected — doesn't scale as new Sources are onboarded).
