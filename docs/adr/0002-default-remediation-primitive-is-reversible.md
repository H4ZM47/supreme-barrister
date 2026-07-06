# Default Remediation primitive is reversible Deactivation

"Destructive remediation" could mean irreversible Deletion or reversible Deactivation; the original framing used both terms interchangeably. We default every new Finding Type to Deactivation (the resource still exists, just turned off); Deletion is opt-in and must be explicitly justified per Finding Type at authoring time. This preserves the credible-threat property the program depends on while keeping a fast undo path for false positives or unexpected breakage — a bug in an automation system that acts without negotiation is far cheaper to recover from when its action is reversible.

**Considered Options**
- Default to Deletion, since the original framing leans into irreversibility being "the point."
