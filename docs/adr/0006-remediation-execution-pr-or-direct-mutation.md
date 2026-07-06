# Remediation executes via PR where possible, Direct Mutation otherwise

How the agent actually performs Remediation determines its credential footprint — a major attack surface for a tool whose entire purpose is destructive action. Repo/IaC-native resources get a Remediation PR, opened at Finding-creation time (not at the deadline) so the Owner can resolve the Finding simply by merging it early, auto-merging at the deadline if untouched. Everything else (a running Lambda's live config, an IAM role) falls back to Direct Mutation via credentials scoped as tightly as possible to the exact action a given Finding Type needs. This avoids one sweeping standing-credential model while not forcing every resource type into artificial "fake IaC" representation just to dodge direct mutation.

**Considered Options**
- Security Bastard holds broad standing credentials and mutates everything directly (rejected — unscoped blast radius for a single compromised or buggy service).
- Route every remediation through a change-management layer with no direct mutation, ever (rejected — too much bespoke machinery for resource types that were never IaC-managed).
