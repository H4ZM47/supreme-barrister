"""Security Bastard — deadline-triggered enforcement layer for security findings.

Pure enforcer (ADR 0001): consumes Findings pushed through the Ingestion
Contract (ADR 0016), tracks deadlines, and remediates on lapse. See
security-bastard-agent.md for the design and docs/adr/ for every decision.
"""

__version__ = "0.1.0"
