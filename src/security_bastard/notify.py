"""Warning delivery (Question 16: ticket + chat + dashboard).

The ticket and chat channels are *delivery* channels — pushes to the Owner
whose confirmed success satisfies ADR 0003's precondition. The dashboard is
passive visibility (the API/CLI itself) and deliberately does NOT count as
delivery: if it did, the never-fire-blind precondition could never block.

Dev implementations write to files under var/; production swaps in Jira/Slack
implementations behind the same interface.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .models import Finding, format_ts


@dataclass
class DeliveryResult:
    status: str   # "delivered" | "failed"
    detail: str = ""


class Notifier:
    channel: str = ""

    def deliver(self, finding: Finding, subject: str, body: str,
                now: datetime) -> DeliveryResult:  # pragma: no cover
        raise NotImplementedError

    def notify_security(self, subject: str, body: str, now: datetime):  # pragma: no cover
        raise NotImplementedError


class TicketFileNotifier(Notifier):
    """Dev stand-in for the ticket system: one markdown file per Finding,
    rewritten on every update so the file always shows current state."""

    channel = "ticket"

    def __init__(self, directory: Path, fail: bool = False):
        self.directory = Path(directory)
        self.fail = fail

    def deliver(self, finding: Finding, subject: str, body: str, now: datetime) -> DeliveryResult:
        if self.fail:
            return DeliveryResult("failed", "simulated ticket-system outage")
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{finding.id}.md"
        owner = finding.owner["id"] if finding.owner else "UNRESOLVED"
        lines = [
            f"# {subject}",
            "",
            f"- **Finding**: {finding.id} ({finding.finding_type})",
            f"- **Resource**: {finding.resource.get('display_name') or finding.resource['id']}",
            f"- **Severity**: {finding.severity}",
            f"- **Owner**: {owner}",
            f"- **State**: {finding.state}",
            f"- **Deadline**: {finding.deadline}",
            f"- **Updated**: {format_ts(now)}",
            "",
            body,
        ]
        path.write_text("\n".join(lines) + "\n")
        return DeliveryResult("delivered", str(path))

    def notify_security(self, subject: str, body: str, now: datetime):
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / "_security-escalations.md"
        with open(path, "a") as fh:
            fh.write(f"\n## {subject}\n{format_ts(now)}\n\n{body}\n")


class ChatLogNotifier(Notifier):
    """Dev stand-in for chat: appends lines to var/chat.log addressed to the
    owner's channel (or the security channel for escalations)."""

    channel = "chat"

    def __init__(self, path: Path, security_channel: str, fail: bool = False):
        self.path = Path(path)
        self.security_channel = security_channel
        self.fail = fail

    def _post(self, target: str, message: str, now: datetime) -> DeliveryResult:
        if self.fail:
            return DeliveryResult("failed", "simulated chat outage")
        if not target:
            return DeliveryResult("failed", "owner has no chat channel configured")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as fh:
            fh.write(f"[{format_ts(now)}] to={target} | {message}\n")
        return DeliveryResult("delivered", target)

    def deliver(self, finding: Finding, subject: str, body: str, now: datetime) -> DeliveryResult:
        target = (finding.owner or {}).get("chat_channel", "")
        return self._post(target, f"{subject} — {body.splitlines()[0] if body else ''}", now)

    def notify_security(self, subject: str, body: str, now: datetime):
        self._post(self.security_channel, f"{subject} — {body}", now)
