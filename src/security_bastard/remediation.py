"""Remediation execution (ADR 0006).

Two mechanisms behind one Executor interface:

- remediation_pr: plan() runs at Finding creation (the PR opens immediately so
  the Owner can merge it early); execute() is the deadline auto-merge.
- direct_mutation: execute() calls the resource's API with tightly-scoped
  credentials.

Dev implementations simulate both by writing files under var/. Production
executors (AWS, GitHub) implement the same interface; each Finding Type names
its executor, so credentials stay scoped per action, never broader.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .models import Finding, format_ts


@dataclass
class ExecutionResult:
    ok: bool
    detail: str = ""


class Executor:
    key: str = ""

    def plan(self, finding: Finding, params: dict, now: datetime) -> dict | None:
        """Called at Finding creation. For remediation_pr executors this opens
        the PR; for direct_mutation there is usually nothing to stage."""
        return None

    def execute(self, finding: Finding, params: dict,
                now: datetime) -> ExecutionResult:  # pragma: no cover
        raise NotImplementedError


class LogDirectMutationExecutor(Executor):
    """Simulated direct mutation: records the exact scoped action it would
    have taken. Swap for a real AWS/API executor in production."""

    key = "log.direct_mutation"

    def __init__(self, log_path: Path):
        self.log_path = Path(log_path)

    def execute(self, finding: Finding, params: dict, now: datetime) -> ExecutionResult:
        action = params.get("action", "deactivate")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a") as fh:
            fh.write(
                f"[{format_ts(now)}] {finding.id} {action} "
                f"resource={finding.resource['id']}\n"
            )
        return ExecutionResult(True, f"{action} executed against {finding.resource['id']}")


class LogRemediationPRExecutor(Executor):
    """Simulated Remediation PR: plan() writes the 'PR' (the proposed diff
    description) at Finding creation; execute() marks it auto-merged."""

    key = "log.remediation_pr"

    def __init__(self, pr_dir: Path):
        self.pr_dir = Path(pr_dir)

    def _pr_path(self, finding: Finding) -> Path:
        return self.pr_dir / f"{finding.id}.pr.md"

    def plan(self, finding: Finding, params: dict, now: datetime) -> dict:
        self.pr_dir.mkdir(parents=True, exist_ok=True)
        path = self._pr_path(finding)
        strategy = params.get("strategy", "remove the offending change")
        path.write_text(
            f"# Remediation PR for {finding.id}\n\n"
            f"Opened: {format_ts(now)} (at Finding creation — merge this early to resolve)\n"
            f"Resource: {finding.resource['id']}\n"
            f"Proposed change: {strategy}\n"
            f"Auto-merges at deadline: {finding.deadline}\n"
        )
        return {"pr": str(path), "opened_at": format_ts(now)}

    def execute(self, finding: Finding, params: dict, now: datetime) -> ExecutionResult:
        path = self._pr_path(finding)
        if not path.exists():
            return ExecutionResult(False, f"remediation PR missing at {path}")
        with open(path, "a") as fh:
            fh.write(f"\nAuto-merged: {format_ts(now)}\n")
        return ExecutionResult(True, f"remediation PR auto-merged ({path})")


class FailingExecutor(Executor):
    """Test double: every execution fails (exercises ADR 0013)."""

    key = "test.failing"

    def execute(self, finding: Finding, params: dict, now: datetime) -> ExecutionResult:
        return ExecutionResult(False, "simulated execution failure")


def default_registry(var_dir: Path) -> dict[str, Executor]:
    var_dir = Path(var_dir)
    executors = [
        LogDirectMutationExecutor(var_dir / "remediations.log"),
        LogRemediationPRExecutor(var_dir / "prs"),
        FailingExecutor(),
    ]
    return {e.key: e for e in executors}
