"""The enforcement engine: the Finding lifecycle from ingestion to outcome.

Every method takes an explicit `now` (defaulting to wall clock) so the whole
lifecycle is deterministic under test and drivable via `tick --now` in dev.

Invariants enforced here, by ADR:
- 0003 never fire blind: owner + confirmed delivery are firing preconditions
- 0004 snooze low/medium self-service; extension high/critical, external approver
- 0007 dispute never pauses the clock
- 0008/0013 circuit breaker (volume + failure clusters) and kill switch
- 0009 resource-level coordination; deletion suppresses siblings
- 0012 shadow -> pilot -> live gating at the moment of firing
- 0014 deadlines from the tier table, never per-finding
"""

from __future__ import annotations

import tomllib
from datetime import datetime, timedelta
from pathlib import Path

from . import contract
from .audit import AuditLog
from .breaker import CircuitBreaker, KillSwitch
from .errors import ActionError, NotFoundError, SeverityError
from .models import (
    Finding, State, dedup_key, format_ts, new_finding_id, now_utc, parse_ts,
)
from .notify import ChatLogNotifier, TicketFileNotifier
from .owners import StaticOwnerResolver
from .policy import FindingTypeRegistry
from .remediation import default_registry
from .severity import normalize

# managed_by values that mean "a deploy config will re-create this resource".
# 'none'/'unknown'/absent proceed; the Drift Revert backstop catches reverts.
IAC_MANAGED = frozenset({"terraform", "cloudformation", "cdk", "pulumi", "helm"})


class Engine:
    def __init__(self, home: Path, executors: dict | None = None):
        self.home = Path(home)
        with open(self.home / "config" / "settings.toml", "rb") as fh:
            self.settings = tomllib.load(fh)

        self.registry = FindingTypeRegistry.load(self.home / "finding-types")
        self.owners = StaticOwnerResolver.load(self.home / "config" / "owners.toml")

        var = self.home / "var"
        from .store import Store
        self.store = Store(var / "sb.db")
        self.audit = AuditLog(var / "audit.jsonl")

        breaker_cfg = self.settings["breaker"]
        self.breaker = CircuitBreaker(
            self.store,
            window_minutes=breaker_cfg["window_minutes"],
            max_remediations=breaker_cfg["max_remediations"],
            max_execution_failures=breaker_cfg["max_execution_failures"],
        )
        self.kill_switch = KillSwitch(self.store)

        notify_cfg = self.settings.get("notify", {})
        fail_channels = set(notify_cfg.get("fail_channels", []))
        self.notifiers = [
            TicketFileNotifier(var / "tickets", fail="ticket" in fail_channels),
            ChatLogNotifier(
                var / "chat.log",
                security_channel=notify_cfg.get("security_channel", "#security-bastard-ops"),
                fail="chat" in fail_channels,
            ),
        ]
        self.executors = executors or default_registry(var)

        # Fail at startup, not at fire time, if a type names a missing executor.
        for ft in self.registry.all():
            for key in (ft.executor, ft.definition_executor):
                if key and key not in self.executors:
                    from .errors import PolicyError
                    raise PolicyError(
                        f"finding type {ft.key!r} names unknown executor {key!r}"
                    )

    # ------------------------------------------------------------------
    # Ingestion (the only way anything enters — ADR 0016)
    # ------------------------------------------------------------------

    def ingest(self, envelope: dict, now: datetime | None = None) -> dict:
        now = now or now_utc()
        contract.validate_envelope(envelope)

        # Idempotency: same submission_id -> same response, no reprocessing.
        prior = self.store.get_submission(envelope["submission_id"])
        if prior is not None:
            return {**prior, "idempotent_replay": True}

        if envelope["kind"] == "finding":
            response = self._ingest_finding(envelope, now)
        else:
            response = self._ingest_resolution_signal(envelope, now)

        self.store.save_submission(envelope["submission_id"], response, now)
        return response

    def _ingest_finding(self, envelope: dict, now: datetime) -> dict:
        payload = envelope["payload"]
        ft = self.registry.get(payload["finding_type"])
        if ft is None:
            self.audit.append("submission_rejected", data={
                "reason": f"unknown finding type {payload['finding_type']!r}",
                "submission_id": envelope["submission_id"],
            }, at=now)
            raise ActionError(
                f"unknown finding type {payload['finding_type']!r} — Finding Types are "
                "centrally governed (ADR 0005); propose one to the security team"
            )
        if payload["source"]["id"] != ft.source_id:
            raise ActionError(
                f"finding type {ft.key!r} is fed by source {ft.source_id!r}, "
                f"not {payload['source']['id']!r}"
            )
        if payload["resource"]["type"] != ft.resource_type:
            raise ActionError(
                f"finding type {ft.key!r} targets resource type {ft.resource_type!r}, "
                f"not {payload['resource']['type']!r}"
            )

        # Severity: per-type override wins, else normalize (ADR 0010).
        native = payload["native_severity"]
        if ft.severity_schemes and native["scheme"] not in ft.severity_schemes:
            raise SeverityError(
                f"finding type {ft.key!r} accepts severity schemes "
                f"{ft.severity_schemes}, got {native['scheme']!r}"
            )
        tier = ft.severity_override or normalize(native["scheme"], native["value"])

        # Dedup (ADR 0009 / contract): open duplicate returns the original.
        key = dedup_key(ft.key, payload["resource"]["id"], payload["source"]["native_finding_id"])
        existing = self.store.find_active_by_dedup(key, State.ACTIVE)
        if existing is not None:
            self.audit.append("duplicate_submission", existing.id, {
                "submission_id": envelope["submission_id"],
            }, at=now)
            return {
                "finding_id": existing.id, "duplicate": True,
                "state": existing.state, "deadline": existing.deadline,
                "severity": existing.severity,
            }

        days = self.settings["deadlines"][tier]  # ADR 0014: the tier table
        finding = Finding(
            id=new_finding_id(),
            finding_type=ft.key,
            source=payload["source"],
            resource=payload["resource"],
            native_severity=native,
            severity=tier,
            evidence=payload["evidence"],
            detected_at=payload["detected_at"],
            created_at=format_ts(now),
            deadline=format_ts(now + timedelta(days=days)),
            ownership_hint=payload.get("ownership_hint"),
            submission_id=envelope["submission_id"],
            submitter=envelope["submitter"],
            dedup_key=key,
        )

        prior_closed = [
            f for f in self.store.list(finding_type=ft.key,
                                       resource_id=payload["resource"]["id"])
            if f.dedup_key == key and f.state in State.TERMINAL
        ]
        recurrence = bool(prior_closed)
        # Drift Revert (ADR 0017): recurrence after a REMEDIATION means the
        # enforcement was reverted (e.g. terraform re-applied the deleted
        # resource). Short revert clock, loud escalation — never a silent
        # fresh full deadline. Recurrence after a RESOLUTION is a legitimate
        # regression and keeps the normal clock.
        drift_revert = any(f.state == State.REMEDIATED for f in prior_closed)
        if drift_revert:
            revert_days = self.settings.get("drift", {}).get("revert_deadline_days", 2)
            finding.deadline = format_ts(now + timedelta(days=revert_days))
            self.audit.append("drift_revert_detected", finding.id, {
                "resource": payload["resource"]["id"],
                "reverted_remediations": [f.id for f in prior_closed
                                          if f.state == State.REMEDIATED],
                "revert_deadline": finding.deadline,
            }, at=now)
            self._escalate(
                f"DRIFT REVERT: {finding.id}",
                f"{payload['resource']['id']} was previously remediated "
                f"({', '.join(f.id for f in prior_closed if f.state == State.REMEDIATED)}) "
                f"and the finding is back — a deploy likely re-created the bad state. "
                f"Revert deadline: {finding.deadline} ({revert_days}d, not a fresh "
                f"{self.settings['deadlines'][tier]}d clock).",
                now,
            )

        # Owner resolution (Question 4): authoritative resolver first; the
        # Source's hint never substitutes, only deconflicts.
        owner = self.owners.resolve(payload["resource"])
        if owner is not None:
            finding.owner = owner.to_dict()
            hint = payload.get("ownership_hint")
            if hint and hint["owner_id"] != owner.id:
                finding.ownership_conflict = {"resolver": owner.id, "hint": hint["owner_id"]}
                self.audit.append("ownership_conflict", finding.id,
                                  finding.ownership_conflict, at=now)
        else:
            # Fail loud NOW, not at the deadline (ADR 0003).
            self._escalate(
                f"UNOWNED RESOURCE: {finding.id}",
                f"No confident owner for {payload['resource']['id']} "
                f"({payload['resource']['type']}). Enforcement is blocked until an owner "
                f"is assigned. Source hint: {payload.get('ownership_hint')}",
                now,
            )
            self.audit.append("unowned_escalated", finding.id, {
                "resource": payload["resource"]["id"],
                "hint": payload.get("ownership_hint"),
            }, at=now)

        # Remediation PR opens at creation, not at deadline (ADR 0006).
        executor = self.executors[ft.executor]
        plan = executor.plan(finding, ft.executor_params, now)
        if plan:
            finding.remediation["plan"] = plan

        # Definition-remediation PR opens at creation too (ADR 0017), when the
        # submission says how the resource is materialized.
        definition = payload["resource"].get("definition") or {}
        if ft.definition_executor and definition:
            definition_plan = self.executors[ft.definition_executor].plan(
                finding,
                {**ft.executor_params,
                 "strategy": f"remove/patch the definition in "
                             f"{definition.get('repo', '?')}:{definition.get('path', '?')}"},
                now,
            )
            if definition_plan:
                finding.remediation["definition_plan"] = definition_plan

        self.audit.append("ingested", finding.id, {
            "finding_type": ft.key, "severity": tier, "deadline": finding.deadline,
            "resource": payload["resource"]["id"], "recurrence": recurrence,
            "submitter": envelope["submitter"],
        }, at=now)

        self._send_warning(finding, now)
        self.store.save(finding)

        return {
            "finding_id": finding.id, "duplicate": False, "state": finding.state,
            "severity": tier, "deadline": finding.deadline,
            "owner": (finding.owner or {}).get("id"),
            "recurrence": recurrence,
        }

    def _ingest_resolution_signal(self, envelope: dict, now: datetime) -> dict:
        payload = envelope["payload"]
        finding = self._locate(payload["finding_ref"])
        if finding is None:
            raise NotFoundError(f"no finding matches {payload['finding_ref']}")

        if finding.state not in (State.OPEN, State.BLOCKED_UNOWNED, State.BLOCKED_UNDELIVERED):
            self.audit.append("late_resolution_signal", finding.id, {
                "check_kind": payload["check_kind"], "result": payload["result"],
                "state": finding.state,
            }, at=now)
            return {"finding_id": finding.id, "state": finding.state,
                    "note": "finding already closed; signal recorded in audit log only"}

        finding.resolution_signals[payload["check_kind"]] = {
            "result": payload["result"],
            "observed_at": payload["observed_at"],
            "evidence": payload.get("evidence", {}),
        }
        self.audit.append("resolution_signal", finding.id, {
            "check_kind": payload["check_kind"], "result": payload["result"],
        }, at=now)

        ft = self.registry.get(finding.finding_type)
        corroborated = all(
            finding.resolution_signals.get(kind, {}).get("result") == "resolved"
            for kind in ft.required_checks
        )
        if corroborated:
            finding.state = State.RESOLVED
            finding.closed_at = format_ts(now)
            self.audit.append("resolved", finding.id, {
                "checks": {k: v["result"] for k, v in finding.resolution_signals.items()},
            }, at=now)
            self._update_ticket(finding, "Resolved — remediation cancelled",
                                "All required resolution checks corroborated the fix.", now)
        self.store.save(finding)
        return {
            "finding_id": finding.id, "state": finding.state,
            "checks_recorded": {k: v["result"] for k, v in finding.resolution_signals.items()},
            "required_checks": ft.required_checks,
        }

    def _locate(self, ref: dict) -> Finding | None:
        if ref.get("finding_id"):
            return self.store.get(ref["finding_id"])
        key = dedup_key(ref["finding_type"], ref["resource_id"], ref["native_finding_id"])
        return self.store.find_active_by_dedup(key, State.ACTIVE)

    # ------------------------------------------------------------------
    # Escape valves (ADR 0004, 0007)
    # ------------------------------------------------------------------

    def snooze(self, finding_id: str, by: str, days: int, now: datetime | None = None) -> dict:
        now = now or now_utc()
        finding = self._get_open(finding_id)
        cfg = self.settings["snooze"]
        if finding.severity not in cfg["allowed_tiers"]:
            raise ActionError(
                f"{finding.severity}-severity findings cannot be snoozed — "
                "request an Extension from an approver outside your chain (ADR 0004)"
            )
        if len(finding.snoozes) >= cfg["max_count"]:
            raise ActionError(f"snooze limit reached ({cfg['max_count']})")
        if not 0 < days <= cfg["max_days_each"]:
            raise ActionError(f"snooze must be 1-{cfg['max_days_each']} days")
        finding.deadline = format_ts(finding.deadline_dt + timedelta(days=days))
        finding.snoozes.append({"by": by, "days": days, "at": format_ts(now),
                                "new_deadline": finding.deadline})
        # Logged and visible to security leadership, by design.
        self.audit.append("snoozed", finding.id, finding.snoozes[-1], at=now)
        self._update_ticket(finding, f"Snoozed {days}d by {by}",
                            f"New deadline: {finding.deadline}", now)
        self.store.save(finding)
        return {"finding_id": finding.id, "deadline": finding.deadline,
                "snoozes_used": len(finding.snoozes)}

    def extend(self, finding_id: str, approver: str, days: int, reason: str,
               now: datetime | None = None) -> dict:
        now = now or now_utc()
        finding = self._get_open(finding_id)
        cfg = self.settings["extension"]
        if finding.severity not in cfg["allowed_tiers"]:
            raise ActionError(
                f"{finding.severity}-severity findings use self-service Snooze, "
                "not Extension"
            )
        if approver not in cfg["approvers"]:
            raise ActionError(
                f"{approver!r} is not an authorized Extension approver — Extensions "
                "require an approver outside the Owner's chain (ADR 0004)"
            )
        if finding.owner and approver == finding.owner["id"]:
            raise ActionError("an Owner cannot approve their own Extension")
        if not 0 < days <= cfg["max_days_each"]:
            raise ActionError(f"extension must be 1-{cfg['max_days_each']} days")
        finding.deadline = format_ts(finding.deadline_dt + timedelta(days=days))
        finding.extensions.append({"approver": approver, "days": days, "reason": reason,
                                   "at": format_ts(now), "new_deadline": finding.deadline})
        self.audit.append("extended", finding.id, finding.extensions[-1], at=now)
        self._update_ticket(finding, f"Extension granted by {approver}",
                            f"{reason}\nNew deadline: {finding.deadline}", now)
        self.store.save(finding)
        return {"finding_id": finding.id, "deadline": finding.deadline}

    def dispute(self, finding_id: str, by: str, reason: str,
                now: datetime | None = None) -> dict:
        now = now or now_utc()
        finding = self._get_open(finding_id)
        if finding.dispute and finding.dispute["status"] == "pending":
            raise ActionError("a dispute is already pending on this finding")
        finding.dispute = {"by": by, "reason": reason, "filed_at": format_ts(now),
                           "status": "pending"}
        self.audit.append("disputed", finding.id, finding.dispute, at=now)
        self._escalate(
            f"DISPUTE FILED: {finding.id}",
            f"{by} disputes this finding: {reason}\n"
            f"The deadline ({finding.deadline}) KEEPS RUNNING while under review (ADR 0007).",
            now,
        )
        self.store.save(finding)
        return {"finding_id": finding.id, "dispute": finding.dispute,
                "deadline": finding.deadline,
                "note": "the deadline is NOT paused by a dispute (ADR 0007)"}

    def resolve_dispute(self, finding_id: str, by: str, outcome: str,
                        now: datetime | None = None) -> dict:
        now = now or now_utc()
        finding = self._get(finding_id)
        if not finding.dispute or finding.dispute["status"] != "pending":
            raise ActionError("no pending dispute on this finding")
        if by not in self.settings["extension"]["approvers"]:
            raise ActionError(f"{by!r} is not authorized to rule on disputes")
        if outcome not in ("upheld", "dismissed"):
            raise ActionError("outcome must be 'upheld' or 'dismissed'")

        finding.dispute.update(status=outcome, resolved_by=by, resolved_at=format_ts(now))
        if outcome == "dismissed":
            finding.state = State.FALSE_POSITIVE
            finding.closed_at = format_ts(now)
            # Fed back so the submitter can report the false positive upstream.
            self.audit.append("false_positive_feedback", finding.id, {
                "source": finding.source, "reason": finding.dispute["reason"],
            }, at=now)
            self._update_ticket(finding, "Closed as false positive",
                                "Dispute dismissed the finding; feedback recorded for the Source.",
                                now)
        else:
            self._update_ticket(finding, "Dispute upheld — finding stands",
                                f"Deadline unchanged: {finding.deadline}", now)
        self.audit.append("dispute_resolved", finding.id,
                          {"outcome": outcome, "by": by}, at=now)
        self.store.save(finding)
        return {"finding_id": finding.id, "state": finding.state, "outcome": outcome}

    def assign_owner(self, finding_id: str, owner_id: str, by: str,
                     now: datetime | None = None) -> dict:
        """Unblocks BLOCKED_UNOWNED; the next tick fires if the deadline passed."""
        now = now or now_utc()
        finding = self._get(finding_id)
        if finding.state not in (State.OPEN, State.BLOCKED_UNOWNED):
            raise ActionError(f"cannot assign owner in state {finding.state}")
        rules_owner = self.owners.resolve({"type": finding.resource["type"], "id": owner_id})
        finding.owner = (rules_owner.to_dict() if rules_owner
                         else {"id": owner_id, "kind": "team", "chat_channel": ""})
        if finding.state == State.BLOCKED_UNOWNED:
            finding.state = State.OPEN
        self.audit.append("owner_assigned", finding.id, {"owner": owner_id, "by": by}, at=now)
        self._send_warning(finding, now)
        self.store.save(finding)
        return {"finding_id": finding.id, "owner": owner_id, "state": finding.state}

    def reopen(self, finding_id: str, by: str, now: datetime | None = None) -> dict:
        """Operator action: return a stuck finding to the clock.

        blocked_undelivered -> after fixing the channel; blocked_definition ->
        after the finding type gained definition handling; remediation_failed
        -> the sanctioned human retry (ADR 0013 halts only *automated*
        re-attempts). Re-warns on the way out; the next tick re-evaluates
        every firing precondition from scratch.
        """
        now = now or now_utc()
        finding = self._get(finding_id)
        allowed = {State.BLOCKED_UNDELIVERED, State.BLOCKED_DEFINITION,
                   State.REMEDIATION_FAILED}
        if finding.state not in allowed:
            raise ActionError(
                f"cannot reopen from state {finding.state!r}; reopen applies to "
                f"{sorted(allowed)} (use assign-owner for blocked_unowned)"
            )
        if by not in self.settings["extension"]["approvers"]:
            raise ActionError(f"{by!r} is not authorized to reopen findings")
        finding.state = State.OPEN
        self.audit.append("reopened", finding.id, {"by": by}, at=now)
        self._send_warning(finding, now)
        self.store.save(finding)
        return {"finding_id": finding.id, "state": finding.state,
                "delivery": finding.delivery}

    def close_manual(self, finding_id: str, by: str, note: str,
                     now: datetime | None = None) -> dict:
        """Operator action: close a finding as manually remediated (e.g. the
        resource was decommissioned, or a human fixed what the executor
        couldn't). Counts as a Remediation, so a later recurrence triggers
        the Drift Revert short clock (ADR 0017), not a fresh full deadline.
        """
        now = now or now_utc()
        finding = self._get(finding_id)
        if finding.state not in State.ACTIVE:
            raise ActionError(f"finding is already closed ({finding.state})")
        if by not in self.settings["extension"]["approvers"]:
            raise ActionError(f"{by!r} is not authorized to manually close findings")
        if not note.strip():
            raise ActionError("a note explaining the manual closure is required")
        finding.state = State.REMEDIATED
        finding.closed_at = format_ts(now)
        finding.remediation.update(
            mode="manual", executed_at=format_ts(now),
            result={"ok": True, "detail": f"manually closed by {by}: {note}"},
        )
        self.audit.append("closed_manual", finding.id, {"by": by, "note": note}, at=now)
        self._update_ticket(finding, f"Manually closed by {by}", note, now)
        self.store.save(finding)
        return {"finding_id": finding.id, "state": finding.state}

    # ------------------------------------------------------------------
    # The clock (tick)
    # ------------------------------------------------------------------

    def tick(self, now: datetime | None = None) -> dict:
        now = now or now_utc()
        report = {"at": format_ts(now), "reminders": [], "fired": [], "shadow_expired": [],
                  "blocked": [], "halted": [], "suppressed": []}

        kill = self.kill_switch.engaged()
        if kill:
            self.audit.append("tick_skipped_kill_switch", data=kill, at=now)
            report["kill_switch"] = kill
            return report

        for finding in self.store.list(state=State.OPEN):
            if now < finding.deadline_dt:
                self._maybe_remind(finding, now, report)
                continue
            self._handle_lapsed(finding, now, report)

        return report

    def _maybe_remind(self, finding: Finding, now: datetime, report: dict):
        window = (finding.deadline_dt - finding.created_dt).total_seconds()
        if window <= 0:
            return
        elapsed = (now - finding.created_dt).total_seconds() / window
        for fraction in self.settings.get("reminders", {}).get("fractions", []):
            if elapsed >= fraction and fraction not in finding.reminders_sent:
                finding.reminders_sent.append(fraction)
                remaining = finding.deadline_dt - now
                self._notify_owner(
                    finding,
                    f"REMINDER: {finding.id} deadline in {remaining.days}d",
                    self._warning_body(finding), now,
                    record_delivery=False,
                )
                self.audit.append("reminder_sent", finding.id,
                                  {"fraction": fraction}, at=now)
                report["reminders"].append(finding.id)
                self.store.save(finding)

    def _handle_lapsed(self, finding: Finding, now: datetime, report: dict):
        ft = self.registry.get(finding.finding_type)

        # Never fire blind (ADR 0003).
        if finding.owner is None:
            finding.state = State.BLOCKED_UNOWNED
            self.audit.append("blocked_unowned", finding.id, at=now)
            self._escalate(
                f"BLOCKED (unowned): {finding.id}",
                f"Deadline lapsed but no confident owner for {finding.resource['id']}; "
                "remediation is blocked. Assign an owner to proceed.", now)
            self.store.save(finding)
            report["blocked"].append(finding.id)
            return
        if not finding.delivered_anywhere():
            finding.state = State.BLOCKED_UNDELIVERED
            self.audit.append("blocked_undelivered", finding.id,
                              {"delivery": finding.delivery}, at=now)
            self._escalate(
                f"BLOCKED (undelivered): {finding.id}",
                "Deadline lapsed but no warning channel ever confirmed delivery; "
                "remediation is blocked rather than firing silently.", now)
            self.store.save(finding)
            report["blocked"].append(finding.id)
            return

        # Never fire ineffectively (ADR 0017): a known-IaC-managed resource on
        # a direct-mutation type with no definition handling would just be
        # re-created by the next deploy. Block loud instead.
        definition = finding.resource.get("definition") or {}
        if (ft.mechanism == "direct_mutation"
                and definition.get("managed_by", "").lower() in IAC_MANAGED
                and not ft.definition_executor):
            finding.state = State.BLOCKED_DEFINITION
            self.audit.append("blocked_definition", finding.id,
                              {"managed_by": definition.get("managed_by")}, at=now)
            self._escalate(
                f"BLOCKED (IaC-managed): {finding.id}",
                f"{finding.resource['id']} is managed by "
                f"{definition.get('managed_by')} but finding type "
                f"{ft.key!r} has no definition_executor — a live-only mutation "
                "would be reverted by the next deploy (ADR 0017). Add definition "
                "handling to the finding type or remediate manually.", now)
            self.store.save(finding)
            report["blocked"].append(finding.id)
            return

        # Launch gating (ADR 0012).
        mode = ft.launch_state
        if mode == "pilot" and finding.owner["id"] in ft.pilot_owner_ids:
            mode = "live"
        if mode in ("shadow", "pilot"):
            finding.state = State.SHADOW_EXPIRED
            finding.closed_at = format_ts(now)
            finding.remediation["mode"] = "shadow" if mode == "shadow" else "pilot_shadowed"
            finding.remediation["would_have_fired_at"] = format_ts(now)
            self.audit.append("would_have_fired", finding.id, {
                "mode": finding.remediation["mode"],
                "primitive": ft.primitive, "executor": ft.executor,
            }, at=now)
            self._update_ticket(finding, "Shadow mode: would have fired",
                                f"{ft.primitive} via {ft.mechanism} was suppressed "
                                f"({finding.remediation['mode']}).", now)
            self.store.save(finding)
            report["shadow_expired"].append(finding.id)
            return

        # Circuit breaker (ADR 0008).
        if self.breaker.tripped():
            self.audit.append("remediation_halted_breaker", finding.id, at=now)
            report["halted"].append(finding.id)
            return
        if not self.breaker.allow_fire(now):
            self.breaker.trip(
                f"remediation volume cap reached "
                f"({self.breaker.max_remediations}/{self.breaker.window_minutes}min)", now)
            self.audit.append("breaker_tripped", data=self.breaker.tripped(), at=now)
            self._escalate("CIRCUIT BREAKER TRIPPED",
                           str(self.breaker.tripped()["reason"]), now)
            report["halted"].append(finding.id)
            return

        # Live fire.
        self.breaker.record_fire(now)
        failure_detail = None

        # Definition change first (ADR 0017): if it fails, the live mutation
        # is skipped — a live-only mutation would revert anyway.
        if ft.definition_executor and definition:
            definition_result = self.executors[ft.definition_executor].execute(
                finding, ft.executor_params, now)
            finding.remediation["definition_result"] = {
                "ok": definition_result.ok, "detail": definition_result.detail,
            }
            if not definition_result.ok:
                failure_detail = (f"definition remediation failed "
                                  f"({definition_result.detail}); live mutation skipped")

        if failure_detail is None:
            result = self.executors[ft.executor].execute(finding, ft.executor_params, now)
            finding.remediation.update(
                mode="live", executed_at=format_ts(now),
                result={"ok": result.ok, "detail": result.detail},
            )
            if not result.ok:
                failure_detail = result.detail

        if failure_detail is None:
            finding.state = State.REMEDIATED
            finding.closed_at = format_ts(now)
            self.audit.append("remediated", finding.id, {
                "primitive": ft.primitive, "detail": result.detail,
                "definition_remediated": bool(ft.definition_executor and definition),
            }, at=now)
            self._notify_owner(finding, f"REMEDIATED: {finding.id}",
                               f"Deadline lapsed; {ft.primitive} executed. {result.detail}",
                               now, record_delivery=False)
            report["fired"].append(finding.id)
            if ft.primitive == "deletion":
                self._suppress_siblings(finding, now, report)
        else:
            # Fail loud, no silent retry (ADR 0013).
            finding.state = State.REMEDIATION_FAILED
            self.audit.append("remediation_failed", finding.id,
                              {"detail": failure_detail}, at=now)
            self._escalate(
                f"REMEDIATION FAILED: {finding.id}",
                f"Execution failed: {failure_detail}. Needs manual intervention; "
                "automated attempts on this finding are halted.", now)
            if self.breaker.record_failure(now):
                self.audit.append("breaker_tripped", data=self.breaker.tripped(), at=now)
                self._escalate("CIRCUIT BREAKER TRIPPED (failure cluster)",
                               str(self.breaker.tripped()["reason"]), now)
            report.setdefault("failed", []).append(finding.id)
        self.store.save(finding)

    def _suppress_siblings(self, deleted: Finding, now: datetime, report: dict):
        """ADR 0009: a Deletion makes sibling findings on the resource moot."""
        for sibling in self.store.open_findings_for_resource(
                deleted.resource["id"], State.ACTIVE):
            if sibling.id == deleted.id:
                continue
            sibling.state = State.SUPPRESSED
            sibling.suppressed_by = deleted.id
            sibling.closed_at = format_ts(now)
            self.audit.append("suppressed", sibling.id, {"by": deleted.id}, at=now)
            self._update_ticket(sibling, "Suppressed",
                                f"Resource was deleted by {deleted.id}; this finding is moot.",
                                now)
            self.store.save(sibling)
            report["suppressed"].append(sibling.id)

    # ------------------------------------------------------------------
    # Admin / queries
    # ------------------------------------------------------------------

    def set_kill_switch(self, engaged: bool, by: str, reason: str,
                        now: datetime | None = None) -> dict:
        now = now or now_utc()
        self.kill_switch.set(engaged, by, reason, now)
        self.audit.append("kill_switch", data={"engaged": engaged, "by": by,
                                               "reason": reason}, at=now)
        return {"kill_switch": self.kill_switch.engaged() or {"engaged": False}}

    def reset_breaker(self, by: str, now: datetime | None = None) -> dict:
        now = now or now_utc()
        self.breaker.reset(by, now)
        self.audit.append("breaker_reset", data={"by": by}, at=now)
        return {"breaker": "reset"}

    def get_finding(self, finding_id: str) -> dict:
        return self._get(finding_id).to_dict()

    def list_findings(self, **filters) -> list[dict]:
        return [f.to_dict() for f in self.store.list(**filters)]

    def resource_view(self, resource_id: str) -> dict:
        """One combined picture per resource (ADR 0009)."""
        findings = self.store.list(resource_id=resource_id)
        return {
            "resource_id": resource_id,
            "open": [f.to_dict() for f in findings if f.state in State.ACTIVE],
            "closed": [f.to_dict() for f in findings if f.state not in State.ACTIVE],
        }

    def status(self, now: datetime | None = None) -> dict:
        now = now or now_utc()
        counts: dict[str, int] = {}
        for finding in self.store.list():
            counts[finding.state] = counts.get(finding.state, 0) + 1
        return {
            "findings_by_state": counts,
            "kill_switch": self.kill_switch.engaged() or {"engaged": False},
            "breaker": self.breaker.tripped() or {"tripped": False},
            "breaker_window": self.breaker.window_counts(now),
            "finding_types": [
                {"key": ft.key, "launch_state": ft.launch_state, "primitive": ft.primitive}
                for ft in self.registry.all()
            ],
        }

    def verify_audit(self) -> dict:
        ok, detail = self.audit.verify()
        return {"ok": ok, "detail": detail}

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _get(self, finding_id: str) -> Finding:
        finding = self.store.get(finding_id)
        if finding is None:
            raise NotFoundError(f"no such finding {finding_id!r}")
        return finding

    def _get_open(self, finding_id: str) -> Finding:
        finding = self._get(finding_id)
        if finding.state != State.OPEN:
            raise ActionError(f"finding is {finding.state}, not open")
        return finding

    def _warning_body(self, finding: Finding) -> str:
        ft = self.registry.get(finding.finding_type)
        siblings = [
            f.id for f in self.store.open_findings_for_resource(
                finding.resource["id"], State.ACTIVE)
            if f.id != finding.id
        ]
        lines = [
            finding.evidence["summary"],
            "",
            f"Severity: {finding.severity} — deadline {finding.deadline}.",
            f"On lapse: {ft.primitive} via {ft.mechanism} "
            f"({'shadow mode — logged only' if ft.launch_state == 'shadow' else ft.launch_state}).",
        ]
        if finding.remediation.get("plan", {}).get("pr"):
            lines.append(
                f"A remediation PR is already open — merging it resolves this finding: "
                f"{finding.remediation['plan']['pr']}"
            )
        if finding.remediation.get("definition_plan", {}).get("pr"):
            lines.append(
                f"A deploy-config remediation PR is already open — merging it resolves "
                f"this finding at the definition: "
                f"{finding.remediation['definition_plan']['pr']}"
            )
        if siblings:
            lines.append(f"This resource has {len(siblings)} other open finding(s): "
                         f"{', '.join(siblings)}.")
        if finding.evidence.get("url"):
            lines.append(f"Evidence: {finding.evidence['url']}")
        return "\n".join(lines)

    def _send_warning(self, finding: Finding, now: datetime):
        """Initial Warning; delivery results recorded per channel (ADR 0003)."""
        self._notify_owner(
            finding,
            f"SECURITY FINDING {finding.id}: action required by {finding.deadline}",
            self._warning_body(finding), now, record_delivery=True,
        )
        self.audit.append("warned", finding.id, {"delivery": finding.delivery}, at=now)

    def _notify_owner(self, finding: Finding, subject: str, body: str,
                      now: datetime, record_delivery: bool):
        for notifier in self.notifiers:
            result = notifier.deliver(finding, subject, body, now)
            if record_delivery:
                finding.delivery[notifier.channel] = {
                    "status": result.status, "detail": result.detail, "at": format_ts(now),
                }

    def _update_ticket(self, finding: Finding, subject: str, body: str, now: datetime):
        self._notify_owner(finding, f"{subject} — {finding.id}", body, now,
                           record_delivery=False)

    def _escalate(self, subject: str, body: str, now: datetime):
        for notifier in self.notifiers:
            notifier.notify_security(subject, body, now)
