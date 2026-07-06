"""HTTP API — the dashboard surface and the transport for automated
submitters. A thin adapter over Engine; all policy lives in the engine.
"""

from __future__ import annotations

from fastapi import Body, FastAPI, HTTPException

from .engine import Engine
from .errors import (
    ActionError, ContractError, NotFoundError, SecurityBastardError, SeverityError,
)


def _http_error(exc: SecurityBastardError) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(404, str(exc))
    if isinstance(exc, (ContractError, SeverityError, ActionError)):
        return HTTPException(422, str(exc))
    return HTTPException(500, str(exc))


def build_app(engine: Engine) -> FastAPI:
    app = FastAPI(
        title="Security Bastard",
        description="Deadline-triggered enforcement for security findings. "
                    "See contracts/INGESTION-CONTRACT.md for the submission format.",
        version="0.1.0",
    )

    def guard(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except SecurityBastardError as exc:
            raise _http_error(exc) from exc

    @app.post("/ingest")
    def ingest(envelope: dict = Body(...)):
        return guard(engine.ingest, envelope)

    @app.get("/findings")
    def list_findings(state: str | None = None, finding_type: str | None = None,
                      resource_id: str | None = None):
        return guard(engine.list_findings, state=state, finding_type=finding_type,
                     resource_id=resource_id)

    @app.get("/findings/{finding_id}")
    def get_finding(finding_id: str):
        return guard(engine.get_finding, finding_id)

    @app.get("/resources/{resource_id:path}/findings")
    def resource_view(resource_id: str):
        return guard(engine.resource_view, resource_id)

    @app.post("/findings/{finding_id}/snooze")
    def snooze(finding_id: str, body: dict = Body(...)):
        return guard(engine.snooze, finding_id, body.get("by", ""),
                     int(body.get("days", 0)))

    @app.post("/findings/{finding_id}/extension")
    def extend(finding_id: str, body: dict = Body(...)):
        return guard(engine.extend, finding_id, body.get("approver", ""),
                     int(body.get("days", 0)), body.get("reason", ""))

    @app.post("/findings/{finding_id}/dispute")
    def dispute(finding_id: str, body: dict = Body(...)):
        return guard(engine.dispute, finding_id, body.get("by", ""),
                     body.get("reason", ""))

    @app.post("/findings/{finding_id}/dispute/resolution")
    def resolve_dispute(finding_id: str, body: dict = Body(...)):
        return guard(engine.resolve_dispute, finding_id, body.get("by", ""),
                     body.get("outcome", ""))

    @app.post("/findings/{finding_id}/owner")
    def assign_owner(finding_id: str, body: dict = Body(...)):
        return guard(engine.assign_owner, finding_id, body.get("owner", ""),
                     body.get("by", ""))

    @app.post("/findings/{finding_id}/reopen")
    def reopen(finding_id: str, body: dict = Body(...)):
        return guard(engine.reopen, finding_id, body.get("by", ""))

    @app.post("/findings/{finding_id}/close")
    def close_manual(finding_id: str, body: dict = Body(...)):
        return guard(engine.close_manual, finding_id, body.get("by", ""),
                     body.get("note", ""))

    @app.get("/finding-types")
    def finding_types():
        return [ft.to_dict() for ft in engine.registry.all()]

    @app.get("/status")
    def status():
        return guard(engine.status)

    # Admin — production deployments put authn/authz in front of these.
    @app.post("/admin/tick")
    def tick():
        return guard(engine.tick)

    @app.post("/admin/kill-switch")
    def kill_switch(body: dict = Body(...)):
        return guard(engine.set_kill_switch, bool(body.get("engaged")),
                     body.get("by", ""), body.get("reason", ""))

    @app.post("/admin/breaker/reset")
    def breaker_reset(body: dict = Body(...)):
        return guard(engine.reset_breaker, body.get("by", ""))

    @app.get("/admin/audit/verify")
    def audit_verify():
        return guard(engine.verify_audit)

    return app
