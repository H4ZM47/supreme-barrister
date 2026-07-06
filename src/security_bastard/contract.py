"""Ingestion Contract validation (ADR 0016).

Hand-rolled and dependency-free on purpose: the contract is the product's
front door, and rejections must carry path-specific, submitter-actionable
messages. Mirrors contracts/schemas/*.v1.schema.json — change both together.
"""

from __future__ import annotations

from .errors import ContractError
from .models import parse_ts

CONTRACT_VERSION = "1.0"
SUBMITTER_KINDS = ("manual", "automated")
SUBMISSION_KINDS = ("finding", "resolution_signal")
SEVERITY_SCHEMES = ("cvss_v3", "cvss_v4", "sonarqube", "tier")
CHECK_KINDS = ("source_poll", "source_event", "rescan")
CHECK_RESULTS = ("resolved", "still_open")


def _require(doc: dict, key: str, path: str, kind=str):
    if key not in doc:
        raise ContractError("required field missing", f"{path}.{key}")
    value = doc[key]
    if kind is not None and not isinstance(value, kind):
        raise ContractError(
            f"expected {getattr(kind, '__name__', kind)}, got {type(value).__name__}",
            f"{path}.{key}",
        )
    if kind is str and not value.strip():
        raise ContractError("must be non-empty", f"{path}.{key}")
    return value


def _enum(doc: dict, key: str, path: str, allowed: tuple):
    value = _require(doc, key, path)
    if value not in allowed:
        raise ContractError(f"must be one of {allowed}, got {value!r}", f"{path}.{key}")
    return value


def _timestamp(doc: dict, key: str, path: str) -> str:
    value = _require(doc, key, path)
    try:
        parse_ts(value)
    except ValueError:
        raise ContractError(f"not an RFC 3339 timestamp: {value!r}", f"{path}.{key}") from None
    return value


def validate_envelope(doc) -> dict:
    """Validate a submission envelope; returns it unchanged on success."""
    if not isinstance(doc, dict):
        raise ContractError("submission must be a JSON object", "$")
    if doc.get("contract_version") != CONTRACT_VERSION:
        raise ContractError(
            f"expected {CONTRACT_VERSION!r}, got {doc.get('contract_version')!r}",
            "$.contract_version",
        )
    submission_id = _require(doc, "submission_id", "$")
    if len(submission_id) > 128:
        raise ContractError("must be at most 128 characters", "$.submission_id")
    _timestamp(doc, "submitted_at", "$")
    submitter = _require(doc, "submitter", "$", dict)
    _require(submitter, "id", "$.submitter")
    _enum(submitter, "kind", "$.submitter", SUBMITTER_KINDS)
    kind = _enum(doc, "kind", "$", SUBMISSION_KINDS)
    payload = _require(doc, "payload", "$", dict)

    if kind == "finding":
        _validate_finding(payload)
    else:
        _validate_resolution_signal(payload)
    return doc


def _validate_finding(payload: dict):
    path = "$.payload"
    _require(payload, "finding_type", path)

    source = _require(payload, "source", path, dict)
    _require(source, "id", f"{path}.source")
    _require(source, "native_finding_id", f"{path}.source")

    resource = _require(payload, "resource", path, dict)
    _require(resource, "type", f"{path}.resource")
    _require(resource, "id", f"{path}.resource")
    if "metadata" in resource and not isinstance(resource["metadata"], dict):
        raise ContractError("must be an object", f"{path}.resource.metadata")
    if "definition" in resource:
        definition = resource["definition"]
        if not isinstance(definition, dict):
            raise ContractError("must be an object", f"{path}.resource.definition")
        _require(definition, "managed_by", f"{path}.resource.definition")

    severity = _require(payload, "native_severity", path, dict)
    _enum(severity, "scheme", f"{path}.native_severity", SEVERITY_SCHEMES)
    if "value" not in severity:
        raise ContractError("required field missing", f"{path}.native_severity.value")

    evidence = _require(payload, "evidence", path, dict)
    _require(evidence, "summary", f"{path}.evidence")

    if "ownership_hint" in payload:
        hint = payload["ownership_hint"]
        if not isinstance(hint, dict):
            raise ContractError("must be an object", f"{path}.ownership_hint")
        _require(hint, "owner_id", f"{path}.ownership_hint")

    _timestamp(payload, "detected_at", path)


def _validate_resolution_signal(payload: dict):
    path = "$.payload"
    ref = _require(payload, "finding_ref", path, dict)
    by_id = isinstance(ref.get("finding_id"), str) and ref["finding_id"].strip()
    by_triple = all(
        isinstance(ref.get(k), str) and ref[k].strip()
        for k in ("finding_type", "resource_id", "native_finding_id")
    )
    if not (by_id or by_triple):
        raise ContractError(
            "must contain either finding_id or all of "
            "(finding_type, resource_id, native_finding_id)",
            f"{path}.finding_ref",
        )
    _enum(payload, "check_kind", path, CHECK_KINDS)
    _enum(payload, "result", path, CHECK_RESULTS)
    _timestamp(payload, "observed_at", path)
