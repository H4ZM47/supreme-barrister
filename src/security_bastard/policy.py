"""Finding Type registry (ADR 0005, 0012).

Finding Types are declarative TOML files under finding-types/, centrally
governed: every loadable type must carry security-team approval metadata, a
Deletion primitive must justify itself (ADR 0002), and launch state must be
one of shadow -> pilot -> live (ADR 0012). Validation failures refuse to load
the registry — an ungoverned type never becomes silently enforceable.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .contract import CHECK_KINDS
from .errors import PolicyError
from .models import TIERS

PRIMITIVES = ("deactivation", "deletion")
MECHANISMS = ("remediation_pr", "direct_mutation")
LAUNCH_STATES = ("shadow", "pilot", "live")


@dataclass
class FindingType:
    key: str
    title: str
    source_id: str
    resource_type: str
    description: str = ""
    severity_override: str | None = None     # ADR 0010: explicit tier override
    severity_schemes: list = field(default_factory=list)  # restrict accepted schemes
    primitive: str = "deactivation"
    mechanism: str = "direct_mutation"
    executor: str = ""
    executor_params: dict = field(default_factory=dict)
    definition_executor: str = ""    # ADR 0017: pairs a definition change with direct mutation
    deletion_justification: str = ""
    required_checks: list = field(default_factory=list)
    launch_state: str = "shadow"
    pilot_owner_ids: list = field(default_factory=list)
    approved_by: str = ""
    approved_at: str = ""
    proposed_by: str = ""

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}


def _load_one(path: Path) -> FindingType:
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)

    def bad(msg: str):
        raise PolicyError(f"{path.name}: {msg}")

    for key in ("key", "title", "source_id", "resource_type"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            bad(f"missing required field {key!r}")

    remediation = raw.get("remediation") or {}
    primitive = remediation.get("primitive", "")
    if primitive not in PRIMITIVES:
        bad(f"remediation.primitive must be one of {PRIMITIVES}, got {primitive!r}")
    mechanism = remediation.get("mechanism", "")
    if mechanism not in MECHANISMS:
        bad(f"remediation.mechanism must be one of {MECHANISMS}, got {mechanism!r}")
    executor = remediation.get("executor", "")
    if not executor:
        bad("remediation.executor is required")
    justification = remediation.get("deletion_justification", "")
    if primitive == "deletion" and not justification.strip():
        # ADR 0002: Deletion is opt-in and must be explicitly justified.
        bad("primitive 'deletion' requires remediation.deletion_justification")
    definition_executor = remediation.get("definition_executor", "")
    if definition_executor and mechanism != "direct_mutation":
        # A remediation_pr mechanism already targets the definition (ADR 0017).
        bad("remediation.definition_executor only applies to mechanism 'direct_mutation'")

    severity = raw.get("severity") or {}
    override = severity.get("override")
    if override is not None and override not in TIERS:
        bad(f"severity.override must be one of {TIERS}, got {override!r}")
    schemes = severity.get("schemes", [])

    resolution = raw.get("resolution") or {}
    checks = resolution.get("required_checks", [])
    if not checks or not all(c in CHECK_KINDS for c in checks):
        bad(f"resolution.required_checks must be a non-empty subset of {CHECK_KINDS}")

    launch = raw.get("launch") or {}
    state = launch.get("state", "")
    if state not in LAUNCH_STATES:
        bad(f"launch.state must be one of {LAUNCH_STATES}, got {state!r}")
    pilot_ids = launch.get("pilot_owner_ids", [])
    if state == "pilot" and not pilot_ids:
        bad("launch.state 'pilot' requires launch.pilot_owner_ids")

    governance = raw.get("governance") or {}
    if not governance.get("approved_by", "").strip():
        # ADR 0005: no type is loadable without security-team approval on record.
        bad("governance.approved_by is required — Finding Types are centrally governed")

    return FindingType(
        key=raw["key"],
        title=raw["title"],
        description=raw.get("description", ""),
        source_id=raw["source_id"],
        resource_type=raw["resource_type"],
        severity_override=override,
        severity_schemes=list(schemes),
        primitive=primitive,
        mechanism=mechanism,
        executor=executor,
        executor_params=dict(remediation.get("params", {})),
        definition_executor=definition_executor,
        deletion_justification=justification,
        required_checks=list(checks),
        launch_state=state,
        pilot_owner_ids=list(pilot_ids),
        approved_by=governance["approved_by"],
        approved_at=str(governance.get("approved_at", "")),
        proposed_by=governance.get("proposed_by", ""),
    )


class FindingTypeRegistry:
    def __init__(self, types: dict[str, FindingType]):
        self._types = types

    @classmethod
    def load(cls, directory: Path) -> "FindingTypeRegistry":
        types: dict[str, FindingType] = {}
        for path in sorted(Path(directory).glob("*.toml")):
            ft = _load_one(path)
            if ft.key in types:
                raise PolicyError(f"duplicate finding type key {ft.key!r} in {path.name}")
            types[ft.key] = ft
        return cls(types)

    def get(self, key: str) -> FindingType | None:
        return self._types.get(key)

    def all(self) -> list[FindingType]:
        return list(self._types.values())
