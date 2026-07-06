"""Owner resolution (ADR 0003, Question 4).

Resolution is per resource type from whatever is authoritative for that type.
The MVP ships a static rule file (config/owners.toml) standing in for the
production resolvers (tags, CODEOWNERS, service catalog). The interface is the
contract: resolve(resource) -> Owner or None, where None means "no confident
owner" — which blocks enforcement, never weakens it.
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .errors import PolicyError


@dataclass
class Owner:
    id: str
    kind: str = "team"
    chat_channel: str = ""
    escalation_contact: str = ""

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}


class OwnerResolver:
    """Interface. Production resolvers (tags, CODEOWNERS, service catalog)
    implement this per resource type."""

    def resolve(self, resource: dict) -> Owner | None:  # pragma: no cover
        raise NotImplementedError


class StaticOwnerResolver(OwnerResolver):
    """Rule-file resolver: first rule whose resource_type and id-pattern match
    wins. Deliberately confident-or-nothing: no fuzzy fallback."""

    def __init__(self, rules: list[dict]):
        self._rules = rules

    @classmethod
    def load(cls, path: Path) -> "StaticOwnerResolver":
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
        rules = raw.get("rule", [])
        for i, rule in enumerate(rules):
            if "pattern" not in rule or "owner" not in rule or "id" not in rule["owner"]:
                raise PolicyError(f"owners rule #{i + 1} needs 'pattern' and 'owner.id'")
        return cls(rules)

    def resolve(self, resource: dict) -> Owner | None:
        for rule in self._rules:
            wanted_type = rule.get("resource_type")
            if wanted_type and wanted_type != resource.get("type"):
                continue
            if fnmatch.fnmatch(resource.get("id", ""), rule["pattern"]):
                spec = rule["owner"]
                return Owner(
                    id=spec["id"],
                    kind=spec.get("kind", "team"),
                    chat_channel=spec.get("chat_channel", ""),
                    escalation_contact=spec.get("escalation_contact", ""),
                )
        return None
