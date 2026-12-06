"""Core ABAC domain model.

An access request is described by four attribute categories:

* **subject**     - who is asking (tenant, department, clearance, ...)
* **resource**    - what is being accessed (classification, domain, owner tenant, ...)
* **action**      - what they want to do (read, export, ...)
* **environment** - the context of the request (time, network zone, device, MFA, ...)

Policies never reference roles; they only reference attributes from these four categories.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, ClassVar, Dict, FrozenSet, List, Mapping, Optional, Tuple

#: Sentinel returned when an attribute does not exist. Distinct from ``None`` so that a
#: genuinely null attribute value is not confused with an absent one.
MISSING = object()

#: Actions that move large volumes of data out of the platform.
BULK_ACTIONS = frozenset({"export"})


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class Entity:
    """A bag of attributes with an identifier."""

    id: str
    attributes: Mapping[str, Any] = field(default_factory=dict)
    category: ClassVar[str] = "entity"

    def get(self, name: str) -> Any:
        if name == "id":
            return self.id
        return self.attributes.get(name, MISSING)


@dataclass(frozen=True)
class Subject(Entity):
    category: ClassVar[str] = "subject"


@dataclass(frozen=True)
class Resource(Entity):
    category: ClassVar[str] = "resource"


@dataclass(frozen=True)
class Environment(Entity):
    category: ClassVar[str] = "environment"


@dataclass(frozen=True)
class Action(Entity):
    category: ClassVar[str] = "action"

    @classmethod
    def create(cls, name: str, requested_rows: Optional[int] = None) -> "Action":
        """Build an action. ``requested_rows`` is 0 when the caller did not ask for a size."""
        rows = requested_rows if isinstance(requested_rows, int) and requested_rows > 0 else 0
        return cls(id=name, attributes={
            "name": name,
            "is_bulk": name in BULK_ACTIONS,
            "requested_rows": rows,
        })


@dataclass(frozen=True)
class AccessRequest:
    subject: Subject
    action: Action
    resource: Resource
    environment: Environment

    def entity(self, category: str) -> Entity:
        return {
            "subject": self.subject,
            "resource": self.resource,
            "action": self.action,
            "environment": self.environment,
        }[category]


@dataclass(frozen=True)
class RowFilter:
    """A concrete row-level restriction, e.g. ``region IN ('EMEA',)``."""

    column: str
    op: str
    value: Any

    def describe(self) -> str:
        shown = list(self.value) if isinstance(self.value, tuple) else self.value
        return f"{self.column} {self.op} {shown!r}"


@dataclass(frozen=True)
class Obligations:
    """Conditions the enforcement point must apply when serving an ALLOW decision.

    Merge semantics across all matching allow-policies (documented in the README):
    column visibility is additive, row filters and row limits are restrictive.
    """

    visible_column_tags: FrozenSet[str] = frozenset()
    row_filters: Tuple[RowFilter, ...] = ()
    max_rows: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "visible_column_tags": sorted(self.visible_column_tags),
            "row_filters": [f.describe() for f in self.row_filters],
            "max_rows": self.max_rows,
        }


@dataclass(frozen=True)
class TraceEntry:
    """How one policy fared during evaluation - the core of troubleshooting."""

    policy_id: str
    effect: str
    outcome: str  # "applicable" | "not_applicable" | "indeterminate"
    why: Tuple[str, ...]


@dataclass(frozen=True)
class Decision:
    decision_id: str
    effect: Effect
    reason: str
    determining_policies: Tuple[str, ...]
    obligations: Obligations
    trace: Tuple[TraceEntry, ...]
    attributes_used: Mapping[str, Any]
    policy_version: str
    duration_ms: float

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    def trace_as_dicts(self) -> List[Dict[str, Any]]:
        return [
            {"policy": t.policy_id, "effect": t.effect, "outcome": t.outcome, "why": list(t.why)}
            for t in self.trace
        ]
