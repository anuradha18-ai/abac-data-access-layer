"""Policy documents: parsing, validation and indexing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

from .conditions import AllOf, Node, _check_path, parse_condition
from .errors import PolicyLoadError
from .models import Effect

ROW_FILTER_OPS = frozenset({"eq", "ne", "in", "gt", "gte", "lt", "lte"})
WILDCARD = "*"


@dataclass(frozen=True)
class RowFilterTemplate:
    """A row filter whose value may still need resolving against the request (``ref``)."""

    column: str
    op: str
    value: Any = None
    ref: Optional[str] = None


@dataclass(frozen=True)
class PolicyObligations:
    visible_column_tags: FrozenSet[str] = frozenset()
    row_filters: Tuple[RowFilterTemplate, ...] = ()
    max_rows: Optional[int] = None


@dataclass(frozen=True)
class Policy:
    id: str
    description: str
    effect: Effect
    actions: FrozenSet[str]
    condition: Node
    obligations: PolicyObligations


class PolicySet:
    """An immutable collection of policies, indexed by action for fast lookup.

    Deny policies are listed separately so the PDP can evaluate them first and
    short-circuit (deny-overrides).
    """

    def __init__(self, policies: Iterable[Policy], version: str = "unversioned") -> None:
        self.policies: Tuple[Policy, ...] = tuple(policies)
        self.version = version
        named_actions = set().union(*(p.actions for p in self.policies)) - {WILDCARD}
        self._index = {action: self._select(action) for action in named_actions}
        self._wildcard_only = self._select(None)

    def _select(self, action: Optional[str]) -> Tuple[Tuple[Policy, ...], Tuple[Policy, ...]]:
        applicable = [p for p in self.policies if WILDCARD in p.actions or action in p.actions]
        return (
            tuple(p for p in applicable if p.effect is Effect.DENY),
            tuple(p for p in applicable if p.effect is Effect.ALLOW),
        )

    def for_action(self, action: str) -> Tuple[Tuple[Policy, ...], Tuple[Policy, ...]]:
        """Return ``(deny_policies, allow_policies)`` applicable to ``action``.

        Unknown action names fall back to wildcard policies only, and are not cached, so
        callers cannot grow the index with arbitrary input.
        """
        return self._index.get(action, self._wildcard_only)

    def __len__(self) -> int:
        return len(self.policies)


# --------------------------------------------------------------------------- loading

def load_policy_set(path: Path) -> PolicySet:
    raw = Path(path).read_bytes()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyLoadError(f"{path}: invalid JSON ({exc})") from exc
    return parse_policy_set(data, version=hashlib.sha256(raw).hexdigest()[:12])


def parse_policy_set(data: Mapping[str, Any], version: str = "unversioned") -> PolicySet:
    specs = data.get("policies") if isinstance(data, Mapping) else None
    if not isinstance(specs, list) or not specs:
        raise PolicyLoadError("policy document must contain a non-empty 'policies' list")
    known: Dict[str, Policy] = {}
    for index, spec in enumerate(specs):
        policy = _parse_policy(spec, f"policies[{index}]", known)
        known[policy.id] = policy
    return PolicySet(known.values(), version)


def _parse_policy(spec: Any, where: str, known: Mapping[str, Policy]) -> Policy:
    if not isinstance(spec, dict):
        raise PolicyLoadError(f"{where}: expected an object")
    policy_id = spec.get("id")
    if not isinstance(policy_id, str) or not policy_id:
        raise PolicyLoadError(f"{where}: 'id' is required")
    if policy_id in known:
        raise PolicyLoadError(f"{policy_id}: duplicate policy id")
    where = policy_id

    try:
        effect = Effect(spec.get("effect"))
    except ValueError:
        raise PolicyLoadError(f"{where}: 'effect' must be 'allow' or 'deny'") from None

    condition = parse_condition(spec.get("condition"), f"{where}.condition")
    if "extends" in spec:
        base = known.get(spec["extends"])
        if base is None:
            raise PolicyLoadError(f"{where}: extends unknown or later-defined policy '{spec['extends']}'")
        if base.effect is not effect:
            raise PolicyLoadError(f"{where}: cannot extend '{base.id}' with a different effect")
        condition = AllOf((base.condition, condition))

    actions = spec.get("actions", [WILDCARD])
    if not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):
        raise PolicyLoadError(f"{where}: 'actions' must be a non-empty list of strings")

    return Policy(
        id=policy_id,
        description=str(spec.get("description", "")),
        effect=effect,
        actions=frozenset(actions),
        condition=condition,
        obligations=_parse_obligations(spec.get("obligations", {}), effect, where),
    )


def _parse_obligations(spec: Any, effect: Effect, where: str) -> PolicyObligations:
    if not isinstance(spec, dict):
        raise PolicyLoadError(f"{where}.obligations: expected an object")
    if spec and effect is Effect.DENY:
        raise PolicyLoadError(f"{where}: deny policies cannot carry obligations")
    unknown = set(spec) - {"visible_column_tags", "row_filters", "max_rows"}
    if unknown:
        raise PolicyLoadError(f"{where}.obligations: unknown keys {sorted(unknown)}")

    tags = spec.get("visible_column_tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise PolicyLoadError(f"{where}.obligations.visible_column_tags: expected a list of strings")

    max_rows = spec.get("max_rows")
    if max_rows is not None and (not isinstance(max_rows, int) or isinstance(max_rows, bool) or max_rows < 1):
        raise PolicyLoadError(f"{where}.obligations.max_rows: expected a positive integer")

    return PolicyObligations(
        visible_column_tags=frozenset(tags),
        row_filters=tuple(_parse_row_filter(f, where) for f in spec.get("row_filters", [])),
        max_rows=max_rows,
    )


def _parse_row_filter(spec: Any, where: str) -> RowFilterTemplate:
    if not isinstance(spec, dict) or "column" not in spec or spec.get("op") not in ROW_FILTER_OPS:
        raise PolicyLoadError(f"{where}.obligations.row_filters: need 'column' and 'op' in {sorted(ROW_FILTER_OPS)}")
    if ("value" in spec) == ("ref" in spec):
        raise PolicyLoadError(f"{where}.obligations.row_filters: provide exactly one of 'value' or 'ref'")
    if "ref" in spec:
        _check_path(spec["ref"], f"{where}.obligations.row_filters")
    return RowFilterTemplate(spec["column"], spec["op"], spec.get("value"), spec.get("ref"))
