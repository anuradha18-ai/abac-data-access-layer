"""Policy condition language.

A condition is a small JSON expression tree::

    {"all": [
        {"attr": "subject.tenant_id", "op": "eq", "ref": "resource.tenant_id"},
        {"attr": "environment.mfa_verified", "op": "eq", "value": true},
        {"any": [...]}, {"not": {...}}
    ]}

Leaves compare an attribute against a literal (``value``) or another attribute (``ref``).

Evaluation uses three-valued logic (TRUE / FALSE / INDETERMINATE). A missing attribute or an
incomparable pair of values yields INDETERMINATE rather than an exception, and the PDP treats
INDETERMINATE conservatively (fail-closed): an INDETERMINATE *deny* policy denies, an
INDETERMINATE *allow* policy simply does not apply.

Every node returns the outcome plus a human-readable explanation of the leaves that determined
it, which feeds the audit trail.
"""

from __future__ import annotations

import operator
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from .errors import PolicyLoadError
from .models import MISSING, AccessRequest

CATEGORIES = ("subject", "resource", "action", "environment")


class Tri(Enum):
    TRUE = "true"
    FALSE = "false"
    INDETERMINATE = "indeterminate"


Result = Tuple[Tri, List[str]]


class EvaluationContext:
    """Resolves attribute paths against a request, memoising lookups.

    The memo doubles as the record of exactly which attributes influenced the decision.
    """

    __slots__ = ("_request", "used")

    def __init__(self, request: AccessRequest) -> None:
        self._request = request
        self.used: Dict[str, Any] = {}

    def resolve(self, path: str) -> Any:
        if path not in self.used:
            category, _, name = path.partition(".")
            self.used[path] = self._request.entity(category).get(name)
        return self.used[path]


# --------------------------------------------------------------------------- operators

_COLLECTIONS = (list, tuple, set, frozenset)


def _collection(value: Any) -> Any:
    if not isinstance(value, _COLLECTIONS):
        raise TypeError("collection expected")
    return value


def _between(left: Any, bounds: Any) -> bool:
    low, high = _collection(bounds)
    return low <= left <= high


OPERATORS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
    "in": lambda left, right: left in _collection(right),
    "not_in": lambda left, right: left not in _collection(right),
    "contains": lambda left, right: right in _collection(left),
    "between": _between,
}


# --------------------------------------------------------------------------- nodes

@dataclass(frozen=True)
class Leaf:
    attr: str
    op: str
    value: Any = None
    ref: Optional[str] = None

    def evaluate(self, ctx: EvaluationContext) -> Result:
        left = ctx.resolve(self.attr)
        right = self.value if self.ref is None else ctx.resolve(self.ref)
        if left is MISSING or right is MISSING:
            absent = self.attr if left is MISSING else self.ref
            return Tri.INDETERMINATE, [f"{absent} is missing"]
        try:
            outcome = Tri.TRUE if OPERATORS[self.op](left, right) else Tri.FALSE
        except (TypeError, ValueError):
            return Tri.INDETERMINATE, [f"cannot apply '{self.op}' to {left!r} and {right!r}"]
        rhs = repr(right) if self.ref is None else f"{self.ref}={right!r}"
        return outcome, [f"{self.attr}={left!r} {self.op} {rhs} -> {outcome.value}"]


@dataclass(frozen=True)
class AllOf:
    children: Tuple["Node", ...]

    def evaluate(self, ctx: EvaluationContext) -> Result:
        details: List[str] = []
        unresolved: List[str] = []
        for child in self.children:
            outcome, why = child.evaluate(ctx)
            if outcome is Tri.FALSE:
                return Tri.FALSE, why  # short-circuit
            (unresolved if outcome is Tri.INDETERMINATE else details).extend(why)
        if unresolved:
            return Tri.INDETERMINATE, unresolved
        return Tri.TRUE, details


@dataclass(frozen=True)
class AnyOf:
    children: Tuple["Node", ...]

    def evaluate(self, ctx: EvaluationContext) -> Result:
        details: List[str] = []
        indeterminate = False
        for child in self.children:
            outcome, why = child.evaluate(ctx)
            if outcome is Tri.TRUE:
                return Tri.TRUE, why  # short-circuit
            indeterminate = indeterminate or outcome is Tri.INDETERMINATE
            details.extend(why)
        return (Tri.INDETERMINATE if indeterminate else Tri.FALSE), details


@dataclass(frozen=True)
class Not:
    child: "Node"

    def evaluate(self, ctx: EvaluationContext) -> Result:
        outcome, why = self.child.evaluate(ctx)
        if outcome is Tri.INDETERMINATE:
            return outcome, why
        flipped = Tri.FALSE if outcome is Tri.TRUE else Tri.TRUE
        return flipped, [f"NOT({'; '.join(why)})"]


Node = Union[Leaf, AllOf, AnyOf, Not]


# --------------------------------------------------------------------------- parsing

def _check_path(path: Any, where: str) -> str:
    category, _, name = path.partition(".") if isinstance(path, str) else ("", "", "")
    if category not in CATEGORIES or not name:
        raise PolicyLoadError(
            f"{where}: '{path}' is not a valid attribute path (expected one of "
            f"{', '.join(c + '.<name>' for c in CATEGORIES)})"
        )
    return path


def parse_condition(spec: Any, where: str = "condition") -> Node:
    """Validate a JSON condition and compile it into an evaluable node tree."""
    if not isinstance(spec, dict):
        raise PolicyLoadError(f"{where}: expected an object, got {type(spec).__name__}")

    if "attr" in spec:
        return _parse_leaf(spec, where)

    keys = [k for k in ("all", "any", "not") if k in spec]
    if len(keys) != 1 or len(spec) != 1:
        raise PolicyLoadError(f"{where}: expected exactly one of 'attr', 'all', 'any', 'not'")
    key = keys[0]
    if key == "not":
        return Not(parse_condition(spec["not"], f"{where}.not"))

    children = spec[key]
    if not isinstance(children, list) or not children:
        raise PolicyLoadError(f"{where}.{key}: expected a non-empty list")
    parsed = tuple(parse_condition(c, f"{where}.{key}[{i}]") for i, c in enumerate(children))
    return AllOf(parsed) if key == "all" else AnyOf(parsed)


def _parse_leaf(spec: Dict[str, Any], where: str) -> Leaf:
    unknown = set(spec) - {"attr", "op", "value", "ref"}
    if unknown:
        raise PolicyLoadError(f"{where}: unknown keys {sorted(unknown)}")
    op = spec.get("op")
    if op not in OPERATORS:
        raise PolicyLoadError(f"{where}: unknown operator '{op}' (valid: {', '.join(OPERATORS)})")
    if ("value" in spec) == ("ref" in spec):
        raise PolicyLoadError(f"{where}: provide exactly one of 'value' or 'ref'")
    if "ref" in spec:
        _check_path(spec["ref"], where)
    elif op in {"in", "not_in"} and not isinstance(spec["value"], list):
        raise PolicyLoadError(f"{where}: operator '{op}' needs a list value")
    elif op == "between" and not (isinstance(spec["value"], list) and len(spec["value"]) == 2):
        raise PolicyLoadError(f"{where}: operator 'between' needs a [low, high] list")
    return Leaf(attr=_check_path(spec["attr"], where), op=op, value=spec.get("value"), ref=spec.get("ref"))
