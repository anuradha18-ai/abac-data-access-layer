"""Secure data access layer - the Policy Enforcement Point (PEP).

Every read goes through :meth:`SecureDataAccessLayer.fetch`, which:

1. builds an ABAC request and asks the PDP for a decision,
2. on ALLOW, translates the decision's obligations into a parameterised SQL query
   (tenant isolation, row filters, row cap) and masks columns the subject may not see,
3. writes an enforcement record to the audit log.

Defence in depth: tenant isolation is applied here *structurally* from the catalog, in addition
to whatever the policies say, so a policy mistake cannot expose another tenant's rows.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .audit import AuditLogger
from .catalog import Catalog, TableSpec
from .errors import InvalidQueryError
from .masking import MASKERS
from .models import AccessRequest, Action, Decision, Environment, Obligations, Subject
from .pdp import PolicyDecisionPoint

SQL_OPERATORS = {"eq": "=", "ne": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
DEFAULT_LIMITS = {"read": 100, "export": 1000}
FALLBACK_LIMIT = 100


@dataclass(frozen=True)
class QueryFilter:
    """A user-supplied filter. Columns and operators are validated against the catalog."""

    column: str
    op: str
    value: Any


@dataclass
class AccessResult:
    decision: Decision
    status: str  # "executed" | "denied" (PDP said no) | "rejected" (allowed, but request unservable)
    message: str
    columns: List[str] = field(default_factory=list)
    rows: List[Dict[str, Any]] = field(default_factory=list)
    masked_columns: List[str] = field(default_factory=list)
    truncated: bool = False
    limit_applied: Optional[int] = None

    @property
    def served(self) -> bool:
        return self.status == "executed"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision.decision_id,
            "effect": self.decision.effect.value,
            "status": self.status,
            "reason": self.decision.reason,
            "message": self.message,
            "determining_policies": list(self.decision.determining_policies),
            "obligations": self.decision.obligations.to_dict(),
            "policy_trace": self.decision.trace_as_dicts(),
            "columns": self.columns,
            "masked_columns": self.masked_columns,
            "rows": self.rows,
            "row_count": len(self.rows),
            "truncated": self.truncated,
            "limit_applied": self.limit_applied,
            "evaluation_ms": round(self.decision.duration_ms, 3),
        }


@dataclass(frozen=True)
class _Plan:
    sql: str
    params: Tuple[Any, ...]
    columns: Tuple[str, ...]
    masks: Dict[str, Callable[[Any], Any]]
    limit: int
    filters: Tuple[str, ...]


class SecureDataAccessLayer:
    def __init__(self, connection: sqlite3.Connection, catalog: Catalog,
                 pdp: PolicyDecisionPoint, audit: AuditLogger) -> None:
        self._conn = connection
        self._catalog = catalog
        self._pdp = pdp
        self._audit = audit
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public API

    def fetch(self, subject: Subject, table: str, environment: Environment, *,
              action: str = "read", columns: Optional[Sequence[str]] = None,
              filters: Sequence[QueryFilter] = (), limit: Optional[int] = None,
              tenant_id: Optional[str] = None) -> AccessResult:
        """Serve ``table`` to ``subject`` if (and only as far as) policy allows.

        ``tenant_id`` names the tenant whose data is requested; it defaults to the subject's own.
        Requests for other tenants' data are legitimate (partners) but must be allowed by policy.
        """
        started = time.perf_counter()
        spec = self._catalog.lookup(table)
        resource = self._catalog.resource_for(table, tenant_id or subject.attributes.get("tenant_id", ""))
        request = AccessRequest(subject, Action.create(action, limit), resource, environment)

        decision = self._pdp.decide(request)
        if not decision.allowed:
            return self._conclude(request, AccessResult(decision, "denied", decision.reason), started)

        # Validation happens only *after* authorisation so that error messages cannot be used to
        # probe the schema of tables the caller is not allowed to see.
        try:
            plan = self._plan(spec, request, decision.obligations, columns, filters, limit)
        except InvalidQueryError as exc:
            return self._conclude(request, AccessResult(decision, "rejected", str(exc)), started)

        rows, truncated = self._execute(plan)
        masked = sorted(plan.masks)
        result = AccessResult(
            decision, "executed", f"Served {len(rows)} row(s)" + (" (truncated)" if truncated else ""),
            columns=list(plan.columns), rows=[self._mask(row, plan.masks) for row in rows],
            masked_columns=masked, truncated=truncated, limit_applied=plan.limit,
        )
        return self._conclude(request, result, started, plan.filters)

    # ------------------------------------------------------------------ planning

    def _plan(self, spec: Optional[TableSpec], request: AccessRequest, obligations: Obligations,
              columns: Optional[Sequence[str]], filters: Sequence[QueryFilter],
              limit: Optional[int]) -> _Plan:
        if spec is None:  # unreachable under sane policies; fail closed regardless
            raise InvalidQueryError("Resource is not served by this data layer")

        selected = tuple(dict.fromkeys(columns)) if columns else tuple(c.name for c in spec.columns)
        for name in selected:
            if spec.column(name) is None:
                raise InvalidQueryError(f"Unknown column '{name}'")
        visible = obligations.visible_column_tags
        masks = {name: MASKERS[spec.column(name).mask] for name in selected
                 if spec.column(name).tag not in visible}

        where: List[Tuple[str, str, Any]] = []
        if spec.tenant_column:  # structural tenant isolation
            where.append((spec.tenant_column, "eq", request.resource.attributes["tenant_id"]))
        where.extend((f.column, f.op, f.value) for f in obligations.row_filters)
        for f in filters:
            column = spec.column(f.column)
            if column is None:
                raise InvalidQueryError(f"Unknown column '{f.column}'")
            if column.tag not in visible:
                # Filtering on a masked column would let the caller infer its hidden values.
                raise InvalidQueryError(f"Cannot filter on '{f.column}': column is masked for you")
            where.append((f.column, f.op, f.value))

        clauses, params, described = [], [], []
        for column, op, value in where:
            if spec.column(column) is None:
                raise InvalidQueryError(f"Row filter references unknown column '{column}'")
            clause, clause_params = _clause(column, op, value)
            clauses.append(clause)
            params.extend(clause_params)
            described.append(f"{column} {op} {value!r}")

        effective = self._effective_limit(request.action.id, limit, obligations.max_rows)
        sql = f'SELECT {", ".join(_quote(c) for c in selected)} FROM {_quote(spec.name)}'
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY rowid LIMIT ?"
        # One extra row tells us whether the result was truncated.
        return _Plan(sql, tuple(params) + (effective + 1,), selected, masks, effective, tuple(described))

    @staticmethod
    def _effective_limit(action: str, requested: Optional[int], cap: Optional[int]) -> int:
        if requested is not None and (not isinstance(requested, int) or isinstance(requested, bool) or requested < 1):
            raise InvalidQueryError("limit must be a positive integer")
        wanted = requested or DEFAULT_LIMITS.get(action, FALLBACK_LIMIT)
        return min(wanted, cap) if cap else wanted

    # ------------------------------------------------------------------ execution

    def _execute(self, plan: _Plan) -> Tuple[List[Dict[str, Any]], bool]:
        with self._lock:
            fetched = [dict(r) for r in self._conn.execute(plan.sql, plan.params)]
        return fetched[:plan.limit], len(fetched) > plan.limit

    @staticmethod
    def _mask(row: Dict[str, Any], masks: Dict[str, Callable[[Any], Any]]) -> Dict[str, Any]:
        return {k: masks[k](v) if k in masks else v for k, v in row.items()}

    # ------------------------------------------------------------------ auditing

    def _conclude(self, request: AccessRequest, result: AccessResult, started: float,
                  filters: Sequence[str] = ()) -> AccessResult:
        self._audit.log_enforcement(
            decision_id=result.decision.decision_id,
            subject=request.subject.id,
            table=request.resource.id,
            action=request.action.id,
            status=result.status,
            message=result.message,
            row_count=len(result.rows),
            columns_returned=result.columns,
            columns_masked=result.masked_columns,
            row_filters=filters,
            limit_applied=result.limit_applied,
            truncated=result.truncated,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        return result


def _quote(identifier: str) -> str:
    """Quote a catalog-validated identifier (the catalog loader only admits plain names)."""
    return f'"{identifier}"'


def _clause(column: str, op: str, value: Any) -> Tuple[str, List[Any]]:
    """Render one parameterised predicate. Column names are catalog-validated identifiers."""
    if op == "in":
        values = list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value]
        if not values:
            return "1 = 0", []  # an empty allow-list matches nothing
        return f'{_quote(column)} IN ({", ".join("?" * len(values))})', values
    if op not in SQL_OPERATORS:
        raise InvalidQueryError(f"Unsupported filter operator '{op}'")
    return f'{_quote(column)} {SQL_OPERATORS[op]} ?', [value]
