"""Policy Decision Point (PDP).

Combining algorithm: **deny-overrides with default deny**.

1. Deny policies are evaluated first. The first one that applies (or is INDETERMINATE - fail
   closed) denies the request immediately.
2. Otherwise every allow policy is evaluated. If at least one applies the request is allowed and
   the obligations of all applicable allow policies are merged.
3. If nothing applies the request is denied by default.

Every evaluation - allow or deny - is written to the audit log with a per-policy trace.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, List, Optional, Sequence

from .audit import AuditLogger
from .conditions import EvaluationContext, Tri
from .errors import ObligationError
from .models import (
    MISSING, AccessRequest, Decision, Effect, Obligations, RowFilter, TraceEntry,
)
from .policy import Policy, PolicySet

_OUTCOME_LABEL = {
    Tri.TRUE: "applicable",
    Tri.FALSE: "not_applicable",
    Tri.INDETERMINATE: "indeterminate",
}


class PolicyDecisionPoint:
    def __init__(self, policy_set: PolicySet, audit: Optional[AuditLogger] = None) -> None:
        self._policies = policy_set
        self._audit = audit

    @property
    def policy_set(self) -> PolicySet:
        return self._policies

    def decide(self, request: AccessRequest) -> Decision:
        started = time.perf_counter()
        ctx = EvaluationContext(request)
        deny_policies, allow_policies = self._policies.for_action(request.action.id)
        trace: List[TraceEntry] = []

        decision = self._evaluate_denies(deny_policies, ctx, trace)
        if decision is None:
            decision = self._evaluate_allows(allow_policies, ctx, trace)

        effect, reason, determining, obligations = decision
        result = Decision(
            decision_id=uuid.uuid4().hex[:12],
            effect=effect,
            reason=reason,
            determining_policies=tuple(determining),
            obligations=obligations,
            trace=tuple(trace),
            attributes_used=dict(ctx.used),
            policy_version=self._policies.version,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        if self._audit:
            self._audit.log_decision(request, result)
        return result

    # ----------------------------------------------------------------- evaluation phases

    def _evaluate_denies(self, policies: Sequence[Policy], ctx: EvaluationContext,
                         trace: List[TraceEntry]):
        for policy in policies:
            outcome, why = policy.condition.evaluate(ctx)
            trace.append(self._trace(policy, outcome, why))
            if outcome is Tri.FALSE:
                continue
            note = "" if outcome is Tri.TRUE else " (fail-closed: attribute missing or not comparable)"
            return Effect.DENY, f"Denied by {policy.id}{note}: {policy.description}", [policy.id], Obligations()
        return None

    def _evaluate_allows(self, policies: Sequence[Policy], ctx: EvaluationContext,
                         trace: List[TraceEntry]):
        matched: List[Policy] = []
        for policy in policies:
            outcome, why = policy.condition.evaluate(ctx)
            trace.append(self._trace(policy, outcome, why))
            if outcome is Tri.TRUE:
                matched.append(policy)

        if not matched:
            return Effect.DENY, "No allow policy applies (default deny)", [], Obligations()

        ids = [p.id for p in matched]
        try:
            obligations = self._merge_obligations(matched, ctx)
        except ObligationError as exc:
            return Effect.DENY, f"Denied (fail-closed): {exc}", ids, Obligations()
        return Effect.ALLOW, f"Allowed by {', '.join(ids)}", ids, obligations

    # ----------------------------------------------------------------- helpers

    @staticmethod
    def _trace(policy: Policy, outcome: Tri, why: Sequence[str]) -> TraceEntry:
        return TraceEntry(policy.id, policy.effect.value, _OUTCOME_LABEL[outcome], tuple(why))

    @staticmethod
    def _merge_obligations(matched: Sequence[Policy], ctx: EvaluationContext) -> Obligations:
        """Column visibility is additive; row filters apply together; the smallest row cap wins."""
        tags = set()
        filters: List[RowFilter] = []
        caps: List[int] = []
        for policy in matched:
            spec = policy.obligations
            tags |= spec.visible_column_tags
            for template in spec.row_filters:
                value = template.value if template.ref is None else ctx.resolve(template.ref)
                if value is MISSING:
                    raise ObligationError(f"{policy.id}: row filter needs {template.ref}, which is missing")
                row_filter = RowFilter(template.column, template.op, _freeze(value))
                if row_filter not in filters:
                    filters.append(row_filter)
            if spec.max_rows is not None:
                caps.append(spec.max_rows)
        return Obligations(frozenset(tags), tuple(filters), min(caps) if caps else None)


def _freeze(value: Any) -> Any:
    return tuple(value) if isinstance(value, (list, set, frozenset)) else value
