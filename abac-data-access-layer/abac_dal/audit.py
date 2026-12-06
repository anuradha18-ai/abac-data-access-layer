"""Audit trail.

Two event types are written as JSON Lines, correlated by ``decision_id``:

* ``decision``    - emitted by the PDP for *every* evaluation (who, what, why, which policies).
* ``enforcement`` - emitted by the data layer (PEP) describing what was actually served
                    (rows, masked columns, filters applied) or why a permitted request was rejected.

Row values are never written to the log; only metadata is.
"""

from __future__ import annotations

import json
import threading
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, List, Optional, Sequence

from .models import MISSING, AccessRequest, Decision

SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _json_default(value: Any) -> Any:
    if value is MISSING:
        return "<missing>"
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"not JSON serialisable: {type(value).__name__}")


# --------------------------------------------------------------------------- event builders

def decision_event(request: AccessRequest, decision: Decision) -> Dict[str, Any]:
    resource = request.resource.attributes
    return {
        "schema_version": SCHEMA_VERSION,
        "event": "decision",
        "logged_at": _now(),
        "decision_id": decision.decision_id,
        "effect": decision.effect.value,
        "reason": decision.reason,
        "subject": request.subject.id,
        "action": request.action.id,
        "resource": {
            "name": request.resource.id,
            "tenant_id": resource.get("tenant_id"),
            "classification": resource.get("classification"),
        },
        "environment": dict(request.environment.attributes),
        "determining_policies": list(decision.determining_policies),
        "obligations": decision.obligations.to_dict(),
        "policy_trace": decision.trace_as_dicts(),
        "attributes_used": dict(decision.attributes_used),
        "policy_set_version": decision.policy_version,
        "evaluation_ms": round(decision.duration_ms, 3),
    }


def enforcement_event(
    decision_id: str,
    *,
    subject: str,
    table: str,
    action: str,
    status: str,
    message: str,
    row_count: int = 0,
    columns_returned: Sequence[str] = (),
    columns_masked: Sequence[str] = (),
    row_filters: Sequence[str] = (),
    limit_applied: Optional[int] = None,
    truncated: bool = False,
    duration_ms: float = 0.0,
) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "event": "enforcement",
        "logged_at": _now(),
        "decision_id": decision_id,
        "subject": subject,
        "resource": table,
        "action": action,
        "status": status,
        "message": message,
        "rows_returned": row_count,
        "columns_returned": list(columns_returned),
        "columns_masked": list(columns_masked),
        "row_filters_applied": list(row_filters),
        "limit_applied": limit_applied,
        "truncated": truncated,
        "duration_ms": round(duration_ms, 3),
    }


# --------------------------------------------------------------------------- filtering

def matches(event: Dict[str, Any], *, subject: Optional[str] = None, effect: Optional[str] = None,
            event_type: Optional[str] = None, decision_id: Optional[str] = None,
            resource: Optional[str] = None) -> bool:
    """True when ``event`` satisfies every supplied filter."""
    resource_name = event.get("resource")
    if isinstance(resource_name, dict):
        resource_name = resource_name.get("name")
    # 'effect' filters decisions; enforcement events carry a 'status' instead.
    effect_ok = effect is None or event.get("effect") == effect or event.get("status") == effect
    return (
        effect_ok
        and (subject is None or event.get("subject") == subject)
        and (event_type is None or event.get("event") == event_type)
        and (decision_id is None or event.get("decision_id") == decision_id)
        and (resource is None or resource_name == resource)
    )


def read_audit_file(path: Path, **filters: Optional[str]) -> Iterator[Dict[str, Any]]:
    """Stream events from an audit file, applying the same filters as :meth:`AuditLogger.recent`."""
    path = Path(path)
    if not path.exists():
        return
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                event = json.loads(line)
                if matches(event, **filters):
                    yield event


# --------------------------------------------------------------------------- logger

class AuditLogger:
    """Thread-safe JSONL audit writer with a bounded in-memory tail for dashboards."""

    def __init__(self, path: Optional[Path] = None, memory_size: int = 1000) -> None:
        self.path = Path(path) if path else None
        self._lines: Deque[str] = deque(maxlen=memory_size)
        self._counts: Counter = Counter()
        self._lock = threading.Lock()
        self._handle = None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self.path.open("a", encoding="utf-8")

    def log_decision(self, request: AccessRequest, decision: Decision) -> None:
        self._write(decision_event(request, decision))

    def log_enforcement(self, **fields: Any) -> None:
        self._write(enforcement_event(**fields))

    def _write(self, event: Dict[str, Any]) -> None:
        line = json.dumps(event, default=_json_default, separators=(",", ":"))
        with self._lock:
            self._lines.append(line)
            self._counts[event.get("effect") or event.get("status")] += 1
            if self._handle:
                self._handle.write(line + "\n")
                self._handle.flush()

    def recent(self, limit: int = 50, **filters: Optional[str]) -> List[Dict[str, Any]]:
        """Newest-first events from the in-memory tail."""
        with self._lock:
            lines = list(self._lines)
        found: List[Dict[str, Any]] = []
        for line in reversed(lines):
            event = json.loads(line)
            if matches(event, **filters):
                found.append(event)
                if len(found) >= limit:
                    break
        return found

    def counts(self) -> Dict[str, int]:
        """Totals per decision effect (allow/deny) and enforcement status (executed/denied/rejected)."""
        with self._lock:
            return dict(self._counts)

    def close(self) -> None:
        with self._lock:
            if self._handle:
                self._handle.close()
                self._handle = None
