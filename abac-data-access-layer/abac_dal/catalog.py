"""Data catalog: describes tables, their sensitivity and the resource attributes derived from them."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from .errors import CatalogError
from .masking import MASKERS
from .models import Resource

CLASSIFICATION_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
GLOBAL_TENANT = "global"
GENERAL_TAG = "general"
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    tag: str = GENERAL_TAG
    mask: Optional[str] = None


@dataclass(frozen=True)
class TableSpec:
    name: str
    description: str
    domain: str
    classification: str
    tenant_scope: str  # "tenant" (rows carry a tenant column) or "global" (shared reference data)
    tenant_column: Optional[str]
    contains_pii: bool
    partner_shareable: bool
    columns: Tuple[ColumnSpec, ...]

    @property
    def sensitivity_level(self) -> int:
        return CLASSIFICATION_LEVELS[self.classification]

    def column(self, name: str) -> Optional[ColumnSpec]:
        return next((c for c in self.columns if c.name == name), None)


class Catalog:
    def __init__(self, tables: Tuple[TableSpec, ...]) -> None:
        self._tables: Dict[str, TableSpec] = {t.name: t for t in tables}

    @property
    def tables(self) -> Tuple[TableSpec, ...]:
        return tuple(self._tables.values())

    def lookup(self, name: str) -> Optional[TableSpec]:
        return self._tables.get(name)

    def resource_for(self, table: str, tenant_id: str) -> Resource:
        """Build the resource attributes for a request.

        Unknown tables still yield a (bare) resource so they flow through the PDP and are audited
        like any other request; they are denied because no allow policy can match them. (The
        denial reason shown here is for demonstration - a production API should return a generic
        "access denied" to callers and keep the detail in the audit log.)
        """
        spec = self.lookup(table)
        if spec is None:
            return Resource(id=table, attributes={"name": table, "tenant_id": tenant_id})
        return Resource(id=spec.name, attributes={
            "name": spec.name,
            "domain": spec.domain,
            "classification": spec.classification,
            "sensitivity_level": spec.sensitivity_level,
            "tenant_scope": spec.tenant_scope,
            "tenant_id": GLOBAL_TENANT if spec.tenant_scope == "global" else tenant_id,
            "contains_pii": spec.contains_pii,
            "partner_shareable": spec.partner_shareable,
        })


def load_catalog(path: Path) -> Catalog:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CatalogError(f"{path}: invalid JSON ({exc})") from exc
    return Catalog(tuple(_parse_table(t) for t in data.get("tables", [])))


def _identifier(value: str, what: str) -> str:
    """Identifiers are interpolated into SQL, so they must be plain names."""
    if not isinstance(value, str) or not _IDENTIFIER.match(value):
        raise CatalogError(f"invalid {what} '{value}'")
    return value


def _parse_table(spec: dict) -> TableSpec:
    name = _identifier(spec.get("name"), "table name")
    if spec.get("classification") not in CLASSIFICATION_LEVELS:
        raise CatalogError(f"{name}: classification must be one of {sorted(CLASSIFICATION_LEVELS)}")
    columns = tuple(_parse_column(name, c) for c in spec.get("columns", []))
    if not columns:
        raise CatalogError(f"{name}: at least one column is required")

    scope = spec.get("tenant_scope", "tenant")
    tenant_column = spec.get("tenant_column")
    if scope not in {"tenant", "global"}:
        raise CatalogError(f"{name}: tenant_scope must be 'tenant' or 'global'")
    if scope == "tenant" and tenant_column not in {c.name for c in columns}:
        raise CatalogError(f"{name}: tenant-scoped tables need a tenant_column that exists in 'columns'")

    return TableSpec(
        name=name,
        description=spec.get("description", ""),
        domain=spec["domain"],
        classification=spec["classification"],
        tenant_scope=scope,
        tenant_column=tenant_column if scope == "tenant" else None,
        contains_pii=bool(spec.get("contains_pii", False)),
        partner_shareable=bool(spec.get("partner_shareable", False)),
        columns=columns,
    )


def _parse_column(table: str, spec: dict) -> ColumnSpec:
    column = ColumnSpec(_identifier(spec.get("name"), f"{table} column"),
                        spec.get("tag", GENERAL_TAG), spec.get("mask"))
    if column.tag != GENERAL_TAG and column.mask not in MASKERS:
        raise CatalogError(f"{table}.{column.name}: tagged columns need a mask in {sorted(MASKERS)}")
    return column
