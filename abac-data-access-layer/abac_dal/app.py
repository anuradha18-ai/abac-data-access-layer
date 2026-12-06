"""Composition root: wires configuration, PDP, audit log and data layer together."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from .audit import AuditLogger
from .catalog import Catalog, load_catalog
from .dal import AccessResult, SecureDataAccessLayer
from .environment import environment_from_preset
from .models import Environment, Subject
from .pdp import PolicyDecisionPoint
from .policy import PolicySet, load_policy_set
from .seed import create_database

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "config"
DEFAULT_AUDIT_PATH = PROJECT_ROOT / "logs" / "audit.jsonl"


@dataclass
class Platform:
    catalog: Catalog
    personas: Dict[str, Subject]
    persona_titles: Dict[str, str]
    policy_set: PolicySet
    pdp: PolicyDecisionPoint
    dal: SecureDataAccessLayer
    audit: AuditLogger
    connection: sqlite3.Connection

    def environment(self, preset: str = "office", at: Optional[datetime] = None) -> Environment:
        return environment_from_preset(preset, at)

    def data_tenant(self, subject: Subject) -> str:
        """The tenant whose data a persona normally works with (partners work on their partner's)."""
        partner_of = subject.attributes.get("partner_of")
        return partner_of[0] if partner_of else subject.attributes.get("tenant_id", "")

    def access_matrix(self, action: str, environment: Environment) -> Dict[str, Dict[str, AccessResult]]:
        """Probe every persona x table pair (one row each) - used by the CLI and the dashboard.

        These are real evaluations, so each probe is audited like any other request.
        """
        return {
            persona: {
                spec.name: self.dal.fetch(subject, spec.name, environment, action=action, limit=1,
                                          tenant_id=self.data_tenant(subject))
                for spec in self.catalog.tables
            }
            for persona, subject in self.personas.items()
        }

    def close(self) -> None:
        self.audit.close()
        self.connection.close()


def load_personas(path: Path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))["personas"]
    subjects = {p["id"]: Subject(id=p["id"], attributes=p["attributes"]) for p in data}
    return subjects, {p["id"]: p["title"] for p in data}


def build_platform(config_dir: Optional[Path] = None, audit_path: Optional[Path] = DEFAULT_AUDIT_PATH) -> Platform:
    """Create a ready-to-use platform. Pass ``audit_path=None`` to keep the audit log in memory only."""
    config_dir = Path(config_dir or DEFAULT_CONFIG_DIR)
    audit = AuditLogger(audit_path)
    policy_set = load_policy_set(config_dir / "policies.json")
    catalog = load_catalog(config_dir / "catalog.json")
    personas, titles = load_personas(config_dir / "personas.json")
    pdp = PolicyDecisionPoint(policy_set, audit)
    connection = create_database()
    return Platform(catalog, personas, titles, policy_set, pdp,
                    SecureDataAccessLayer(connection, catalog, pdp, audit), audit, connection)
