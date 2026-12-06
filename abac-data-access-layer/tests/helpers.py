"""Shared test fixtures."""

import tempfile
import unittest
from pathlib import Path

from abac_dal.app import Platform, build_platform
from abac_dal.environment import build_environment
from abac_dal.models import AccessRequest, Action, Environment, Resource, Subject


class PlatformTestCase(unittest.TestCase):
    """Builds a fresh platform (in-memory DB, temp audit file) for every test."""

    platform: Platform

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.audit_path = Path(self._tmp.name) / "audit.jsonl"
        self.platform = build_platform(audit_path=self.audit_path)
        self.addCleanup(self.platform.close)

    def fetch(self, persona, table, env="office", **kwargs):
        return self.platform.dal.fetch(self.platform.personas[persona], table, self.platform.environment(env), **kwargs)


def request(subject=None, resource=None, action="read", environment=None, requested_rows=None) -> AccessRequest:
    """Build a request from plain attribute dicts."""
    return AccessRequest(
        Subject("s1", subject or {}),
        Action.create(action, requested_rows),
        Resource("r1", resource or {}),
        environment or Environment("env", {}),
    )


def office_env() -> Environment:
    return build_environment("10.0.0.5", device_managed=True, mfa_verified=True)
