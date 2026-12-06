"""Web dashboard: a dependency-free HTTP server exposing the data layer to a single-page UI.

Endpoints
    GET  /                 the UI
    GET  /api/meta         personas, tables, environments and policies
    POST /api/access       request data as a persona; returns the decision, trace and rows
    GET  /api/matrix       persona x table access matrix for an environment
    GET  /api/audit        recent audit events plus counters

The server binds to localhost by default and is meant for demonstration, not production use.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from .app import Platform
from .environment import PRESETS, TIME_PRESETS

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 64 * 1024
ACTIONS = ("read", "export", "write")


class BadRequest(Exception):
    """Client error: reported as HTTP 400 with a JSON message."""


def make_server(platform: Platform, host: str = "127.0.0.1", port: int = 8080) -> HTTPServer:
    handler = type("BoundHandler", (_Handler,), {"platform": platform})
    return HTTPServer((host, port), handler)


class _Handler(BaseHTTPRequestHandler):
    platform: Platform  # bound by make_server

    # ------------------------------------------------------------------ routing

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        routes = {"/api/meta": self._meta, "/api/matrix": self._matrix, "/api/audit": self._audit}
        if url.path == "/":
            self._send_html()
        elif url.path in routes:
            self._guarded(lambda: routes[url.path](query))
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path == "/api/access":
            self._guarded(lambda: self._access(self._read_json()))
        else:
            self._send_json({"error": "not found"}, 404)

    def _guarded(self, handler) -> None:
        try:
            self._send_json(handler())
        except BadRequest as exc:
            self._send_json({"error": str(exc)}, 400)

    # ------------------------------------------------------------------ endpoints

    def _meta(self, _query: Dict[str, str]) -> Dict[str, Any]:
        p = self.platform
        return {
            "personas": [{"id": pid, "title": p.persona_titles[pid], "attributes": dict(s.attributes)}
                         for pid, s in p.personas.items()],
            "tables": [{"name": t.name, "classification": t.classification, "domain": t.domain,
                        "columns": [{"name": c.name, "tag": c.tag} for c in t.columns]} for t in p.catalog.tables],
            "environments": [{"id": k, "description": v.description, "ip_address": v.ip_address,
                              "device_managed": v.device_managed, "mfa_verified": v.mfa_verified}
                             for k, v in PRESETS.items()],
            "times": list(TIME_PRESETS),
            "actions": list(ACTIONS),
            "policies": [{"id": pol.id, "effect": pol.effect.value, "description": pol.description,
                          "actions": sorted(pol.actions)} for pol in p.policy_set.policies],
            "policy_version": p.policy_set.version,
        }

    def _access(self, body: Dict[str, Any]) -> Dict[str, Any]:
        p = self.platform
        persona = self._choice(body.get("persona"), p.personas, "persona")
        env = self._choice(body.get("env", "office"), PRESETS, "env")
        at = self._choice(body.get("time", "business_hours"), TIME_PRESETS, "time")
        limit = body.get("limit")
        if limit in ("", None):
            limit = None
        elif not isinstance(limit, int) or isinstance(limit, bool):
            raise BadRequest("limit must be an integer")
        columns = body.get("columns") or None
        if columns is not None and not (isinstance(columns, list) and all(isinstance(c, str) for c in columns)):
            raise BadRequest("columns must be a list of strings")
        action = body.get("action", "read")
        if not isinstance(action, str):
            raise BadRequest("action must be a string")

        result = p.dal.fetch(
            p.personas[persona], str(body.get("table", "")), p.environment(env, TIME_PRESETS[at]),
            action=action, columns=columns, limit=limit, tenant_id=body.get("tenant") or None,
        )
        return result.to_dict()

    def _matrix(self, query: Dict[str, str]) -> Dict[str, Any]:
        p = self.platform
        env = self._choice(query.get("env", "office"), PRESETS, "env")
        at = self._choice(query.get("time", "business_hours"), TIME_PRESETS, "time")
        action = query.get("action", "read")
        grid = p.access_matrix(action, p.environment(env, TIME_PRESETS[at]))
        return {
            "action": action, "env": env, "time": at,
            "tables": [t.name for t in p.catalog.tables],
            "rows": [{"persona": persona, "cells": {
                table: {"status": "deny" if not r.served else ("masked" if r.masked_columns else "allow"),
                        "policies": list(r.decision.determining_policies), "decision_id": r.decision.decision_id}
                for table, r in cells.items()}} for persona, cells in grid.items()],
        }

    def _audit(self, query: Dict[str, str]) -> Dict[str, Any]:
        try:
            limit = max(1, min(int(query.get("limit", 30)), 200))
        except ValueError:
            raise BadRequest("limit must be an integer") from None
        filters = {"effect": query.get("effect") or None, "subject": query.get("user") or None,
                   "event_type": query.get("event") or None}
        return {"events": self.platform.audit.recent(limit, **filters), "counts": self.platform.audit.counts()}

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _choice(value: Any, allowed: Any, name: str) -> str:
        if not isinstance(value, str) or value not in allowed:
            raise BadRequest(f"unknown {name} '{value}'")
        return value

    def _read_json(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            raise BadRequest("invalid Content-Length") from None
        if length > MAX_BODY_BYTES:
            raise BadRequest("request body too large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            raise BadRequest("body must be valid JSON") from None
        if not isinstance(body, dict):
            raise BadRequest("body must be a JSON object")
        return body

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        self._send(status, json.dumps(payload, default=str).encode(), "application/json")

    def _send_html(self) -> None:
        self._send(200, (STATIC_DIR / "index.html").read_bytes(), "text/html; charset=utf-8")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # keep the terminal quiet; auditing is separate
        return
