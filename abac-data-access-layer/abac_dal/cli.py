"""Command-line interface.

    python -m abac_dal demo                      # run every scenario and verify the outcome
    python -m abac_dal query --user alice --table sales_orders
    python -m abac_dal matrix --env cafe         # who can reach what, from where
    python -m abac_dal audit --effect deny       # inspect the audit trail
    python -m abac_dal serve                     # web dashboard
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, List, Optional, Sequence

from . import __version__
from .app import DEFAULT_AUDIT_PATH, Platform, build_platform
from .audit import read_audit_file
from .dal import AccessResult, QueryFilter
from .environment import PRESETS, TIME_PRESETS
from .errors import AbacError
from .render import Style, table
from .scenarios import SCENARIOS, Outcome, run_scenario

_FILTER = re.compile(r"^\s*(\w+)\s*(>=|<=|!=|=|>|<|\s+in\s+)\s*(.+?)\s*$", re.IGNORECASE)
_FILTER_OPS = {">=": "gte", "<=": "lte", "!=": "ne", "=": "eq", ">": "gt", "<": "lt", "in": "in"}


def parse_filter(text: str) -> QueryFilter:
    """Parse ``region=EMEA``, ``amount>=100`` or ``region in EMEA,APAC``."""
    match = _FILTER.match(text)
    if not match:
        raise argparse.ArgumentTypeError(f"cannot parse filter '{text}' (try region=EMEA or amount>=100)")
    column, symbol, raw = match.groups()
    op = _FILTER_OPS[symbol.strip().lower()]
    value: Any = [_coerce(v) for v in raw.split(",")] if op == "in" else _coerce(raw)
    return QueryFilter(column, op, value)


def _coerce(raw: str) -> Any:
    for cast in (int, float):
        try:
            return cast(raw)
        except ValueError:
            continue
    return raw.strip()


# --------------------------------------------------------------------------- output helpers

def _verdict(result: AccessResult, style: Style) -> str:
    decision = result.decision
    by = ", ".join(decision.determining_policies)
    if decision.allowed and result.served:
        return style(f"ALLOW by {by}", "green")
    if decision.allowed:
        return style(f"ALLOW by {by}, but REJECTED: {result.message}", "yellow")
    return style(f"DENY by {by}", "red") if by else style("DENY (no allow policy applied)", "red")


def _print_trace(result: AccessResult, style: Style, indent: str = "       ") -> None:
    print(f"{indent}policy trace ({result.decision.duration_ms:.2f} ms):")
    for entry in result.decision.trace:
        colour = {"applicable": "green" if entry.effect == "allow" else "red",
                  "indeterminate": "yellow"}.get(entry.outcome, "dim")
        print(f"{indent}  {style(f'{entry.policy_id} {entry.outcome:<14}', colour)} {'; '.join(entry.why)}")


def _print_rows(result: AccessResult, limit: int, style: Style, indent: str = "       ") -> None:
    if not result.rows or limit <= 0:
        return
    headers = [f"{c}*" if c in result.masked_columns else c for c in result.columns]
    shown = [[row[c] for c in result.columns] for row in result.rows[:limit]]
    for line in table(headers, shown, max_width=26).splitlines():
        print(indent + style(line, "dim"))


def _print_outcome(outcome: Outcome, style: Style, rows: int, explain: bool) -> None:
    s, r = outcome.scenario, outcome.result
    mark = style("PASS", "green") if outcome.passed else style("FAIL", "red")
    print(f"[{mark}] {s.id}  {s.persona} {s.action}s {s.table} "
          f"[{s.env}, {s.time}{', tenant=' + s.tenant if s.tenant else ''}] -> {_verdict(r, style)}")
    print(f"       {style(s.note, 'dim')}")
    if r.served:
        masked = f"; masked: {', '.join(r.masked_columns)}" if r.masked_columns else ""
        filters = r.decision.obligations.row_filters
        extra = f"; row filter: {', '.join(f.describe() for f in filters)}" if filters else ""
        print(f"       served {len(r.rows)} row(s){masked}{extra}")
        _print_rows(r, rows, style)
    for problem in outcome.problems:
        print(f"       {style('!! ' + problem, 'red')}")
    if explain:
        _print_trace(r, style)


# --------------------------------------------------------------------------- commands

def cmd_demo(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    print(style(f"ABAC data access layer v{__version__} - {len(platform.policy_set)} policies "
                f"(version {platform.policy_set.version}), {len(SCENARIOS)} scenarios\n", "bold"))
    outcomes: List[Outcome] = []
    current = None
    for scenario in SCENARIOS:
        if scenario.persona != current:
            current = scenario.persona
            print(style(f"== {current}: {platform.persona_titles[current]}", "cyan"))
        outcome = run_scenario(platform, scenario)
        outcomes.append(outcome)
        _print_outcome(outcome, style, args.rows, args.explain)
    passed = sum(o.passed for o in outcomes)
    colour = "green" if passed == len(outcomes) else "red"
    print("\n" + style(f"{passed}/{len(outcomes)} scenarios behaved as expected.", colour))
    counts = platform.audit.counts()
    where = f" -> {platform.audit.path}" if platform.audit.path else ""
    print(f"Audit: {counts.get('allow', 0)} allow / {counts.get('deny', 0)} deny decisions, "
          f"{counts.get('executed', 0)} served, {counts.get('denied', 0)} blocked{where}")
    return 0 if passed == len(outcomes) else 1


def cmd_query(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    subject = platform.personas[args.user]
    at = TIME_PRESETS[args.time]
    result = platform.dal.fetch(
        subject, args.table, platform.environment(args.env, at), action=args.action,
        columns=args.columns.split(",") if args.columns else None, filters=args.where,
        limit=args.limit, tenant_id=args.tenant,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, default=str))
        return 0 if result.served else 2
    print(f"{args.user} {args.action}s {args.table} [{args.env}, {args.time}] -> {_verdict(result, style)}")
    print(f"decision {result.decision.decision_id}: {result.decision.reason}")
    if result.served:
        obligations = result.decision.obligations
        print(f"visible column tags: {', '.join(sorted(obligations.visible_column_tags)) or '-'}"
              f" | masked: {', '.join(result.masked_columns) or '-'}"
              f" | row filters: {', '.join(f.describe() for f in obligations.row_filters) or '-'}"
              f" | limit: {result.limit_applied}{' (truncated)' if result.truncated else ''}")
        _print_rows(result, len(result.rows), style, indent="")
    elif result.decision.allowed:
        print(result.message)
    if args.explain:
        _print_trace(result, style, indent="")
    return 0 if result.served else 2


def cmd_matrix(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    environment = platform.environment(args.env, TIME_PRESETS[args.time])
    grid = platform.access_matrix(args.action, environment)
    tables = [t.name for t in platform.catalog.tables]

    def label(result: AccessResult) -> str:
        return "deny" if not result.served else ("ALLOW*" if result.masked_columns else "ALLOW")

    text = table(["persona"] + tables, [[p] + [label(grid[p][t]) for t in tables] for p in grid])
    if style.enabled:
        text = re.sub(r"\bALLOW\b", style("ALLOW", "green"), text)
        text = re.sub(r"\bdeny\b", style("deny", "red"), text)
    print(f"action={args.action}  environment={args.env} ({PRESETS[args.env].description})  time={args.time}")
    print(text)
    print("\nALLOW* = allowed with at least one column masked. Partners are probed against the tenant they partner with.")
    return 0


def cmd_audit(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    path = Path(args.log or platform.audit.path or DEFAULT_AUDIT_PATH)
    events = list(read_audit_file(path, subject=args.user, effect=args.effect, event_type=args.event,
                                  decision_id=args.decision_id, resource=args.resource))
    if not events:
        print(f"No matching audit events in {path}. Run 'python -m abac_dal demo' to generate some.")
        return 0
    events = events[-args.tail:] if not args.decision_id else events
    if args.json or args.decision_id:
        for event in events:
            print(json.dumps(event, indent=2 if args.decision_id else None))
        return 0
    for e in events:
        verdict = e.get("effect") or e.get("status")
        colour = {"allow": "green", "executed": "green", "deny": "red", "denied": "red"}.get(verdict, "yellow")
        target = e["resource"]["name"] if isinstance(e["resource"], dict) else e["resource"]
        detail = e.get("reason") if e["event"] == "decision" else \
            f"rows={e['rows_returned']} masked={','.join(e['columns_masked']) or '-'}"
        print(f"{e['logged_at'][11:23]}  {e['event']:<11} {e['decision_id']}  {e['subject']:<8} "
              f"{e['action']:<6} {target:<18} {style(f'{verdict:<8}', colour)} {detail}")
    print(style(f"\n{len(events)} event(s) from {path}", "dim"))
    return 0


def cmd_policies(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    for policy in platform.policy_set.policies:
        colour = "green" if policy.effect.value == "allow" else "red"
        print(f"{style(policy.id, colour)}  {policy.effect.value:<5} [{', '.join(sorted(policy.actions))}]  {policy.description}")
    print(style(f"\n{len(platform.policy_set)} policies, version {platform.policy_set.version}", "dim"))
    return 0


def cmd_personas(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    for persona, subject in platform.personas.items():
        print(style(f"{persona}: {platform.persona_titles[persona]}", "cyan"))
        print("   " + ", ".join(f"{k}={v}" for k, v in subject.attributes.items()))
    print("\nEnvironments:")
    for name, preset in PRESETS.items():
        print(f"   {name:<7} {preset.description} ({preset.ip_address})")
    return 0


def cmd_serve(platform: Platform, args: argparse.Namespace, style: Style) -> int:
    from .dashboard import make_server

    server = make_server(platform, args.host, args.port)
    host, port = server.server_address[:2]
    print(f"Dashboard running at http://{host}:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
    return 0


# --------------------------------------------------------------------------- argument parsing

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="abac_dal", description="Attribute-based access control for an analytics data layer.")
    parser.add_argument("--config-dir", type=Path, help="directory with policies.json, catalog.json, personas.json")
    parser.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_PATH, help="audit log file (JSON Lines)")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run all scenarios and verify the outcomes")
    demo.add_argument("--rows", type=int, default=2, help="sample rows to show for served requests (default 2)")
    demo.add_argument("--explain", action="store_true", help="show the per-policy evaluation trace")
    demo.add_argument("--reset-log", action="store_true", help="start with an empty audit log")

    query = sub.add_parser("query", help="request data as a persona")
    query.add_argument("--user", required=True, help="persona id (see the personas command)")
    query.add_argument("--table", required=True)
    query.add_argument("--action", default="read", help="read, export, ... (default read)")
    query.add_argument("--env", default="office", choices=sorted(PRESETS))
    query.add_argument("--time", default="business_hours", choices=sorted(TIME_PRESETS))
    query.add_argument("--tenant", help="tenant whose data is requested (default: the user's own)")
    query.add_argument("--columns", help="comma-separated column list")
    query.add_argument("--where", action="append", default=[], type=parse_filter, metavar="FILTER",
                       help="filter such as region=EMEA, amount>=100, region in EMEA,APAC (repeatable)")
    query.add_argument("--limit", type=int)
    query.add_argument("--explain", action="store_true", help="show the per-policy evaluation trace")
    query.add_argument("--json", action="store_true", help="print the full result as JSON")

    matrix = sub.add_parser("matrix", help="persona x table access matrix")
    matrix.add_argument("--action", default="read")
    matrix.add_argument("--env", default="office", choices=sorted(PRESETS))
    matrix.add_argument("--time", default="business_hours", choices=sorted(TIME_PRESETS))

    audit = sub.add_parser("audit", help="inspect the audit log")
    audit.add_argument("--log", type=Path, help="audit file to read (default: the configured log)")
    audit.add_argument("--tail", type=int, default=20)
    audit.add_argument("--user")
    audit.add_argument("--effect", choices=["allow", "deny", "executed", "denied", "rejected"])
    audit.add_argument("--event", choices=["decision", "enforcement"])
    audit.add_argument("--resource")
    audit.add_argument("--decision-id", help="print the full decision and enforcement records for one decision")
    audit.add_argument("--json", action="store_true", help="raw JSON lines")

    sub.add_parser("policies", help="list loaded policies")
    sub.add_parser("personas", help="list personas and environments")

    serve = sub.add_parser("serve", help="start the web dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    return parser


COMMANDS = {"demo": cmd_demo, "query": cmd_query, "matrix": cmd_matrix, "audit": cmd_audit,
            "policies": cmd_policies, "personas": cmd_personas, "serve": cmd_serve}


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    style = Style.auto(args.no_color)

    if args.command == "demo" and args.reset_log and args.audit_log.exists():
        args.audit_log.unlink()
    try:
        platform = build_platform(args.config_dir, args.audit_log)
    except (AbacError, OSError, json.JSONDecodeError) as exc:
        print(f"error: could not start: {exc}", file=sys.stderr)
        return 1
    try:
        if args.command == "query" and args.user not in platform.personas:
            print(f"error: unknown user '{args.user}' (known: {', '.join(platform.personas)})", file=sys.stderr)
            return 1
        return COMMANDS[args.command](platform, args, style)
    finally:
        platform.close()


if __name__ == "__main__":
    sys.exit(main())
