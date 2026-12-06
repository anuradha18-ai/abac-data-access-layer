"""Demo scenarios: realistic requests with their expected outcome.

The same list drives the CLI demo and the automated tests, so the documentation of how the
system behaves can never drift from what it actually does.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from .app import Platform
from .dal import AccessResult
from .environment import TIME_PRESETS


@dataclass(frozen=True)
class Scenario:
    id: str
    persona: str
    table: str
    expect: str  # "allow" | "deny"
    note: str  # what this scenario demonstrates
    action: str = "read"
    env: str = "office"
    time: str = "business_hours"
    tenant: Optional[str] = None
    limit: Optional[int] = 5
    #: Policies that must appear among the determining policies. An empty tuple on a deny means
    #: "denied by default because no allow policy applied".
    policies: Tuple[str, ...] = ()
    #: Exact set of masked columns expected on an allow (None = do not check).
    masked: Optional[Tuple[str, ...]] = None


SCENARIOS: Tuple[Scenario, ...] = (
    # Alice: employee without PII training
    Scenario("S01", "alice", "sales_orders", "allow", "same-tenant read; PII column masked",
             policies=("A-001",), masked=("customer_email",)),
    Scenario("S02", "alice", "customer_profiles", "allow", "department matches the confidential table's domain",
             policies=("A-001",), masked=("email", "full_name")),
    Scenario("S03", "alice", "employee_salaries", "deny", "clearance 2 is below the restricted level 3"),
    Scenario("S04", "alice", "customer_profiles", "deny", "confidential data from public Wi-Fi",
             env="cafe", policies=("D-002",)),
    Scenario("S05", "alice", "web_traffic", "allow", "export from the corporate network", action="export",
             policies=("A-007",), masked=()),
    Scenario("S06", "alice", "web_traffic", "deny", "exports are corporate-network only", action="export", env="vpn"),
    Scenario("S07", "alice", "web_traffic", "deny", "oversized export request refused", action="export",
             limit=50000, policies=("D-004",)),
    # Bob: HR manager, PII-trained, top clearance
    Scenario("S08", "bob", "employee_salaries", "allow", "matching department + clearance; sees PII and financial columns",
             policies=("A-001", "A-002", "A-003"), masked=()),
    Scenario("S09", "bob", "employee_salaries", "deny", "restricted data outside business hours",
             time="night", policies=("D-003",)),
    Scenario("S10", "bob", "employee_salaries", "deny", "restricted data at the weekend",
             time="weekend", policies=("D-003",)),
    Scenario("S11", "bob", "customer_profiles", "deny", "clearance is enough, but department is not sales"),
    Scenario("S12", "bob", "sales_orders", "allow", "PII-trained: customer emails unmasked",
             policies=("A-001", "A-002"), masked=()),
    Scenario("S13", "bob", "sales_orders", "allow", "export with PII because he is trained", action="export",
             policies=("A-007", "A-008"), masked=()),
    Scenario("S14", "bob", "sales_orders", "deny", "no policy allows writes (default deny)", action="write"),
    # Priya: external partner
    Scenario("S15", "priya", "sales_orders", "allow", "partner reads Acme's shareable data, EMEA rows only, PII masked",
             env="vpn", tenant="acme", policies=("A-004",), masked=("customer_email",)),
    Scenario("S16", "priya", "customer_profiles", "deny", "table is not partner-shareable",
             env="vpn", tenant="acme"),
    Scenario("S17", "priya", "sales_orders", "deny", "Globex has no agreement with Northwind",
             env="vpn", tenant="globex"),
    Scenario("S18", "priya", "sales_orders", "deny", "partners need a trusted network and MFA",
             env="cafe", tenant="acme"),
    Scenario("S19", "priya", "sales_orders", "deny", "partners cannot export", action="export",
             env="vpn", tenant="acme"),
    # Carlos: contractor
    Scenario("S20", "carlos", "web_traffic", "allow", "contractor reads own-department data",
             env="vpn", policies=("A-005",), masked=()),
    Scenario("S21", "carlos", "sales_orders", "deny", "outside his department", env="vpn"),
    Scenario("S22", "carlos", "web_traffic", "deny", "contractors need trusted network and device", env="cafe"),
    Scenario("S23", "carlos", "public_benchmarks", "allow", "public data stays reachable from anywhere",
             env="cafe", policies=("A-006",), masked=()),
    # Eve: another tenant
    Scenario("S24", "eve", "sales_orders", "allow", "sees only Globex rows", policies=("A-001",), masked=()),
    Scenario("S25", "eve", "sales_orders", "deny", "cross-tenant request for Acme data", tenant="acme"),
    # Mallory: suspended account
    Scenario("S26", "mallory", "public_benchmarks", "deny", "suspended accounts are denied even public data",
             policies=("D-001",)),
)


@dataclass
class Outcome:
    scenario: Scenario
    result: AccessResult
    problems: List[str]

    @property
    def passed(self) -> bool:
        return not self.problems


def run_scenario(platform: Platform, scenario: Scenario) -> Outcome:
    result = platform.dal.fetch(
        platform.personas[scenario.persona], scenario.table,
        platform.environment(scenario.env, TIME_PRESETS[scenario.time]),
        action=scenario.action, tenant_id=scenario.tenant, limit=scenario.limit,
    )
    return Outcome(scenario, result, _verify(scenario, result))


def run_scenarios(platform: Platform) -> List[Outcome]:
    return [run_scenario(platform, s) for s in SCENARIOS]


def _verify(scenario: Scenario, result: AccessResult) -> List[str]:
    problems: List[str] = []
    decision = result.decision
    if decision.effect.value != scenario.expect:
        problems.append(f"expected {scenario.expect}, got {decision.effect.value}")
    missing = set(scenario.policies) - set(decision.determining_policies)
    if missing:
        problems.append(f"expected policies {sorted(missing)} to be determining, got {list(decision.determining_policies)}")
    if scenario.expect == "deny" and not scenario.policies and decision.determining_policies:
        problems.append(f"expected default deny, but {list(decision.determining_policies)} decided")
    if scenario.expect == "allow":
        if not result.served:
            problems.append(f"allowed but not served: {result.message}")
        elif scenario.masked is not None and tuple(result.masked_columns) != tuple(sorted(scenario.masked)):
            problems.append(f"expected masked {sorted(scenario.masked)}, got {result.masked_columns}")
    return problems
