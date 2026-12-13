[README.md](https://github.com/user-attachments/files/36272918/README.md)
# ABAC Data Access Layer

A secure data access layer for a multi-tenant analytics platform. Every request is authorised by
**attributes** of the user, the data, the action and the environment - there are no hard-coded
roles anywhere in the code or the policies.

* Python 3.9+, **standard library only** (no `pip install` needed)
* 12 JSON policies, a policy decision point (PDP), a policy enforcement point over SQLite
* JSON-Lines audit trail with a per-policy evaluation trace
* CLI demo (26 scenarios, 6 personas) **and** a web dashboard
* 89 automated tests

## Quick start

```bash
unzip abac-data-access-layer.zip && cd abac-data-access-layer

python3 -m abac_dal demo                 # run all scenarios and verify each outcome
python3 -m abac_dal serve                # dashboard at http://127.0.0.1:8080
python3 -m unittest discover -s tests   # run the test suite
```

More CLI commands (add `--no-color` before the command if your terminal does not render colours):

```bash
python3 -m abac_dal personas                                   # attributes of each persona and environment
python3 -m abac_dal policies                                   # list loaded policies
python3 -m abac_dal query --user alice --table sales_orders --explain
python3 -m abac_dal query --user priya --table sales_orders --env vpn --tenant acme --where "amount>=100"
python3 -m abac_dal query --user bob --table employee_salaries --time night --explain   # D-003 denies
python3 -m abac_dal matrix --env cafe                          # who can reach what, from public Wi-Fi
python3 -m abac_dal audit --effect deny --tail 10              # inspect the audit log
python3 -m abac_dal audit --decision-id <id>                   # full decision + enforcement record
```

Environments: `office`, `vpn`, `cafe`. Times (UTC): `business_hours`, `night`, `weekend`.
The demo uses a fixed point in time so results are reproducible on any day.

## Architecture

```
 caller ──▶ SecureDataAccessLayer (PEP) ──▶ PolicyDecisionPoint (PDP) ──▶ policies.json
                │   ▲                              │
                │   └──── Decision + obligations ──┘
                ▼
        parameterised SQL (tenant isolation + row filters + row cap)
        column masking
                │
                ▼                                    AuditLogger ──▶ logs/audit.jsonl
           SQLite (seeded)                     (decision + enforcement events)
```

| Module | Responsibility |
|---|---|
| `models.py` | Subject / Resource / Action / Environment entities, request, decision, obligations |
| `conditions.py` | Condition language and three-valued evaluation |
| `policy.py` | Policy parsing, validation, `extends`, action index |
| `pdp.py` | Policy decision point |
| `dal.py` | Enforcement point: SQL generation, masking, limits |
| `catalog.py`, `masking.py` | Data classification and column masking strategies |
| `audit.py` | JSONL audit writer and reader |
| `environment.py` | Network-zone derivation, time context, environment presets |
| `scenarios.py` | Demo scenarios with expected outcomes (also used by the tests) |
| `cli.py`, `dashboard.py` | CLI and web dashboard |

## The ABAC model

| Category | Attributes used |
|---|---|
| **Subject** | `tenant_id`, `department`, `user_type`, `clearance_level`, `account_status`, `pii_training`, `partner_of`, `regions`, `dsa_expiry`, `contract_end_date` |
| **Resource** | `name`, `domain`, `classification`, `sensitivity_level` (0-3), `tenant_id`, `tenant_scope`, `contains_pii`, `partner_shareable` |
| **Action** | `name`, `is_bulk`, `requested_rows` |
| **Environment** | `date`, `hour`, `weekday`, `ip_address`, `network_zone` (corp / vpn / public / unknown), `device_managed`, `mfa_verified` |

Subject attributes live in `config/personas.json`, resource attributes are derived from
`config/catalog.json`, environment attributes are computed per request. Adding a new attribute
needs no code change - put it in a config file and reference it in a policy.

### Policies (`config/policies.json`)

A policy has an `effect` (`allow`/`deny`), optional `actions`, a `condition` tree
(`all` / `any` / `not` over attribute comparisons) and, for allow policies, `obligations`:

```json
{
  "id": "A-004",
  "effect": "allow",
  "actions": ["read"],
  "condition": {"all": [
    {"attr": "subject.user_type", "op": "eq", "value": "partner"},
    {"attr": "resource.tenant_id", "op": "in", "ref": "subject.partner_of"},
    {"attr": "subject.dsa_expiry", "op": "gte", "ref": "environment.date"}
  ]},
  "obligations": {
    "visible_column_tags": ["general"],
    "max_rows": 500,
    "row_filters": [{"column": "region", "op": "in", "ref": "subject.regions"}]
  }
}
```

* Operators: `eq ne gt gte lt lte in not_in contains between`.
* A comparison's right-hand side is a literal (`value`) or another attribute (`ref`), which is how
  "subject tenant equals resource tenant" is expressed without naming any tenant.
* `extends: "A-001"` reuses an earlier policy's condition (logical AND) so elevated grants
  (PII access, financial access) don't copy-paste conditions.

| ID | Summary |
|---|---|
| D-001 | Deny accounts that are not active |
| D-002 | Deny confidential/restricted data from networks other than corp/VPN |
| D-003 | Deny restricted data outside weekday 07:00-19:59 UTC |
| D-004 | Deny requests for more than 10,000 rows |
| A-001 | Employees read same-tenant data up to their clearance (confidential+ also needs matching department; MFA + managed device) |
| A-002 | PII-trained employees see PII columns unmasked (extends A-001) |
| A-003 | HR/finance staff with clearance 3 see financial columns (extends A-001) |
| A-004 | Partners with a valid agreement read shareable data of their partner tenant, own regions only, max 500 rows |
| A-005 | Active contractors read own-department internal data from trusted network and device |
| A-006 | Anyone active may read public reference data |
| A-007 / A-008 | Employees export non-restricted data from the corporate network; PII-trained see PII (A-008 extends A-007) |

### Decision logic

1. **Deny-overrides.** Deny policies are evaluated first; the first that applies denies immediately.
2. Otherwise all allow policies are evaluated; any that applies allows.
3. **Default deny** if nothing applies (this is why writes are denied: no policy allows them).
4. **Fail closed.** A missing or incomparable attribute is *indeterminate*: an indeterminate
   *deny* policy denies, an indeterminate *allow* policy does not apply. A subject with no
   `account_status` is therefore denied, not waved through.

### Obligations - how a decision shapes the data

When several allow policies apply, their obligations merge as follows:

* **Column visibility is additive** - the union of `visible_column_tags`. Columns carry tags
  (`general`, `pii`, `financial`); columns whose tag is not granted are **masked**, not dropped.
* **Row filters are restrictive** - all of them apply.
* **Row caps are restrictive** - the smallest `max_rows` wins.

## Security properties

| Property | How |
|---|---|
| Tenant isolation | Applied structurally by the data layer from the catalog, *in addition* to policies. A mistaken policy cannot mix tenants' rows (tested). |
| No SQL injection | Values are bound parameters; table/column names come only from the validated catalog; user-supplied identifiers are checked against it. |
| No inference via masked columns | Filtering on a masked column is rejected. |
| No schema probing | Column/operator validation runs only *after* authorisation, so unauthorised callers learn nothing from error text. |
| Least data | Per-policy row caps, default limits, truncation flag. |
| Fail closed | Missing attributes, unresolvable obligations and unknown tables all deny. |
| Audit without leaking | Logs contain metadata only - never row values (tested). |

## Audit trail

`logs/audit.jsonl`, one JSON object per line, two event types linked by `decision_id`:

* **`decision`** (from the PDP, for *every* evaluation): subject, action, resource + tenant,
  full environment, effect, human-readable reason, determining policies, merged obligations,
  **per-policy trace** (applicable / not applicable / indeterminate with the exact comparisons and
  values), `attributes_used`, policy-set version hash, evaluation time.
* **`enforcement`** (from the data layer): `executed` / `denied` / `rejected`, rows returned,
  columns returned and masked, row filters applied, limit, truncation.

Typical troubleshooting question - *"why can't Alice read employee_salaries?"*:

```bash
python3 -m abac_dal query --user alice --table employee_salaries --explain
#   A-001 not_applicable  subject.clearance_level=2 gte resource.sensitivity_level=3 -> false
```

The policy-set hash in every record shows which version of the policies made the decision.

## Personas

| Persona | Attributes in short | Highlights |
|---|---|---|
| **alice** | Acme, sales, employee, clearance 2, no PII training | Reads sales data with emails masked; blocked from salaries; exports only from the office |
| **bob** | Acme, HR, employee, clearance 3, PII-trained | Sees salaries unmasked, but only on weekdays in business hours; no access to sales-domain confidential data |
| **priya** | Northwind partner of Acme, EMEA, valid agreement | Reads Acme's shareable tables, EMEA rows only, masked PII, via VPN/MFA; no exports |
| **carlos** | Acme marketing contractor | Own-department data from trusted network and device only |
| **eve** | Globex employee | Sees only Globex rows; Acme requests denied |
| **mallory** | Suspended Acme account | Denied everything, including public data |

`python3 -m abac_dal matrix` prints the persona x table grid for any environment.

## Dashboard

`python3 -m abac_dal serve` - choose a person, table, action, place and time; see the verdict,
masked data, active obligations, and the policy trace rail showing which rules decided and why.
"Evaluate every person and table" fills the access matrix (click a cell to inspect it), and the
live audit log updates beside it; click a row for the raw JSON. It binds to `127.0.0.1`; it is a
demonstration server, not a hardened web service.

## Extending

* **New policy:** add an entry to `config/policies.json`; invalid policies fail at startup with a
  message naming the policy and field.
* **New table:** add it to `config/catalog.json` (classification, domain, tenant column, column
  tags and masks) and create it in `seed.py`.
* **New attribute:** add it to a persona or the environment builder and reference it in a policy.
* **Another database:** `SecureDataAccessLayer` only needs a DB-API connection and `?` parameters.

## Design notes and limitations

* Subject attributes are loaded from a file; production would resolve them from an identity
  provider or HR system at request time and sign/verify them.
* Environment attributes are simulated by presets. In production the network, device posture and
  MFA state must come from trusted infrastructure, not from the caller.
* Reasons and traces are returned to callers to make the demo educational. A production API
  should return a generic "access denied" and keep the detail in the audit log.
* `MASKING_SALT` in `masking.py` is a demo constant; use a secret store in production.
* The audit file is append-only by convention, not tamper-proof; ship it to write-once storage.
* Times are evaluated in UTC.
