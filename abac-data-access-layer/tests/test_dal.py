from abac_dal.dal import QueryFilter, SecureDataAccessLayer
from abac_dal.pdp import PolicyDecisionPoint
from abac_dal.policy import parse_policy_set

from tests.helpers import PlatformTestCase


class TenantIsolationTests(PlatformTestCase):
    def test_employee_sees_only_own_tenant_rows(self):
        result = self.fetch("eve", "sales_orders", limit=500)
        self.assertTrue(result.served)
        self.assertEqual({r["tenant_id"] for r in result.rows}, {"globex"})

    def test_cross_tenant_request_is_denied(self):
        result = self.fetch("eve", "sales_orders", tenant_id="acme")
        self.assertEqual(result.status, "denied")
        self.assertEqual(result.rows, [])

    def test_tenant_isolation_holds_even_if_policies_are_wrong(self):
        """Defence in depth: an allow-everything policy still cannot mix tenants' rows."""
        permissive = parse_policy_set({"policies": [{
            "id": "OOPS", "effect": "allow",
            "condition": {"attr": "subject.user_type", "op": "eq", "value": "employee"},
            "obligations": {"visible_column_tags": ["general", "pii"]}}]})
        dal = SecureDataAccessLayer(self.platform.connection, self.platform.catalog,
                                    PolicyDecisionPoint(permissive, self.platform.audit), self.platform.audit)
        result = dal.fetch(self.platform.personas["eve"], "sales_orders", self.platform.environment("office"),
                           tenant_id="acme", limit=500)
        self.assertTrue(result.served)
        self.assertEqual({r["tenant_id"] for r in result.rows}, {"acme"})

    def test_global_tables_ignore_requested_tenant(self):
        result = self.fetch("eve", "public_benchmarks", tenant_id="acme")
        self.assertTrue(result.served)
        self.assertEqual(len(result.rows), 4)


class RowAndColumnControlTests(PlatformTestCase):
    def test_partner_row_filter_and_masking(self):
        result = self.fetch("priya", "sales_orders", "vpn", tenant_id="acme", limit=500)
        self.assertTrue(result.served)
        self.assertEqual({r["region"] for r in result.rows}, {"EMEA"})
        self.assertEqual({r["tenant_id"] for r in result.rows}, {"acme"})
        self.assertEqual(result.masked_columns, ["customer_email"])
        self.assertTrue(all("***" in r["customer_email"] for r in result.rows))

    def test_pii_visible_for_trained_employee_masked_for_untrained(self):
        trained = self.fetch("bob", "sales_orders", limit=1)
        untrained = self.fetch("alice", "sales_orders", limit=1)
        self.assertNotIn("***", trained.rows[0]["customer_email"])
        self.assertIn("***", untrained.rows[0]["customer_email"])

    def test_financial_columns_need_financial_grant(self):
        bob = self.fetch("bob", "employee_salaries", limit=1)
        self.assertIsInstance(bob.rows[0]["salary"], int)
        self.assertEqual(bob.masked_columns, [])

    def test_row_cap_clamps_requested_limit_and_flags_truncation(self):
        result = self.fetch("carlos", "web_traffic", "vpn", limit=10000)  # contractor cap is 200 rows
        self.assertEqual(result.limit_applied, 200)
        self.assertEqual(len(result.rows), 200)
        self.assertTrue(result.truncated)

    def test_default_limit_applies_when_none_requested(self):
        result = self.fetch("alice", "web_traffic", limit=None)
        self.assertEqual((len(result.rows), result.limit_applied, result.truncated), (100, 100, True))

    def test_column_projection(self):
        result = self.fetch("alice", "sales_orders", columns=["order_id", "amount", "order_id"], limit=2)
        self.assertEqual(result.columns, ["order_id", "amount"])
        self.assertEqual(set(result.rows[0]), {"order_id", "amount"})

    def test_user_filters_apply(self):
        result = self.fetch("alice", "sales_orders", filters=[QueryFilter("region", "in", ["APAC"]),
                                                              QueryFilter("amount", "gte", 500)], limit=500)
        self.assertTrue(result.rows)
        self.assertTrue(all(r["region"] == "APAC" and r["amount"] >= 500 for r in result.rows))


class RejectionTests(PlatformTestCase):
    def test_filtering_on_a_masked_column_is_rejected(self):
        result = self.fetch("alice", "sales_orders", filters=[QueryFilter("customer_email", "eq", "x@y.z")])
        self.assertEqual(result.status, "rejected")
        self.assertIn("masked", result.message)
        self.assertEqual(result.rows, [])

    def test_unknown_column_rejected_after_authorisation(self):
        result = self.fetch("alice", "sales_orders", columns=["nope"])
        self.assertEqual(result.status, "rejected")

    def test_schema_errors_do_not_leak_to_unauthorised_callers(self):
        result = self.fetch("alice", "employee_salaries", columns=["nope"])
        self.assertEqual(result.status, "denied")
        self.assertNotIn("nope", result.message)

    def test_invalid_limits_rejected(self):
        for bad in (0, -5, "10", True):
            with self.subTest(limit=bad):
                self.assertEqual(self.fetch("alice", "sales_orders", limit=bad).status, "rejected")

    def test_unknown_table_is_denied_and_audited(self):
        result = self.fetch("alice", "pg_catalog")
        self.assertFalse(result.decision.allowed)
        self.assertEqual(result.status, "denied")
        self.assertEqual(self.platform.audit.recent(1, event_type="decision")[0]["resource"]["name"], "pg_catalog")


class InjectionTests(PlatformTestCase):
    def test_filter_values_are_parameterised(self):
        payload = "x'; DROP TABLE sales_orders; --"
        result = self.fetch("alice", "sales_orders", filters=[QueryFilter("region", "eq", payload)])
        self.assertTrue(result.served)
        self.assertEqual(result.rows, [])
        self.assertEqual(self.platform.connection.execute("SELECT COUNT(*) FROM sales_orders").fetchone()[0], 120)

    def test_injected_identifiers_are_rejected(self):
        for kwargs in ({"columns": ['order_id" FROM sales_orders; --']},
                       {"filters": [QueryFilter('region" OR 1=1 --', "eq", "x")]}):
            with self.subTest(**kwargs):
                self.assertEqual(self.fetch("alice", "sales_orders", **kwargs).status, "rejected")

    def test_unsupported_operator_rejected(self):
        result = self.fetch("alice", "sales_orders", filters=[QueryFilter("region", "like", "%")])
        self.assertEqual(result.status, "rejected")

    def test_empty_in_list_matches_nothing(self):
        result = self.fetch("alice", "sales_orders", filters=[QueryFilter("region", "in", [])])
        self.assertTrue(result.served)
        self.assertEqual(result.rows, [])


class ActionTests(PlatformTestCase):
    def test_exports_use_larger_default_limit(self):
        result = self.fetch("alice", "web_traffic", action="export", limit=None)
        self.assertTrue(result.served)
        self.assertEqual(result.limit_applied, 1000)
        self.assertEqual(len(result.rows), 360)  # all of acme's web_traffic: 30 days x 3 regions x 4 channels

    def test_writes_are_never_allowed(self):
        for persona in self.platform.personas:
            with self.subTest(persona=persona):
                self.assertEqual(self.fetch(persona, "sales_orders", action="write").status, "denied")

    def test_failed_authorisation_returns_no_data_and_no_sql_runs(self):
        before = self.platform.connection.total_changes
        result = self.fetch("mallory", "sales_orders")
        self.assertEqual((result.status, result.rows, result.columns), ("denied", [], []))
        self.assertEqual(self.platform.connection.total_changes, before)
