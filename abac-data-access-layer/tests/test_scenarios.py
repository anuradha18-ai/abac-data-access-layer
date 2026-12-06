import unittest

from abac_dal.scenarios import SCENARIOS, run_scenario

from tests.helpers import PlatformTestCase


class ScenarioTests(PlatformTestCase):
    def test_every_demo_scenario_behaves_as_documented(self):
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario.id, persona=scenario.persona, table=scenario.table):
                outcome = run_scenario(self.platform, scenario)
                self.assertEqual(outcome.problems, [])

    def test_scenarios_cover_at_least_three_personas_and_both_effects(self):
        self.assertGreaterEqual(len({s.persona for s in SCENARIOS}), 3)
        self.assertEqual({s.expect for s in SCENARIOS}, {"allow", "deny"})

    def test_scenario_ids_are_unique(self):
        self.assertEqual(len({s.id for s in SCENARIOS}), len(SCENARIOS))


class AttributeDrivenBehaviourTests(PlatformTestCase):
    """The same policies give different answers purely because attributes change - no roles involved."""

    def fetch_as(self, attributes, table="sales_orders", env="office", **kwargs):
        from abac_dal.models import Subject
        subject = Subject("custom", {**self.platform.personas["alice"].attributes, **attributes})
        return self.platform.dal.fetch(subject, table, self.platform.environment(env), **kwargs)

    def test_clearance_alone_unlocks_confidential_tables(self):
        self.assertTrue(self.fetch_as({"clearance_level": 2}, "customer_profiles").served)
        self.assertFalse(self.fetch_as({"clearance_level": 1}, "customer_profiles").served)

    def test_department_alone_gates_confidential_tables(self):
        self.assertFalse(self.fetch_as({"department": "marketing"}, "customer_profiles").served)

    def test_training_flag_alone_unmasks_pii(self):
        self.assertEqual(self.fetch_as({"pii_training": True}).masked_columns, [])
        self.assertEqual(self.fetch_as({"pii_training": False}).masked_columns, ["customer_email"])

    def test_suspension_overrides_everything(self):
        self.assertEqual(self.fetch_as({"account_status": "suspended"}).decision.determining_policies, ("D-001",))

    def test_missing_account_status_fails_closed(self):
        from abac_dal.models import Subject
        attrs = {k: v for k, v in self.platform.personas["alice"].attributes.items() if k != "account_status"}
        result = self.platform.dal.fetch(Subject("x", attrs), "sales_orders", self.platform.environment("office"))
        self.assertFalse(result.decision.allowed)
        self.assertIn("fail-closed", result.decision.reason)

    def test_expired_partner_agreement_and_contract_are_denied(self):
        partner = self.platform.personas["priya"]
        from abac_dal.models import Subject
        expired = Subject("p2", {**partner.attributes, "dsa_expiry": "2026-01-01"})
        result = self.platform.dal.fetch(expired, "sales_orders", self.platform.environment("vpn"), tenant_id="acme")
        self.assertFalse(result.served)
        contractor = Subject("c2", {**self.platform.personas["carlos"].attributes, "contract_end_date": "2026-01-01"})
        self.assertFalse(self.platform.dal.fetch(contractor, "web_traffic", self.platform.environment("vpn")).served)


if __name__ == "__main__":
    unittest.main()
