import unittest

from abac_dal.audit import AuditLogger
from abac_dal.models import Effect
from abac_dal.pdp import PolicyDecisionPoint
from abac_dal.policy import PolicySet, parse_policy_set

from tests.helpers import request


def cond(attr, op, value=None, ref=None):
    spec = {"attr": attr, "op": op}
    spec["ref" if ref else "value"] = ref or value
    return spec


def pdp_for(*policies, audit=None):
    return PolicyDecisionPoint(parse_policy_set({"policies": list(policies)}), audit)


ALLOW_ALL = {"id": "ALLOW", "effect": "allow", "condition": cond("subject.ok", "eq", True)}


class DecisionTests(unittest.TestCase):
    def test_default_deny_without_matching_policy(self):
        decision = pdp_for(ALLOW_ALL).decide(request({"ok": False}))
        self.assertIs(decision.effect, Effect.DENY)
        self.assertIn("default deny", decision.reason)
        self.assertEqual(decision.determining_policies, ())

    def test_empty_policy_set_denies(self):
        self.assertFalse(PolicyDecisionPoint(PolicySet([])).decide(request({"ok": True})).allowed)

    def test_allow_when_policy_applies(self):
        decision = pdp_for(ALLOW_ALL).decide(request({"ok": True}))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.determining_policies, ("ALLOW",))

    def test_deny_overrides_allow(self):
        deny = {"id": "DENY", "effect": "deny", "condition": cond("resource.secret", "eq", True)}
        decision = pdp_for(ALLOW_ALL, deny).decide(request({"ok": True}, {"secret": True}))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.determining_policies, ("DENY",))

    def test_deny_policies_are_evaluated_first_and_short_circuit(self):
        deny = {"id": "DENY", "effect": "deny", "condition": cond("resource.secret", "eq", True)}
        decision = pdp_for(ALLOW_ALL, deny).decide(request({"ok": True}, {"secret": True}))
        self.assertEqual([t.policy_id for t in decision.trace], ["DENY"])

    def test_indeterminate_deny_policy_fails_closed(self):
        deny = {"id": "DENY", "effect": "deny", "condition": cond("environment.zone", "eq", "public")}
        decision = pdp_for(ALLOW_ALL, deny).decide(request({"ok": True}))  # environment.zone missing
        self.assertFalse(decision.allowed)
        self.assertIn("fail-closed", decision.reason)
        self.assertEqual(decision.trace[0].outcome, "indeterminate")

    def test_indeterminate_allow_policy_does_not_apply(self):
        decision = pdp_for(ALLOW_ALL).decide(request({}))  # subject.ok missing
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.trace[0].outcome, "indeterminate")

    def test_policy_actions_restrict_applicability(self):
        read_only = {**ALLOW_ALL, "actions": ["read"]}
        pdp = pdp_for(read_only)
        self.assertTrue(pdp.decide(request({"ok": True}, action="read")).allowed)
        self.assertFalse(pdp.decide(request({"ok": True}, action="export")).allowed)

    def test_action_attributes_are_available_to_policies(self):
        cap = {"id": "CAP", "effect": "deny", "condition": cond("action.requested_rows", "gt", 100)}
        pdp = pdp_for(ALLOW_ALL, cap)
        self.assertTrue(pdp.decide(request({"ok": True}, requested_rows=100)).allowed)
        self.assertFalse(pdp.decide(request({"ok": True}, requested_rows=101)).allowed)

    def test_decision_records_attributes_actually_used(self):
        decision = pdp_for(ALLOW_ALL).decide(request({"ok": True, "unrelated": "x"}))
        self.assertEqual(dict(decision.attributes_used), {"subject.ok": True})


class ObligationTests(unittest.TestCase):
    def decide(self, *policies, subject=None):
        return pdp_for(*policies).decide(request(subject or {"ok": True, "regions": ["EMEA"]}))

    def test_tags_union_filters_accumulate_and_smallest_cap_wins(self):
        a = {**ALLOW_ALL, "id": "A", "obligations": {"visible_column_tags": ["general"], "max_rows": 500}}
        b = {**ALLOW_ALL, "id": "B", "obligations": {
            "visible_column_tags": ["pii"], "max_rows": 100,
            "row_filters": [{"column": "region", "op": "in", "ref": "subject.regions"}]}}
        obligations = self.decide(a, b).obligations
        self.assertEqual(obligations.visible_column_tags, {"general", "pii"})
        self.assertEqual(obligations.max_rows, 100)
        self.assertEqual([(f.column, f.op, f.value) for f in obligations.row_filters], [("region", "in", ("EMEA",))])

    def test_duplicate_row_filters_are_collapsed(self):
        row_filter = {"column": "region", "op": "eq", "value": "EMEA"}
        a = {**ALLOW_ALL, "id": "A", "obligations": {"row_filters": [row_filter]}}
        b = {**ALLOW_ALL, "id": "B", "obligations": {"row_filters": [row_filter]}}
        self.assertEqual(len(self.decide(a, b).obligations.row_filters), 1)

    def test_unresolvable_row_filter_denies(self):
        a = {**ALLOW_ALL, "obligations": {"row_filters": [{"column": "region", "op": "in", "ref": "subject.regions"}]}}
        decision = self.decide(a, subject={"ok": True})  # no 'regions' attribute
        self.assertFalse(decision.allowed)
        self.assertIn("fail-closed", decision.reason)


class AuditIntegrationTests(unittest.TestCase):
    def test_every_decision_is_audited_with_trace(self):
        audit = AuditLogger()
        pdp = pdp_for(ALLOW_ALL, audit=audit)
        allowed = pdp.decide(request({"ok": True}))
        denied = pdp.decide(request({"ok": False}))
        events = {e["decision_id"]: e for e in audit.recent()}
        self.assertEqual(set(events), {allowed.decision_id, denied.decision_id})
        self.assertEqual(events[allowed.decision_id]["effect"], "allow")
        self.assertEqual(events[denied.decision_id]["policy_trace"][0]["outcome"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
