import json

from abac_dal.audit import AuditLogger, read_audit_file

from tests.helpers import PlatformTestCase


class AuditTrailTests(PlatformTestCase):
    def events(self):
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]

    def test_every_request_writes_a_decision_and_a_linked_enforcement_record(self):
        allowed = self.fetch("alice", "sales_orders", limit=3)
        denied = self.fetch("alice", "employee_salaries")
        events = self.events()
        self.assertEqual([e["event"] for e in events], ["decision", "enforcement"] * 2)
        for result, (decision, enforcement) in zip((allowed, denied), (events[:2], events[2:])):
            self.assertEqual(decision["decision_id"], enforcement["decision_id"])
            self.assertEqual(decision["decision_id"], result.decision.decision_id)

    def test_decision_record_has_the_context_needed_for_troubleshooting(self):
        self.fetch("priya", "sales_orders", "vpn", tenant_id="acme")
        record = self.events()[0]
        for key in ("logged_at", "decision_id", "effect", "reason", "subject", "action", "resource", "environment",
                    "determining_policies", "obligations", "policy_trace", "attributes_used", "policy_set_version"):
            self.assertIn(key, record)
        self.assertEqual(record["subject"], "priya")
        self.assertEqual(record["resource"]["tenant_id"], "acme")
        self.assertEqual(record["environment"]["network_zone"], "vpn")
        self.assertEqual(record["determining_policies"], ["A-004"])
        self.assertEqual(record["attributes_used"]["subject.partner_of"], ["acme"])
        self.assertEqual(record["obligations"]["row_filters"], ["region in ['EMEA']"])
        self.assertIn("A-004", {t["policy"] for t in record["policy_trace"] if t["outcome"] == "applicable"})

    def test_denied_decision_explains_why(self):
        self.fetch("alice", "customer_profiles", "cafe")
        record = self.events()[0]
        self.assertEqual(record["effect"], "deny")
        self.assertEqual(record["determining_policies"], ["D-002"])
        self.assertIn("network_zone", " ".join(record["policy_trace"][0]["why"] + record["policy_trace"][1]["why"]))

    def test_enforcement_record_describes_what_was_served(self):
        self.fetch("alice", "sales_orders", limit=4)
        enforcement = self.events()[1]
        self.assertEqual(enforcement["status"], "executed")
        self.assertEqual(enforcement["rows_returned"], 4)
        self.assertEqual(enforcement["columns_masked"], ["customer_email"])
        self.assertIn("tenant_id eq 'acme'", enforcement["row_filters_applied"])

    def test_rejected_requests_are_audited(self):
        self.fetch("alice", "sales_orders", columns=["nope"])
        self.assertEqual(self.events()[1]["status"], "rejected")

    def test_data_values_never_reach_the_log(self):
        result = self.fetch("bob", "employee_salaries", limit=5)
        text = self.audit_path.read_text()
        self.assertTrue(result.rows)
        for row in result.rows:
            self.assertNotIn(row["full_name"], text)
            self.assertNotIn(str(row["salary"]), text)

    def test_filters_and_counters(self):
        self.fetch("alice", "sales_orders")
        self.fetch("alice", "employee_salaries")
        self.fetch("eve", "sales_orders")
        self.assertEqual([e["subject"] for e in read_audit_file(self.audit_path, subject="eve")], ["eve", "eve"])
        denies = list(read_audit_file(self.audit_path, effect="deny", event_type="decision"))
        self.assertEqual([e["resource"]["name"] for e in denies], ["employee_salaries"])
        self.assertEqual(len(self.platform.audit.recent(10, decision_id=denies[0]["decision_id"])), 2)
        counts = self.platform.audit.counts()
        self.assertEqual((counts["allow"], counts["deny"], counts["executed"], counts["denied"]), (2, 1, 2, 1))

    def test_recent_is_newest_first_and_bounded(self):
        audit = AuditLogger(memory_size=3)
        for i in range(5):
            audit.log_enforcement(decision_id=str(i), subject="s", table="t", action="read", status="executed", message="")
        self.assertEqual([e["decision_id"] for e in audit.recent()], ["4", "3", "2"])

    def test_missing_file_yields_no_events(self):
        self.assertEqual(list(read_audit_file(self.audit_path.parent / "nope.jsonl")), [])
