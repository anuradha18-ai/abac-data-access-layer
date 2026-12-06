import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from abac_dal.cli import main, parse_filter
from abac_dal.dal import QueryFilter


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class FilterParsingTests(unittest.TestCase):
    def test_parses_supported_forms(self):
        self.assertEqual(parse_filter("region=EMEA"), QueryFilter("region", "eq", "EMEA"))
        self.assertEqual(parse_filter("amount>=100"), QueryFilter("amount", "gte", 100))
        self.assertEqual(parse_filter("amount < 9.5"), QueryFilter("amount", "lt", 9.5))
        self.assertEqual(parse_filter("region != APAC"), QueryFilter("region", "ne", "APAC"))
        self.assertEqual(parse_filter("region in EMEA,APAC"), QueryFilter("region", "in", ["EMEA", "APAC"]))

    def test_rejects_garbage(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_filter("not a filter")


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "audit.jsonl"

    def cli(self, *argv):
        return run_cli("--audit-log", str(self.log), "--no-color", *argv)

    def test_demo_passes_and_writes_audit_log(self):
        code, out, _ = self.cli("demo", "--rows", "0")
        self.assertEqual(code, 0)
        self.assertIn("scenarios behaved as expected", out)
        self.assertNotIn("FAIL", out)
        self.assertGreater(len(self.log.read_text().splitlines()), 50)

    def test_query_allowed_shows_masking(self):
        code, out, _ = self.cli("query", "--user", "alice", "--table", "sales_orders", "--limit", "2")
        self.assertEqual(code, 0)
        self.assertIn("ALLOW by A-001", out)
        self.assertIn("customer_email*", out)

    def test_query_denied_returns_nonzero_and_explains(self):
        code, out, _ = self.cli("query", "--user", "alice", "--table", "employee_salaries", "--explain")
        self.assertEqual(code, 2)
        self.assertIn("DENY", out)
        self.assertIn("A-001 not_applicable", out)

    def test_query_json_output(self):
        code, out, _ = self.cli("query", "--user", "priya", "--table", "sales_orders", "--env", "vpn",
                                "--tenant", "acme", "--where", "amount>=100", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["effect"]), (0, "allow"))
        self.assertTrue(all(r["region"] == "EMEA" and r["amount"] >= 100 for r in data["rows"]))

    def test_unknown_user_is_a_clean_error(self):
        code, _, err = self.cli("query", "--user", "nobody", "--table", "sales_orders")
        self.assertEqual(code, 1)
        self.assertIn("unknown user", err)

    def test_matrix_policies_personas(self):
        for command, expected in (("matrix", "ALLOW*"), ("policies", "D-001"), ("personas", "mallory")):
            with self.subTest(command=command):
                code, out, _ = self.cli(command)
                self.assertEqual(code, 0)
                self.assertIn(expected, out)

    def test_audit_command_filters(self):
        self.cli("query", "--user", "alice", "--table", "employee_salaries")
        self.cli("query", "--user", "eve", "--table", "sales_orders")
        _, out, _ = self.cli("audit", "--effect", "deny", "--event", "decision")
        self.assertIn("employee_salaries", out)
        self.assertNotIn(" eve ", out)
        decision_id = json.loads(self.log.read_text().splitlines()[0])["decision_id"]
        _, detail, _ = self.cli("audit", "--decision-id", decision_id)
        self.assertEqual(detail.count('"decision_id"'), 2)

    def test_bad_config_reports_error(self):
        code, _, err = run_cli("--config-dir", "/nonexistent", "--audit-log", str(self.log), "policies")
        self.assertEqual(code, 1)
        self.assertIn("could not start", err)


if __name__ == "__main__":
    unittest.main()
