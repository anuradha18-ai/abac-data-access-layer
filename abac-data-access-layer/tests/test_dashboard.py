import json
import threading
import unittest
import urllib.error
import urllib.request

from abac_dal.dashboard import make_server

from tests.helpers import PlatformTestCase


class DashboardApiTests(PlatformTestCase):
    def setUp(self):
        super().setUp()
        self.server = make_server(self.platform, "127.0.0.1", 0)
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_serves_ui_with_security_headers(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as resp:
            self.assertIn(b"Access decisions", resp.read())
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])

    def test_meta_lists_personas_tables_and_policies(self):
        status, body = self.call("/api/meta")
        meta = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(meta["personas"]), 6)
        self.assertEqual(len(meta["tables"]), 5)
        self.assertEqual(len(meta["policies"]), 12)

    def test_access_allow_and_deny(self):
        status, body = self.call("/api/access", {"persona": "alice", "table": "sales_orders", "limit": 2})
        allowed = json.loads(body)
        self.assertEqual((status, allowed["effect"], allowed["row_count"]), (200, "allow", 2))
        self.assertEqual(allowed["masked_columns"], ["customer_email"])
        _, body = self.call("/api/access", {"persona": "alice", "table": "employee_salaries"})
        denied = json.loads(body)
        self.assertEqual((denied["effect"], denied["rows"]), ("deny", []))
        self.assertTrue(denied["policy_trace"])

    def test_bad_requests_return_400_json(self):
        for body in ({"persona": "nobody", "table": "x"}, {"persona": "alice", "table": "x", "env": "moon"},
                     {"persona": "alice", "table": "sales_orders", "limit": "ten"}):
            with self.subTest(body=body):
                status, payload = self.call("/api/access", body)
                self.assertEqual(status, 400)
                self.assertIn("error", json.loads(payload))
        self.assertEqual(self.call("/nope")[0], 404)

    def test_matrix_and_audit_endpoints(self):
        status, body = self.call("/api/matrix?env=cafe")
        matrix = json.loads(body)
        self.assertEqual(status, 200)
        alice = next(r for r in matrix["rows"] if r["persona"] == "alice")
        self.assertEqual(alice["cells"]["customer_profiles"]["status"], "deny")
        self.assertEqual(alice["cells"]["public_benchmarks"]["status"], "allow")
        audit = json.loads(self.call("/api/audit?limit=5&effect=deny")[1])
        self.assertTrue(audit["events"])
        self.assertIn("deny", audit["counts"])


if __name__ == "__main__":
    unittest.main()
