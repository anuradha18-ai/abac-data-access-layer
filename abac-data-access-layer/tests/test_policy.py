import json
import tempfile
import unittest
from pathlib import Path

from abac_dal.app import DEFAULT_CONFIG_DIR
from abac_dal.errors import PolicyLoadError
from abac_dal.models import Effect
from abac_dal.policy import load_policy_set, parse_policy_set

TRUE_COND = {"attr": "subject.x", "op": "eq", "value": 1}


def policy(pid, effect="allow", **extra):
    return {"id": pid, "effect": effect, "condition": TRUE_COND, **extra}


class PolicyParsingTests(unittest.TestCase):
    def assertInvalid(self, document, fragment):
        with self.assertRaises(PolicyLoadError) as ctx:
            parse_policy_set(document)
        self.assertIn(fragment, str(ctx.exception))

    def test_shipped_policies_load(self):
        policy_set = load_policy_set(DEFAULT_CONFIG_DIR / "policies.json")
        self.assertGreaterEqual(len(policy_set), 10)
        self.assertEqual(len(policy_set.version), 12)

    def test_version_tracks_file_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text(json.dumps({"policies": [policy("A")]}))
            first = load_policy_set(path).version
            path.write_text(json.dumps({"policies": [policy("A"), policy("B")]}))
            self.assertNotEqual(first, load_policy_set(path).version)

    def test_validation_errors(self):
        self.assertInvalid({}, "non-empty 'policies'")
        self.assertInvalid({"policies": [policy("A"), policy("A")]}, "duplicate policy id")
        self.assertInvalid({"policies": [policy("A", effect="maybe")]}, "'effect' must be")
        self.assertInvalid({"policies": [{"effect": "allow", "condition": TRUE_COND}]}, "'id' is required")
        self.assertInvalid({"policies": [policy("A", actions=[])]}, "'actions'")
        self.assertInvalid({"policies": [policy("A", effect="deny", obligations={"max_rows": 5})]}, "cannot carry obligations")
        self.assertInvalid({"policies": [policy("A", obligations={"max_rows": 0})]}, "positive integer")
        self.assertInvalid({"policies": [policy("A", obligations={"bogus": 1})]}, "unknown keys")
        self.assertInvalid({"policies": [policy("A", obligations={"row_filters": [{"column": "c", "op": "like", "value": 1}]})]}, "row_filters")

    def test_extends_requires_earlier_policy_of_same_effect(self):
        self.assertInvalid({"policies": [policy("B", extends="A"), policy("A")]}, "unknown or later-defined")
        self.assertInvalid({"policies": [policy("A"), policy("B", effect="deny", extends="A")]}, "different effect")

    def test_extends_conjoins_conditions(self):
        base = policy("A")
        child = {"id": "B", "effect": "allow", "extends": "A", "condition": {"attr": "subject.y", "op": "eq", "value": 2}}
        policy_set = parse_policy_set({"policies": [base, child]})
        self.assertEqual(len(policy_set.policies[1].condition.children), 2)

    def test_action_index_separates_denies_and_allows(self):
        policy_set = parse_policy_set({"policies": [
            policy("D", "deny"), policy("R", actions=["read"]), policy("E", actions=["export"])]})
        denies, allows = policy_set.for_action("read")
        self.assertEqual([p.id for p in denies], ["D"])
        self.assertEqual([p.id for p in allows], ["R"])
        self.assertEqual([p.id for p in policy_set.for_action("export")[1]], ["E"])

    def test_unknown_action_gets_wildcard_policies_only_without_growing_index(self):
        policy_set = parse_policy_set({"policies": [policy("D", "deny"), policy("R", actions=["read"])]})
        before = dict(policy_set._index)
        denies, allows = policy_set.for_action("drop_everything")
        self.assertEqual(([p.id for p in denies], allows), (["D"], ()))
        self.assertEqual(policy_set._index, before)
        self.assertIs(policy_set.policies[0].effect, Effect.DENY)


if __name__ == "__main__":
    unittest.main()
