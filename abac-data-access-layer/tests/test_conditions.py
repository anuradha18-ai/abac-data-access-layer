import unittest

from abac_dal.conditions import EvaluationContext, Tri, parse_condition
from abac_dal.errors import PolicyLoadError

from tests.helpers import request


def evaluate(spec, subject=None, resource=None):
    ctx = EvaluationContext(request(subject, resource))
    return parse_condition(spec).evaluate(ctx)


def leaf(attr, op, **kw):
    return {"attr": attr, "op": op, **kw}


class LeafTests(unittest.TestCase):
    def test_literal_comparisons(self):
        cases = [
            ("eq", "a", "a", Tri.TRUE), ("eq", "a", "b", Tri.FALSE), ("ne", 1, 2, Tri.TRUE),
            ("gte", 3, 3, Tri.TRUE), ("gt", 3, 3, Tri.FALSE), ("lt", 1, 2, Tri.TRUE), ("lte", 3, 2, Tri.FALSE),
        ]
        for op, left, right, expected in cases:
            with self.subTest(op=op, left=left, right=right):
                self.assertIs(evaluate(leaf("subject.x", op, value=right), {"x": left})[0], expected)

    def test_collection_operators(self):
        self.assertIs(evaluate(leaf("subject.x", "in", value=["a", "b"]), {"x": "a"})[0], Tri.TRUE)
        self.assertIs(evaluate(leaf("subject.x", "not_in", value=["a"]), {"x": "a"})[0], Tri.FALSE)
        self.assertIs(evaluate(leaf("subject.tags", "contains", value="vip"), {"tags": ["vip"]})[0], Tri.TRUE)
        self.assertIs(evaluate(leaf("subject.h", "between", value=[7, 19]), {"h": 19})[0], Tri.TRUE)
        self.assertIs(evaluate(leaf("subject.h", "between", value=[7, 19]), {"h": 20})[0], Tri.FALSE)

    def test_reference_to_another_attribute(self):
        spec = leaf("subject.tenant", "eq", ref="resource.tenant")
        self.assertIs(evaluate(spec, {"tenant": "a"}, {"tenant": "a"})[0], Tri.TRUE)
        self.assertIs(evaluate(spec, {"tenant": "a"}, {"tenant": "b"})[0], Tri.FALSE)

    def test_missing_attribute_is_indeterminate(self):
        outcome, why = evaluate(leaf("subject.nope", "eq", value=1))
        self.assertIs(outcome, Tri.INDETERMINATE)
        self.assertIn("subject.nope is missing", why[0])

    def test_missing_reference_is_indeterminate(self):
        self.assertIs(evaluate(leaf("subject.a", "eq", ref="resource.gone"), {"a": 1})[0], Tri.INDETERMINATE)

    def test_incomparable_types_are_indeterminate(self):
        self.assertIs(evaluate(leaf("subject.x", "gt", value=5), {"x": "text"})[0], Tri.INDETERMINATE)
        self.assertIs(evaluate(leaf("subject.x", "in", ref="subject.y"), {"x": "a", "y": "abc"})[0], Tri.INDETERMINATE)

    def test_explanation_names_values(self):
        _, why = evaluate(leaf("subject.tenant", "eq", ref="resource.tenant"), {"tenant": "a"}, {"tenant": "b"})
        self.assertEqual(why, ["subject.tenant='a' eq resource.tenant='b' -> false"])


class CompositeTests(unittest.TestCase):
    T = leaf("subject.x", "eq", value=1)
    F = leaf("subject.x", "eq", value=2)
    U = leaf("subject.absent", "eq", value=1)

    def outcome(self, spec):
        return evaluate(spec, {"x": 1})[0]

    def test_all(self):
        self.assertIs(self.outcome({"all": [self.T, self.T]}), Tri.TRUE)
        self.assertIs(self.outcome({"all": [self.T, self.F]}), Tri.FALSE)
        self.assertIs(self.outcome({"all": [self.T, self.U]}), Tri.INDETERMINATE)
        self.assertIs(self.outcome({"all": [self.U, self.F]}), Tri.FALSE)  # a definite false wins

    def test_any(self):
        self.assertIs(self.outcome({"any": [self.F, self.T]}), Tri.TRUE)
        self.assertIs(self.outcome({"any": [self.F, self.F]}), Tri.FALSE)
        self.assertIs(self.outcome({"any": [self.F, self.U]}), Tri.INDETERMINATE)
        self.assertIs(self.outcome({"any": [self.U, self.T]}), Tri.TRUE)

    def test_not(self):
        self.assertIs(self.outcome({"not": self.T}), Tri.FALSE)
        self.assertIs(self.outcome({"not": self.F}), Tri.TRUE)
        self.assertIs(self.outcome({"not": self.U}), Tri.INDETERMINATE)

    def test_nesting(self):
        spec = {"all": [self.T, {"any": [self.F, {"not": self.F}]}]}
        self.assertIs(self.outcome(spec), Tri.TRUE)


class ParsingTests(unittest.TestCase):
    def assertInvalid(self, spec, fragment):
        with self.assertRaises(PolicyLoadError) as ctx:
            parse_condition(spec)
        self.assertIn(fragment, str(ctx.exception))

    def test_rejects_malformed_conditions(self):
        self.assertInvalid("nope", "expected an object")
        self.assertInvalid({}, "exactly one of")
        self.assertInvalid({"all": [], }, "non-empty list")
        self.assertInvalid({"all": [self_leaf()], "any": [self_leaf()]}, "exactly one of")
        self.assertInvalid(leaf("subject.x", "like", value=1), "unknown operator")
        self.assertInvalid({"attr": "subject.x", "op": "eq"}, "exactly one of 'value' or 'ref'")
        self.assertInvalid({"attr": "subject.x", "op": "eq", "value": 1, "ref": "subject.y"}, "exactly one")
        self.assertInvalid(leaf("tenant", "eq", value=1), "not a valid attribute path")
        self.assertInvalid(leaf("user.x", "eq", value=1), "not a valid attribute path")
        self.assertInvalid(leaf("subject.x", "in", value="abc"), "needs a list")
        self.assertInvalid(leaf("subject.x", "between", value=[1]), "[low, high]")
        self.assertInvalid({"attr": "subject.x", "op": "eq", "value": 1, "extra": 1}, "unknown keys")


def self_leaf():
    return leaf("subject.x", "eq", value=1)


if __name__ == "__main__":
    unittest.main()
