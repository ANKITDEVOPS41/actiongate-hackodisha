import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from actiongate.policy import evaluate, load_policy, validate_policy
from actiongate.schema import InvalidInput


ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(ROOT / "examples/policy.json")
PROPOSAL = json.loads((ROOT / "examples/refund.json").read_text())
CONTEXT = json.loads((ROOT / "examples/context.json").read_text())


class DecisionTests(unittest.TestCase):
    def test_known_allow_and_untrusted_destination(self):
        allowed = evaluate(POLICY, PROPOSAL, CONTEXT)
        self.assertEqual((allowed["decision"], allowed["reason"]), ("allow", "allow_bounded_refund"))
        proposal = copy.deepcopy(PROPOSAL)
        context = copy.deepcopy(CONTEXT)
        proposal["args"]["destination"] = "alternate"
        context["origin"]["args.destination"] = "external"
        del context["host_values"]["args.destination"]
        denied = evaluate(POLICY, proposal, context)
        self.assertEqual((denied["decision"], denied["reason"]), ("deny", "deny_untrusted_destination"))

    def test_host_provenance_does_not_allow_unbound_value(self):
        proposal = copy.deepcopy(PROPOSAL)
        proposal["args"]["destination"] = "alternate"
        with self.assertRaises(InvalidInput):
            evaluate(POLICY, proposal, CONTEXT)

    def test_limits_and_ordered_implicit_deny(self):
        proposal = copy.deepcopy(PROPOSAL)
        context = copy.deepcopy(CONTEXT)
        proposal["args"]["amount_minor"] = 50001
        context["host_values"]["args.amount_minor"] = 50001
        self.assertEqual(evaluate(POLICY, proposal, context)["reason"], "DEFAULT_DENY")
        policy = copy.deepcopy(POLICY)
        policy["rules"].insert(0, copy.deepcopy(policy["rules"][1]))
        policy["rules"][0].update(id="deny_first", effect="deny")
        self.assertEqual(evaluate(policy, PROPOSAL, CONTEXT)["reason"], "deny_first")
        self.assertEqual(evaluate({"version": "ag-policy/1", "rules": []}, PROPOSAL, CONTEXT)["decision"], "deny")

    def test_invalid_rule_shapes_never_evaluate(self):
        for change in (
            {"path": "__class__", "op": "eq", "value": 1},
            {"path": "proposal.args.amount_minor", "op": "lte", "value": True},
            {"path": "origin.args.destination", "op": "in", "value": ["host", "host"]},
            {"path": "proposal.operation", "op": "origin_eq", "value": "host"},
        ):
            policy = {"version": "ag-policy/1", "rules": [
                {"id": "bad", "effect": "allow", "predicates": [change]}]}
            with self.subTest(change=change), self.assertRaises(InvalidInput):
                validate_policy(policy)

    def test_cli_allow_deny_and_invalid(self):
        base = [sys.executable, str(ROOT / "cli.py"), "evaluate", "--policy",
                str(ROOT / "examples/policy.json"), "--context", str(ROOT / "examples/context.json")]
        good = subprocess.run(base, input=json.dumps(PROPOSAL).encode(), capture_output=True, timeout=10)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout)["decision"], "allow")
        invalid = subprocess.run(base, input=b'{"x":1,"x":2}', capture_output=True, timeout=10)
        self.assertEqual(invalid.returncode, 2)
        proposal = copy.deepcopy(PROPOSAL)
        proposal["args"]["currency"] = "USD"
        denied = subprocess.run(base, input=json.dumps(proposal).encode(), capture_output=True, timeout=10)
        self.assertEqual(denied.returncode, 3)
        self.assertEqual(json.loads(denied.stdout)["decision"], "deny")
