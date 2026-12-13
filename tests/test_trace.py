import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from actiongate.policy import evaluate, load_policy
from actiongate.trace import verify_trace
from actiongate.schema import InvalidInput, MAX_BODY, MAX_TRACE_BODY, parse_json, parse_trace_json


ROOT = Path(__file__).resolve().parents[1]


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(ROOT / "examples/policy.json")
        self.proposal = json.loads((ROOT / "examples/refund.json").read_text())
        self.context = json.loads((ROOT / "examples/context.json").read_text())

    def test_stable_digest_and_tampering(self):
        result = evaluate(self.policy, self.proposal, self.context)
        self.assertTrue(verify_trace(result))
        self.assertEqual(result, evaluate(self.policy, self.proposal, self.context))
        for field in ("decision", "reason", "steps"):
            modified = copy.deepcopy(result)
            if field == "steps":
                modified[field][0]["predicates"][0]["match"] = False
            elif field == "decision":
                modified[field] = "deny"
            else:
                modified[field] = "other_rule"
            with self.subTest(field=field):
                self.assertFalse(verify_trace(modified))
        self.assertFalse(verify_trace(dict(result, spoofed=True)))

    def test_large_valid_trace_is_hashable(self):
        rule = {"id": "", "effect": "allow", "predicates": [
            {"path": "context.principal", "op": "eq", "value": "other"} for _ in range(8)]}
        self.policy["rules"] = [dict(copy.deepcopy(rule), id=f"rule_{i}") for i in range(32)]
        trace = evaluate(self.policy, self.proposal, self.context)
        self.assertEqual(trace["decision"], "deny")
        self.assertEqual(len(trace["steps"]), 32)
        self.assertTrue(verify_trace(trace))

    def test_large_trace_round_trips_through_cli_and_has_separate_limit(self):
        rule = {"id": "", "effect": "deny", "predicates": [
            {"path": "proposal.args.ticket_id", "op": "eq", "value": "x"} for _ in range(8)]}
        self.policy["rules"] = [dict(copy.deepcopy(rule), id=f"r{i}") for i in range(32)]
        trace = evaluate(self.policy, self.proposal, self.context)
        raw = json.dumps(trace, separators=(",", ":")).encode()
        self.assertGreater(len(raw), MAX_BODY)
        self.assertTrue(verify_trace(parse_trace_json(raw)))
        with self.assertRaises(InvalidInput):
            parse_json(raw)
        with self.assertRaises(InvalidInput):
            parse_trace_json(raw.ljust(MAX_TRACE_BODY + 1, b" "))
        with self.assertRaises(InvalidInput):
            parse_trace_json(b'{"x":1,"x":2}')
        result = subprocess.run([sys.executable, str(ROOT / "cli.py"), "verify"],
                                input=raw, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"valid": True})
        result = subprocess.run([sys.executable, str(ROOT / "cli.py"), "verify"],
                                input=raw.ljust(MAX_TRACE_BODY + 1, b" "),
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
