import json
import unittest
from unittest.mock import patch

from actiongate.schema import (InvalidInput, parse_json, snapshot_json, validate_context,
                               validate_json_value, validate_proposal)


REFUND = {"version": "ag-proposal/1", "operation": "refund.create",
          "args": {"amount_minor": 42000, "currency": "INR", "destination": "original"}}
CONTEXT = {"principal": "support-agent", "tenant": "demo",
           "origin": {"args.amount_minor": "host", "args.destination": "host"},
           "host_values": {"args.amount_minor": 42000, "args.destination": "original"}}


class StrictJson(unittest.TestCase):
    def test_reject_ambiguous_and_non_json_values(self):
        for raw in (b'{"a":{"x":1,"x":2}}', b'{"x":NaN}', b'{"x":1.0}',
                    b'{"x":Infinity}', b'{"x":"\xff"}', b'{"x":"\\ud800"}',
                    b'{"x":' + b'1' * 5000 + b'}', b'{' + b' ' * 16384 + b'}'):
            with self.subTest(raw=raw[:40]), self.assertRaises(InvalidInput):
                parse_json(raw)

    def test_limits_for_native_objects(self):
        cycle = []
        cycle.append(cycle)
        for value in (cycle, {"x": "a" * 1025}, {"x": 2**63}, {"x": 1.0},
                      {str(i): "x" * 1000 for i in range(17)}):
            with self.subTest(kind=type(value)), self.assertRaises(InvalidInput):
                validate_json_value(value)
        self.assertEqual(parse_json(b'{"hello":[1,true,null]}'), {"hello": [1, True, None]})

    def test_oversized_native_container_is_rejected_before_serializing(self):
        with patch("actiongate.schema.json.dumps", side_effect=AssertionError("must not serialize")):
            with self.assertRaises(InvalidInput):
                validate_json_value([0] * 20_000)

    def test_snapshot_is_detached_and_canonical(self):
        source = {"z": [{"é": "text", "a": True}], "a": {"amount": 42}}
        frozen, encoded = snapshot_json(source)
        self.assertEqual(encoded, json.dumps(source, sort_keys=True, ensure_ascii=True,
                                             separators=(",", ":"), allow_nan=False).encode())
        source["z"][0]["é"] = "changed"
        source["a"]["amount"] = 99
        self.assertEqual(frozen["z"][0]["é"], "text")
        self.assertEqual(frozen["a"]["amount"], 42)
        with self.assertRaises(InvalidInput):
            snapshot_json({"x": [float("nan")]})

    def test_proposal_types_and_fields(self):
        self.assertEqual(validate_proposal(REFUND), REFUND)
        for changes in (
            {"amount_minor": True}, {"amount_minor": -1}, {"amount_minor": 100_000_001},
            {"currency": "inr"}, {"destination": "../other"}, {"unexpected": 1},
        ):
            proposal = dict(REFUND, args=dict(REFUND["args"], **changes))
            with self.subTest(changes=changes), self.assertRaises(InvalidInput):
                validate_proposal(proposal)

    def test_context_binds_trusted_value(self):
        self.assertEqual(validate_context(CONTEXT, REFUND), CONTEXT)
        with self.assertRaises(InvalidInput):
            validate_context(dict(CONTEXT, host_values={"args.amount_minor": True,
                                                        "args.destination": "original"}), REFUND)
        with self.assertRaises(InvalidInput):
            validate_context(dict(CONTEXT, host_values={"args.amount_minor": 42001,
                                                        "args.destination": "original"}), REFUND)
        with self.assertRaises(InvalidInput):
            validate_context(dict(CONTEXT, origin={"args.destination": "host"}), REFUND)
