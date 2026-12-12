import unittest

from actiongate.schema import InvalidInput, parse_json, validate_context, validate_json_value, validate_proposal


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
