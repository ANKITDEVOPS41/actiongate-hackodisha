"""Tests for action authorization, reservations, and uncertain effects."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch
import json

from actiongate import (
    ActionInProgress, Gate, IdempotencyConflict, InvalidInput,
    OutcomeUnknown, PolicyDenied,
)

POLICY = {
    "version": "ag-policy/1",
    "rules": [
        {"id": "allow_refund", "effect": "allow", "predicates": [
            {"path": "proposal.operation", "op": "eq", "value": "refund.create"},
            {"path": "proposal.args.amount_minor", "op": "lte", "value": 50000},
            {"path": "origin.args.destination", "op": "origin_eq", "value": "host"},
        ]},
    ],
}
PROPOSAL = {
    "version": "ag-proposal/1", "operation": "refund.create",
    "args": {"amount_minor": 42000, "currency": "INR", "destination": "original"},
}
CONTEXT = {
    "principal": "support-agent", "tenant": "demo",
    "origin": {"args.amount_minor": "host", "args.destination": "host"},
    "host_values": {"args.amount_minor": 42000, "args.destination": "original"},
}


class LedgerTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "private" / "actions.sqlite3"
        self.gate = Gate(deepcopy(POLICY), self.db)

    def test_completed_replay_and_conflicts(self):
        calls = []
        def action(args, key):
            calls.append((args, key))
            return {"result": "done"}
        self.assertEqual(self.gate.run(PROPOSAL, CONTEXT, "id-1", action), {"result": "done"})
        self.assertEqual(self.gate.run(PROPOSAL, CONTEXT, "id-1", action), {"result": "done"})
        self.assertEqual(len(calls), 1)
        other = deepcopy(PROPOSAL)
        other["note"] = "changed"
        with self.assertRaises(IdempotencyConflict):
            self.gate.run(other, CONTEXT, "id-1", action)
        changed = deepcopy(POLICY)
        changed["rules"][0]["id"] = "different_rule"
        with self.assertRaises(IdempotencyConflict):
            Gate(changed, self.db).run(PROPOSAL, CONTEXT, "id-1", action)
        self.assertEqual(len(calls), 1)

    def test_concurrent_same_key_executes_callback_once(self):
        entered, release = Event(), Event()
        outcomes = []
        calls = []
        def action(args, key):
            calls.append(key)
            entered.set()
            if not release.wait(5):
                raise RuntimeError("test synchronization timed out")
            return {"ok": True}
        def run_first():
            try:
                outcomes.append(self.gate.run(PROPOSAL, CONTEXT, "same", action))
            except Exception as exc:
                outcomes.append(exc)
        thread = Thread(target=run_first)
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(ActionInProgress):
                self.gate.run(PROPOSAL, CONTEXT, "same", action)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes, [{"ok": True}])
        self.assertEqual(calls, ["same"])
        self.assertEqual(self.gate.run(PROPOSAL, CONTEXT, "same", action), {"ok": True})
        self.assertEqual(calls, ["same"])

    def test_exception_and_invalid_result_are_unresolved_and_never_retried(self):
        for name, callback in (
            ("throws", lambda args, key: (_ for _ in ()).throw(RuntimeError("failed"))),
            ("invalid", lambda args, key: {"amount": float("nan")}),
            ("oversized", lambda args, key: ["x" * 1000] * 20),
        ):
            with self.subTest(name=name):
                with self.assertRaises(OutcomeUnknown):
                    self.gate.run(PROPOSAL, CONTEXT, name, callback)
                with self.assertRaises(OutcomeUnknown):
                    self.gate.run(PROPOSAL, CONTEXT, name, lambda a, k: self.fail("replayed"))

    def test_completion_failure_does_not_retry_effect(self):
        calls = []
        with patch.object(self.gate._ledger, "complete", side_effect=OSError("disk")):
            with self.assertRaises(OutcomeUnknown):
                self.gate.run(PROPOSAL, CONTEXT, "disk-error", lambda a, k: calls.append(k))
        with self.assertRaises(OutcomeUnknown):
            self.gate.run(PROPOSAL, CONTEXT, "disk-error", lambda a, k: calls.append(k))
        self.assertEqual(calls, ["disk-error"])

    def test_crash_after_reservation_leaves_unresolved_action(self):
        decision = __import__("actiongate.policy", fromlist=["evaluate"]).evaluate(POLICY, PROPOSAL, CONTEXT)
        self.gate._ledger.reserve("demo", "support-agent", "crash", decision["proposal_hash"], decision["policy_hash"])
        with self.assertRaises(ActionInProgress):
            self.gate.run(PROPOSAL, CONTEXT, "crash", lambda a, k: self.fail("retried"))

    def test_deny_invalid_input_and_reservation_failure_do_not_call_adapter(self):
        calls = []
        denied = deepcopy(PROPOSAL)
        denied["args"]["amount_minor"] = 50001
        context = deepcopy(CONTEXT)
        context["host_values"]["args.amount_minor"] = 50001
        with self.assertRaises(PolicyDenied):
            self.gate.run(denied, context, "deny", lambda a, k: calls.append(k))
        forged = deepcopy(CONTEXT)
        forged["host_values"]["args.destination"] = "alternate"
        with self.assertRaises(InvalidInput):
            self.gate.run(PROPOSAL, forged, "bad", lambda a, k: calls.append(k))
        with patch.object(self.gate._ledger, "reserve", side_effect=OSError("busy")):
            with self.assertRaises(OSError):
                self.gate.run(PROPOSAL, CONTEXT, "busy", lambda a, k: calls.append(k))
        self.assertEqual(calls, [])

    def test_callback_receives_frozen_isolated_arguments_and_policy(self):
        policy, proposal, context = deepcopy(POLICY), deepcopy(PROPOSAL), deepcopy(CONTEXT)
        gate = Gate(policy, self.db)
        policy["rules"][0]["effect"] = "deny"
        def callback(args, key):
            proposal["args"]["destination"] = "untrusted"
            context["host_values"]["args.destination"] = "untrusted"
            before = deepcopy(args)
            args["destination"] = "changed-inside-callback"
            return before
        self.assertEqual(gate.run(proposal, context, "freeze", callback), PROPOSAL["args"])

    def test_key_and_ledger_validation(self):
        for key in ("", "space key", "x" * 65, True):
            with self.subTest(key=key), self.assertRaises(InvalidInput):
                self.gate.run(PROPOSAL, CONTEXT, key, lambda a, k: None)
        with self.assertRaises(ValueError):
            Gate(POLICY, ":memory:")
