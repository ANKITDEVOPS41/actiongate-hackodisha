"""In-process gate for application-owned, explicitly mediated callbacks."""
import json

from .ledger import ActionInProgress, IdempotencyConflict, Ledger, OutcomeUnknown
from .policy import evaluate, load_policy
from .schema import IDENTIFIER, InvalidInput, parse_json, validate_json_value


class PolicyDenied(Exception):
    """The trusted policy refused the proposed action."""


def _snapshot(value):
    """Create an isolated JSON copy and reject unbounded or unsupported values."""
    validate_json_value(value)
    try:
        encoded = json.dumps(value, sort_keys=True, ensure_ascii=True,
                             separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError, RuntimeError) as exc:
        raise InvalidInput("could not snapshot JSON") from exc
    return parse_json(encoded)


class Gate:
    def __init__(self, policy, ledger_path):
        self._policy = _snapshot(policy)
        self._ledger = Ledger(ledger_path)

    def run(self, proposal, context, key, callback):
        if type(key) is not str or IDENTIFIER.fullmatch(key) is None:
            raise InvalidInput("invalid idempotency key")
        if not callable(callback):
            raise InvalidInput("callback must be callable")

        policy = _snapshot(self._policy)
        proposal = _snapshot(proposal)
        context = _snapshot(context)
        decision = evaluate(policy, proposal, context)
        if decision["decision"] != "allow":
            raise PolicyDenied(decision["reason"])

        tenant, principal = context["tenant"], context["principal"]
        stored = self._ledger.reserve(
            tenant, principal, key, decision["proposal_hash"], decision["policy_hash"]
        )
        if stored is not None:
            return parse_json(stored)

        try:
            # The adapter receives a fresh object with the exact authorized values.
            result = callback(_snapshot(proposal["args"]), key)
            result = _snapshot(result)
            encoded = json.dumps(result, sort_keys=True, ensure_ascii=True,
                                 separators=(",", ":"), allow_nan=False).encode("utf-8")
            self._ledger.complete(tenant, principal, key, encoded)
            return result
        except Exception as exc:
            try:
                self._ledger.mark_unknown(tenant, principal, key)
            except Exception:
                pass
            raise OutcomeUnknown("callback outcome requires reconciliation") from exc
