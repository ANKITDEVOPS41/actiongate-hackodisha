"""Typed, ordered authorization rules for mediated agent actions."""
from pathlib import Path
from hashlib import sha256
import json
import re

from .schema import (InvalidInput, ORIGINS, _validate_context_shape,
                     _validate_proposal_shape, parse_json, validate_json_value)
from .trace import decision_digest


PATH_TYPES = {
    "context.principal": str,
    "context.tenant": str,
    "proposal.operation": str,
    "proposal.args.amount_minor": int,
    "proposal.args.currency": str,
    "proposal.args.destination": str,
    "proposal.args.ticket_id": str,
    "proposal.args.status": str,
    "origin.args.amount_minor": str,
    "origin.args.destination": str,
    "origin.args.ticket_id": str,
    "origin.args.status": str,
}
RULE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z", re.ASCII)
ABSENT = object()


def validate_policy(policy):
    validate_json_value(policy)
    return _validate_policy_shape(policy)


def _validate_policy_shape(policy):
    if type(policy) is not dict or set(policy) != {"version", "rules"} or policy["version"] != "ag-policy/1":
        raise InvalidInput("invalid policy")
    rules = policy["rules"]
    if type(rules) is not list or len(rules) > 32:
        raise InvalidInput("invalid rules")
    seen = set()
    for rule in rules:
        if type(rule) is not dict or set(rule) != {"id", "effect", "predicates"}:
            raise InvalidInput("invalid rule")
        rule_id = rule["id"]
        if type(rule_id) is not str or RULE_ID.fullmatch(rule_id) is None or rule_id in seen:
            raise InvalidInput("invalid or duplicate rule ID")
        seen.add(rule_id)
        if rule["effect"] not in ("allow", "deny"):
            raise InvalidInput("invalid effect")
        predicates = rule["predicates"]
        if type(predicates) is not list or not 1 <= len(predicates) <= 8:
            raise InvalidInput("invalid predicate count")
        for predicate in predicates:
            _validate_predicate(predicate)
    return policy


def _validate_predicate(predicate):
    if type(predicate) is not dict or set(predicate) != {"path", "op", "value"}:
        raise InvalidInput("invalid predicate")
    path, op, value = predicate["path"], predicate["op"], predicate["value"]
    if type(path) is not str or path not in PATH_TYPES or type(op) is not str:
        raise InvalidInput("invalid path or operation")
    expected = PATH_TYPES[path]
    if op == "in":
        if (type(value) is not list or not 1 <= len(value) <= 16 or
                any(type(item) is not expected for item in value) or len(set(value)) != len(value)):
            raise InvalidInput("invalid set membership")
        if path.startswith("origin.") and any(item not in ORIGINS for item in value):
            raise InvalidInput("invalid origin")
    elif op == "eq":
        if type(value) is not expected:
            raise InvalidInput("invalid equality operand")
        if path.startswith("origin.") and value not in ORIGINS:
            raise InvalidInput("invalid origin")
    elif op == "origin_eq":
        if not path.startswith("origin.") or type(value) is not str or value not in ORIGINS:
            raise InvalidInput("invalid origin operand")
    elif op == "lte":
        if path != "proposal.args.amount_minor" or type(value) is not int:
            raise InvalidInput("invalid bound")
    else:
        raise InvalidInput("unknown predicate operation")


def load_policy(path):
    """Load a policy from trusted local configuration."""
    raw = Path(path).read_bytes()
    return validate_policy(parse_json(raw))


def _lookup(path, proposal, context):
    if path.startswith("proposal.args."):
        return proposal["args"].get(path.removeprefix("proposal.args."), ABSENT)
    if path == "proposal.operation":
        return proposal["operation"]
    if path.startswith("origin."):
        return context["origin"].get(path.removeprefix("origin."), ABSENT)
    return context[path.removeprefix("context.")]


def evaluate(policy, proposal, context):
    """Evaluate validated snapshots and return a reproducible decision trace."""
    # Canonical JSON round-trips isolate the evaluation from mutable caller objects.
    from .trace import canonical_bytes

    policy_bytes = canonical_bytes(policy)
    # Validate the serialized snapshot too. A caller could mutate its source
    # objects between the initial traversal and serialization.
    policy = parse_json(policy_bytes)
    proposal = parse_json(canonical_bytes(proposal))
    context = parse_json(canonical_bytes(context))
    _validate_policy_shape(policy)
    _validate_proposal_shape(proposal)
    _validate_context_shape(context, proposal)
    steps = []
    decision, reason = "deny", "DEFAULT_DENY"
    for rule in policy["rules"]:
        observed = []
        for predicate in rule["predicates"]:
            path, op, expected = predicate["path"], predicate["op"], predicate["value"]
            actual = _lookup(path, proposal, context)
            if actual is ABSENT:
                matched = False
            elif op in ("eq", "origin_eq"):
                matched = type(actual) is type(expected) and actual == expected
            elif op == "in":
                matched = actual in expected
            else:
                matched = type(actual) is int and actual <= expected
            observed.append({"path": path, "op": op, "match": matched})
        matched = all(item["match"] for item in observed)
        steps.append({"rule_id": rule["id"], "predicates": observed, "matched": matched})
        if matched:
            decision, reason = rule["effect"], rule["id"]
            break
    trace = {
        "version": "ag-trace/1",
        "proposal_hash": sha256(json.dumps({"proposal": proposal, "context": context}, sort_keys=True,
                                           ensure_ascii=True, separators=(",", ":")).encode()).hexdigest(),
        "policy_hash": sha256(policy_bytes).hexdigest(),
        "decision": decision,
        "reason": reason,
        "steps": steps,
    }
    trace["decision_hash"] = decision_digest(trace)
    return trace
