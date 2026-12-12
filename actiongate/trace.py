"""Canonical decision digests for reproducibility, not authentication."""
from hashlib import sha256
import hmac
import json
import re

from .schema import InvalidInput, validate_json_value


TRACE_FIELDS = ("version", "proposal_hash", "policy_hash", "decision", "reason", "steps")


def canonical_bytes(value):
    validate_json_value(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return sha256(canonical_bytes(value)).hexdigest()


def decision_digest(payload):
    """Hash a bounded generated trace, which can be larger than a single input."""
    if type(payload) is not dict or set(payload) != set(TRACE_FIELDS):
        raise InvalidInput("invalid trace")
    if payload["version"] != "ag-trace/1" or payload["decision"] not in ("allow", "deny"):
        raise InvalidInput("invalid trace decision")
    if type(payload["reason"]) is not str or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", payload["reason"]) is None:
        raise InvalidInput("invalid trace reason")
    for name in ("proposal_hash", "policy_hash"):
        if type(payload[name]) is not str or re.fullmatch(r"[0-9a-f]{64}", payload[name]) is None:
            raise InvalidInput("invalid input digest")
    steps = payload["steps"]
    if type(steps) is not list or len(steps) > 32:
        raise InvalidInput("invalid trace steps")
    for step in steps:
        if type(step) is not dict or set(step) != {"rule_id", "predicates", "matched"}:
            raise InvalidInput("invalid trace step")
        if type(step["rule_id"]) is not str or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", step["rule_id"]) is None:
            raise InvalidInput("invalid rule ID")
        if type(step["matched"]) is not bool or type(step["predicates"]) is not list or len(step["predicates"]) > 8:
            raise InvalidInput("invalid trace predicates")
        for item in step["predicates"]:
            if (type(item) is not dict or set(item) != {"path", "op", "match"} or
                    type(item["path"]) is not str or len(item["path"]) > 64 or
                    type(item["op"]) is not str or len(item["op"]) > 16 or
                    type(item["match"]) is not bool):
                raise InvalidInput("invalid predicate result")
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > 65536:
        raise InvalidInput("trace exceeds size limit")
    return sha256(encoded).hexdigest()


def verify_trace(trace):
    """Return whether the included deterministic fields match the recorded digest."""
    try:
        if (type(trace) is not dict or trace.get("version") != "ag-trace/1" or
                set(trace) - set(TRACE_FIELDS) - {"decision_hash", "simulation", "elapsed_us"}):
            return False
        recorded = trace.get("decision_hash")
        if type(recorded) is not str or re.fullmatch(r"[0-9a-f]{64}", recorded) is None:
            return False
        if trace.get("decision") not in ("allow", "deny") or type(trace.get("reason")) is not str:
            return False
        for field in ("proposal_hash", "policy_hash"):
            value = trace.get(field)
            if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
                return False
        if type(trace.get("steps")) is not list:
            return False
        payload = {key: trace[key] for key in TRACE_FIELDS}
        return hmac.compare_digest(recorded, decision_digest(payload))
    except (InvalidInput, KeyError, TypeError, ValueError):
        return False
