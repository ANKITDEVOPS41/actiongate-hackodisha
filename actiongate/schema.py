"""Strict parsing and validation for ActionGate's bounded JSON inputs."""
import json
import re


MAX_BODY = 16_384
MAX_TRACE_BODY = 65_536
MAX_DEPTH = 12
MAX_STRING = 1_024
MIN_INTEGER = -(2**63)
MAX_INTEGER = 2**63 - 1
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,64}\Z", re.ASCII)
CURRENCY = re.compile(r"[A-Z]{3}\Z", re.ASCII)
ORIGINS = {"host", "model", "external"}


class InvalidInput(ValueError):
    """Input did not satisfy the bounded JSON or domain contract."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput("duplicate JSON key")
        result[key] = value
    return result


def _reject_number(_):
    raise InvalidInput("floating-point and non-finite numbers are not allowed")


def _validated_json(value, max_bytes, copy_value):
    """Validate bounded JSON, optionally isolating it from caller mutation."""
    minimum_bytes = 0

    def walk(item, depth):
        nonlocal minimum_bytes
        if depth > MAX_DEPTH:
            raise InvalidInput("JSON nesting too deep")
        if item is None:
            minimum_bytes += 4
        elif type(item) is bool:
            minimum_bytes += 4 if item else 5
        elif type(item) is int:
            if not MIN_INTEGER <= item <= MAX_INTEGER:
                raise InvalidInput("integer out of range")
            minimum_bytes += len(str(item))
        elif type(item) is str:
            if len(item) > MAX_STRING or (not item.isascii() and any(0xD800 <= ord(ch) <= 0xDFFF for ch in item)):
                raise InvalidInput("invalid string")
            # Every scalar takes at least one byte in the JSON string.
            minimum_bytes += len(item) + 2
        elif type(item) is list:
            minimum_bytes += 2 + max(len(item) - 1, 0)
        elif type(item) is dict:
            # Each entry contributes a colon, plus commas between entries.
            minimum_bytes += 2 + len(item) + max(len(item) - 1, 0)
        else:
            raise InvalidInput("unsupported JSON value")

        if minimum_bytes > max_bytes:
            raise InvalidInput("JSON exceeds size limit")
        if type(item) is list:
            if copy_value:
                return [walk(child, depth + 1) for child in item]
            for child in item:
                walk(child, depth + 1)
        elif type(item) is dict:
            copied = {} if copy_value else None
            for key, child in item.items():
                if type(key) is not str:
                    raise InvalidInput("object keys must be strings")
                walk(key, depth + 1)
                result = walk(child, depth + 1)
                if copy_value:
                    copied[key] = result
            if copy_value:
                return copied
        return item

    try:
        snapshot = walk(value, 0)
        encoded = json.dumps(snapshot, sort_keys=copy_value, ensure_ascii=True,
                             separators=(",", ":"), allow_nan=False).encode()
    except (ValueError, RecursionError, UnicodeError, RuntimeError) as exc:
        raise InvalidInput("invalid JSON value") from exc
    if len(encoded) > max_bytes:
        raise InvalidInput("JSON exceeds size limit")
    return snapshot, encoded


def validate_json_value(value, *, max_bytes=MAX_BODY):
    """Validate the restricted JSON domain, including caller-supplied objects."""
    _validated_json(value, max_bytes, False)
    return value


def snapshot_json(value):
    """Return an isolated validated JSON copy and its canonical bytes."""
    return _validated_json(value, MAX_BODY, True)


def parse_json(raw):
    """Decode at most 16 KiB of UTF-8 JSON without duplicate or exotic values."""
    return _parse_json(raw, MAX_BODY)


def parse_trace_json(raw):
    """Decode an exported decision trace, capped separately at 64 KiB."""
    return _parse_json(raw, MAX_TRACE_BODY)


def _parse_json(raw, max_bytes):
    if not isinstance(raw, (bytes, str)):
        raise InvalidInput("JSON must be bytes or text")
    try:
        encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
        if len(encoded) > max_bytes:
            raise InvalidInput("JSON exceeds size limit")
        value = json.loads(
            encoded.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
        return validate_json_value(value, max_bytes=max_bytes)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise InvalidInput("invalid JSON") from exc


def _exact_keys(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise InvalidInput("unexpected or missing fields")


def _identifier(value):
    if type(value) is not str or IDENTIFIER.fullmatch(value) is None:
        raise InvalidInput("invalid identifier")


def validate_proposal(proposal):
    validate_json_value(proposal)
    return _validate_proposal_shape(proposal)


def _validate_proposal_shape(proposal):
    _exact_keys(proposal, ("version", "operation", "args"), ("note",))
    if proposal["version"] != "ag-proposal/1":
        raise InvalidInput("unsupported proposal version")
    if "note" in proposal and (type(proposal["note"]) is not str or len(proposal["note"]) > 512):
        raise InvalidInput("invalid note")
    args = proposal["args"]
    operation = proposal["operation"]
    if operation == "refund.create":
        _exact_keys(args, ("amount_minor", "currency", "destination"))
        amount = args["amount_minor"]
        if type(amount) is not int or not 0 <= amount <= 100_000_000:
            raise InvalidInput("invalid amount")
        if type(args["currency"]) is not str or CURRENCY.fullmatch(args["currency"]) is None:
            raise InvalidInput("invalid currency")
        _identifier(args["destination"])
    elif operation == "ticket.update":
        _exact_keys(args, ("ticket_id", "status"))
        _identifier(args["ticket_id"])
        if type(args["status"]) is not str or args["status"] not in {"open", "resolved", "pending"}:
            raise InvalidInput("invalid status")
    else:
        raise InvalidInput("unsupported operation")
    return proposal


def validate_context(context, proposal):
    validate_json_value(context)
    validate_proposal(proposal)
    return _validate_context_shape(context, proposal)


def _validate_context_shape(context, proposal):
    _exact_keys(context, ("principal", "tenant", "origin", "host_values"))
    _identifier(context["principal"])
    _identifier(context["tenant"])
    fields = (
        ("amount_minor", "destination") if proposal["operation"] == "refund.create"
        else ("ticket_id", "status")
    )
    keys = {f"args.{field}" for field in fields}
    origin = context["origin"]
    host_values = context["host_values"]
    if type(origin) is not dict or set(origin) != keys:
        raise InvalidInput("missing or unexpected provenance")
    if any(type(origin[key]) is not str or origin[key] not in ORIGINS for key in keys):
        raise InvalidInput("invalid provenance")
    host_keys = {key for key in keys if origin[key] == "host"}
    if type(host_values) is not dict or set(host_values) != host_keys:
        raise InvalidInput("missing or unexpected host values")
    for key in host_keys:
        actual = proposal["args"][key.removeprefix("args.")]
        if type(host_values[key]) is not type(actual) or host_values[key] != actual:
            raise InvalidInput("host value mismatch")
    return context
