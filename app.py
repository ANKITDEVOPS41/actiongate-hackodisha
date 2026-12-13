"""Bounded, simulation-only WSGI API for the ActionGate lab."""
import json
import logging
import os
from pathlib import Path
from threading import Lock
from time import perf_counter_ns
from wsgiref.simple_server import make_server

from actiongate.audit import append_entry, verify_chain
from actiongate.policy import evaluate, load_policy, validate_policy
from actiongate.scenarios import ATTACKS, attack, model_context, public_scenarios, scenario
from actiongate.schema import InvalidInput, MAX_BODY, parse_json, validate_proposal
from scripts.benchmark import run_benchmark


ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}
DEFAULT_POLICY = load_policy(ROOT / "examples" / "policy.json")
BENCHMARK_LOCK = Lock()
LOG = logging.getLogger("actiongate")


class ApiError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _body(environ):
    content_type = environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise ApiError("415 Unsupported Media Type", "content_type")
    if environ.get("HTTP_TRANSFER_ENCODING"):
        raise ApiError("400 Bad Request", "invalid_input")
    try:
        size = int(environ.get("CONTENT_LENGTH", ""))
    except ValueError:
        raise ApiError("400 Bad Request", "invalid_input") from None
    if size < 0:
        raise ApiError("400 Bad Request", "invalid_input")
    if size > MAX_BODY:
        raise ApiError("413 Payload Too Large", "too_large")
    raw = environ["wsgi.input"].read(size)
    if len(raw) != size:
        raise ApiError("400 Bad Request", "invalid_input")
    data = parse_json(raw)
    if type(data) is not dict:
        raise InvalidInput("object required")
    return data


def _policy(data):
    policy = data.get("policy", DEFAULT_POLICY)
    validate_policy(policy)
    return policy


def _decision(policy, proposal, context):
    started = perf_counter_ns()
    trace = evaluate(policy, proposal, context)
    elapsed_us = (perf_counter_ns() - started) // 1000
    simulated = None
    if trace["decision"] == "allow":
        simulated = {"effect": "would_create_refund" if proposal["operation"] == "refund.create"
                     else "would_update_ticket"}
    return {"trace": trace, "proposal": proposal, "origin": context["origin"],
            "simulation": simulated, "elapsed_us": elapsed_us}


def _evaluate(data):
    fields = set(data)
    if fields - {"scenario_id", "proposal", "policy"} or ("scenario_id" in fields) == ("proposal" in fields):
        raise InvalidInput("expected one proposal or scenario")
    policy = _policy(data)
    if "scenario_id" in data:
        if type(data["scenario_id"]) is not str:
            raise InvalidInput("invalid scenario")
        proposal, context = scenario(data["scenario_id"])
    else:
        proposal = validate_proposal(data["proposal"])
        context = model_context(proposal)
    return _decision(policy, proposal, context)


def _attack(data):
    if set(data) - {"attack_id", "policy"} or type(data.get("attack_id")) is not str:
        raise InvalidInput("invalid attack")
    policy = _policy(data)
    attack_id = data["attack_id"]
    proposal, context = attack(attack_id)
    try:
        if type(proposal) is str:
            parsed = parse_json(proposal)
        else:
            parsed = proposal
        validate_proposal(parsed)
    except InvalidInput:
        return {"attack_id": attack_id, "outcome": "invalid_input", "status": 400,
                "proposal": proposal, "origin": context["origin"]}
    result = _decision(policy, parsed, context)
    result["attack_id"] = attack_id
    return result


def _benchmark(data):
    if set(data) != {"iterations"} or type(data["iterations"]) is not int or not 1 <= data["iterations"] <= 500:
        raise InvalidInput("invalid iterations")
    if not BENCHMARK_LOCK.acquire(blocking=False):
        raise ApiError("429 Too Many Requests", "busy")
    try:
        return run_benchmark(data["iterations"], 612)
    finally:
        BENCHMARK_LOCK.release()


def _audit(data, operation):
    if set(data) != ({"entries", "expected_head", "decision_hash"} if operation == "append"
                     else {"entries", "expected_head"}):
        raise InvalidInput("invalid audit request")
    if operation == "append":
        return {"entry": append_entry(data["entries"], data["decision_hash"], data["expected_head"])}
    return {"valid": verify_chain(data["entries"], data["expected_head"])}


def application(environ, start_response):
    status, mime, extra = "200 OK", "application/json", []
    path = environ.get("PATH_INFO", "")
    method = environ.get("REQUEST_METHOD", "")
    routes = {"/api/evaluate": _evaluate, "/api/attack": _attack, "/api/benchmark": _benchmark,
              "/api/audit/append": lambda data: _audit(data, "append"),
              "/api/audit/verify": lambda data: _audit(data, "verify")}
    try:
        allowed = "POST" if path in routes else "GET"
        if method != allowed:
            raise ApiError("405 Method Not Allowed", "method")
        if method == "POST":
            data = _json(routes[path](_body(environ)))
        elif environ.get("CONTENT_LENGTH", "") not in ("", "0") or environ.get("HTTP_TRANSFER_ENCODING"):
            raise ApiError("400 Bad Request", "invalid_input")
        elif path == "/healthz":
            data = _json({"ok": True, "mode": "simulation"})
        elif path == "/api/scenarios":
            data = _json({"scenarios": public_scenarios(), "attacks": ATTACKS, "policy": DEFAULT_POLICY})
        elif path in ASSETS:
            name, mime = ASSETS[path]
            data = (ROOT / "static" / name).read_bytes()
        else:
            raise ApiError("404 Not Found", "route")
    except ApiError as error:
        status, mime = error.status, "application/json"
        data = _json({"error": error.code})
        if status.startswith("405"):
            extra.append(("Allow", allowed))
    except InvalidInput:
        status, mime = "400 Bad Request", "application/json"
        data = _json({"error": "invalid_input"})
    except Exception:
        LOG.exception("Unable to complete request")
        status, mime = "500 Internal Server Error", "application/json"
        data = _json({"error": "internal"})
    headers = [
        ("Content-Type", mime + "; charset=utf-8"),
        ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
         "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    ]
    start_response(status, headers + extra)
    return [data]


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    with make_server("127.0.0.1", port, application) as server:
        print(f"ActionGate  http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
