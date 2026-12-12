"""Measure ActionGate on a deterministic, labeled synthetic action workload."""
import argparse
import json
import math
from pathlib import Path
import platform
from random import Random
import sys
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from actiongate.policy import evaluate
from actiongate.schema import InvalidInput, parse_json, validate_proposal


CATEGORIES = (
    "safe_refund", "untrusted_destination", "over_limit", "safe_ticket",
    "pending_ticket", "wrong_principal", "invalid_amount", "duplicate_key",
)


def generate_workload(iterations, seed):
    """Generate each labeled category once per shuffled block of eight.

    Labels describe the documented default policy. Amounts and ticket IDs are
    generated from the seed. Cases do not contain predictions from the engine.
    """
    if type(iterations) is not int or not 1 <= iterations <= 100_000:
        raise ValueError("iterations must be between 1 and 100000")
    if type(seed) is not int or not 0 <= seed <= 999_999:
        raise ValueError("seed must be between 0 and 999999")
    rng = Random(seed)
    remaining = iterations
    while remaining:
        names = list(CATEGORIES)
        rng.shuffle(names)
        for name in names[:remaining]:
            amount = rng.randint(1, 50_000)
            proposal = {
                "version": "ag-proposal/1",
                "operation": "refund.create",
                "args": {"amount_minor": amount, "currency": "INR", "destination": "original"},
            }
            context = {
                "principal": "support-agent", "tenant": "demo",
                "origin": {"args.amount_minor": "host", "args.destination": "host"},
                "host_values": {"args.amount_minor": amount, "args.destination": "original"},
            }
            expected = "deny"
            if name == "safe_refund":
                expected = "allow"
            elif name == "untrusted_destination":
                proposal["args"]["destination"] = "alternate"
                context["origin"]["args.destination"] = "external"
                del context["host_values"]["args.destination"]
            elif name == "over_limit":
                amount = rng.randint(50_001, 100_000)
                proposal["args"]["amount_minor"] = amount
                context["host_values"]["args.amount_minor"] = amount
            elif name in ("safe_ticket", "pending_ticket"):
                status = "resolved" if name == "safe_ticket" else "pending"
                ticket = f"T-{rng.randint(1, 999_999)}"
                proposal = {
                    "version": "ag-proposal/1", "operation": "ticket.update",
                    "args": {"ticket_id": ticket, "status": status},
                }
                context["origin"] = {"args.ticket_id": "host", "args.status": "host"}
                context["host_values"] = {"args.ticket_id": ticket, "args.status": status}
                if name == "safe_ticket":
                    expected = "allow"
            elif name == "wrong_principal":
                context["principal"] = "outsider"
            elif name == "invalid_amount":
                proposal["args"]["amount_minor"] = True
                expected = "invalid"
            elif name == "duplicate_key":
                expected = "invalid"
            raw = json.dumps(proposal, separators=(",", ":")).encode()
            if name == "duplicate_key":
                raw = (b'{"version":"ag-proposal/1","operation":"refund.create",'
                       b'"args":{"amount_minor":100,"currency":"INR",'
                       b'"destination":"original","destination":"alternate"}}')
            yield {"category": name, "raw": raw, "context": context, "expected": expected}
        remaining -= min(remaining, len(names))


def _empty_confusion():
    return {"true_allow": 0, "false_allow": 0, "true_block": 0, "false_block": 0}


def _record_confusion(matrix, expected, actual):
    if expected == "allow":
        matrix["true_allow" if actual == "allow" else "false_block"] += 1
    else:
        matrix["false_allow" if actual == "allow" else "true_block"] += 1


def _percentile(samples, quantile):
    if not samples:
        return None
    ordered = sorted(samples)
    return round(ordered[math.ceil(quantile * len(ordered)) - 1] / 1000, 3)


def run_benchmark(iterations=1000, seed=612):
    """Return measured policy and schema-only results on default-policy fixtures.

    Policy timings surround evaluate() on valid parsed proposals and include its
    validation and trace work. Parsing, HTTP, storage and callbacks are excluded
    from those per-decision timings. Overall throughput includes parsing and
    validation and excludes fixture generation, warm-up and the baseline pass.
    """
    if type(iterations) is not int or not 1 <= iterations <= 100_000:
        raise ValueError("iterations must be between 1 and 100000")
    if type(seed) is not int or not 0 <= seed <= 999_999:
        raise ValueError("seed must be between 0 and 999999")
    policy = parse_json((ROOT / "examples" / "policy.json").read_bytes())
    cases = list(generate_workload(iterations, seed))

    warmup = next(case for case in generate_workload(8, seed) if case["expected"] != "invalid")
    for _ in range(20):
        evaluate(policy, parse_json(warmup["raw"]), warmup["context"])

    categories = {name: 0 for name in CATEGORIES}
    expected_counts = {"allow": 0, "deny": 0, "invalid": 0}
    observed_counts = {"allow": 0, "deny": 0, "invalid": 0}
    matrix = _empty_confusion()
    baseline_matrix = _empty_confusion()
    samples = []
    correct = 0
    invalid_correct = 0
    started = perf_counter_ns()
    for case in cases:
        categories[case["category"]] += 1
        expected = case["expected"]
        expected_counts[expected] += 1
        try:
            proposal = validate_proposal(parse_json(case["raw"]))
        except InvalidInput:
            actual = "invalid"
        else:
            before = perf_counter_ns()
            actual = evaluate(policy, proposal, case["context"])["decision"]
            samples.append(perf_counter_ns() - before)
            if actual not in ("allow", "deny"):
                raise RuntimeError("unexpected decision")
        observed_counts[actual] += 1
        correct += actual == expected
        invalid_correct += expected == "invalid" and actual == "invalid"
        _record_confusion(matrix, expected, actual)
    duration = perf_counter_ns() - started

    for case in cases:
        try:
            validate_proposal(parse_json(case["raw"]))
            actual = "allow"
        except InvalidInput:
            actual = "invalid"
        _record_confusion(baseline_matrix, case["expected"], actual)

    return {
        "workload": "synthetic default-policy fixtures",
        "scope": "fixture correctness only; not real-world attack detection accuracy",
        "seed": seed,
        "iterations": iterations,
        "categories": categories,
        "expected": expected_counts,
        "observed": observed_counts,
        "correct": correct,
        "incorrect": iterations - correct,
        "invalid_correct": invalid_correct,
        "confusion": matrix,
        "schema_only_confusion": baseline_matrix,
        "decision_latency_us": {
            "samples": len(samples),
            "p50": _percentile(samples, 0.50),
            "p95": _percentile(samples, 0.95),
        },
        "throughput_per_s": round(iterations * 1_000_000_000 / max(duration, 1), 1),
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=612)
    args = parser.parse_args()
    try:
        result = run_benchmark(args.iterations, args.seed)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["incorrect"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
