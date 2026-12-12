"""Measure the M0 strict parser; no policy engine is included in this milestone."""
import argparse
import math
from pathlib import Path
import platform
import sys
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from actiongate.schema import InvalidInput, parse_json, validate_proposal


VALID = b'{"version":"ag-proposal/1","operation":"refund.create","args":{"amount_minor":42000,"currency":"INR","destination":"original"}}'
INVALID = b'{"version":"ag-proposal/1","operation":"refund.create","args":{"destination":"x","destination":"y"}}'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=612, help="Accepted for the later deterministic workload")
    args = parser.parse_args()
    if not 1 <= args.iterations <= 100_000:
        parser.error("iterations must be between 1 and 100000")
    for _ in range(50):
        validate_proposal(parse_json(VALID))
    samples = []
    correct = 0
    start = perf_counter_ns()
    for index in range(args.iterations):
        raw = VALID if index % 2 == 0 else INVALID
        before = perf_counter_ns()
        try:
            validate_proposal(parse_json(raw))
            accepted = True
        except InvalidInput:
            accepted = False
        samples.append(perf_counter_ns() - before)
        if accepted != (index % 2 == 0):
            raise RuntimeError("parser classification mismatch")
        correct += 1
    elapsed = perf_counter_ns() - start
    samples.sort()
    p50, p95 = (samples[math.ceil(q * len(samples)) - 1] / 1000 for q in (0.5, 0.95))
    print(f"M0 strict JSON parser and proposal validation; Python {platform.python_version()} {platform.system()}")
    print(f"Cases {correct}/{args.iterations}; alternating valid and duplicate-key inputs")
    print(f"Latency p50 {p50:.2f} µs, p95 {p95:.2f} µs; throughput {args.iterations * 1e9 / elapsed:.1f} cases/s")


if __name__ == "__main__":
    main()
