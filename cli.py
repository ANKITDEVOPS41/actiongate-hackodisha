"""Evaluate a tool proposal or check trace consistency without executing actions."""
import argparse
import json
from pathlib import Path
import sys

from actiongate.policy import evaluate, load_policy
from actiongate.schema import InvalidInput, MAX_BODY, MAX_TRACE_BODY, parse_json, parse_trace_json
from actiongate.trace import verify_trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("evaluate")
    check.add_argument("--policy", required=True)
    check.add_argument("--context", required=True)
    commands.add_parser("verify")
    args = parser.parse_args()
    if args.command == "verify":
        data = parse_trace_json(sys.stdin.buffer.read(MAX_TRACE_BODY + 1))
        verified = verify_trace(data)
        print(json.dumps({"valid": verified}, separators=(",", ":")))
        return 0 if verified else 3
    data = parse_json(sys.stdin.buffer.read(MAX_BODY + 1))
    context = parse_json(Path(args.context).read_bytes())
    trace = evaluate(load_policy(args.policy), data, context)
    print(json.dumps(trace, sort_keys=True, separators=(",", ":")))
    return 0 if trace["decision"] == "allow" else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (InvalidInput, OSError, ValueError):
        print('{"error":"invalid_input"}')
        sys.exit(2)
