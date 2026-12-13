"""Bounded audit links verifiable against an independently retained chain head.

This chain is unkeyed. Anyone able to replace both entries and the expected
head can construct a different valid chain. It does not authenticate a policy,
decision, actor, or time.
"""
from hashlib import sha256
from hmac import compare_digest
import re

from .schema import InvalidInput
from .trace import canonical_bytes


GENESIS = "0" * 64
MAX_ENTRIES = 48
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_FIELDS = {"sequence", "prev_hash", "decision_hash", "entry_hash"}


def _valid_hash(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _entry_hash(sequence, prev_hash, decision_hash):
    payload = {
        "sequence": sequence,
        "prev_hash": prev_hash,
        "decision_hash": decision_hash,
    }
    return sha256(canonical_bytes(payload)).hexdigest()


def verify_chain(entries, expected_head):
    """Check links and final head. The caller must protect expected_head separately.

    An empty sequence verifies only against GENESIS. Invalid structure raises
    InvalidInput. A structurally valid sequence with altered links returns False.
    """
    if type(entries) is not list or len(entries) > MAX_ENTRIES:
        raise InvalidInput("audit chain length")
    if not _valid_hash(expected_head):
        raise InvalidInput("invalid expected audit head")
    previous = GENESIS
    for index, entry in enumerate(entries, 1):
        if type(entry) is not dict or set(entry) != _FIELDS:
            raise InvalidInput("invalid audit entry")
        if type(entry["sequence"]) is not int:
            raise InvalidInput("invalid audit sequence")
        if not all(_valid_hash(entry[name]) for name in ("prev_hash", "decision_hash", "entry_hash")):
            raise InvalidInput("invalid audit digest")
        expected = _entry_hash(entry["sequence"], entry["prev_hash"], entry["decision_hash"])
        if (entry["sequence"] != index or not compare_digest(entry["prev_hash"], previous)
                or not compare_digest(entry["entry_hash"], expected)):
            return False
        previous = entry["entry_hash"]
    return compare_digest(previous, expected_head)


def append_entry(entries, decision_hash, expected_head):
    """Return one new link after checking the entire existing chain and anchor."""
    if not _valid_hash(decision_hash):
        raise InvalidInput("invalid decision digest")
    if not verify_chain(entries, expected_head):
        raise InvalidInput("audit chain does not match expected head")
    if len(entries) >= MAX_ENTRIES:
        raise InvalidInput("audit chain is full")
    sequence = len(entries) + 1
    entry_hash = _entry_hash(sequence, expected_head, decision_hash)
    return {
        "sequence": sequence,
        "prev_hash": expected_head,
        "decision_hash": decision_hash,
        "entry_hash": entry_hash,
    }
