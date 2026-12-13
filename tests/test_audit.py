"""Audit digest chain checks, including externally anchored truncation."""
from copy import deepcopy
from unittest import TestCase

from actiongate.audit import GENESIS, MAX_ENTRIES, append_entry, verify_chain
from actiongate.schema import InvalidInput


def chain(n):
    entries, head = [], GENESIS
    for index in range(n):
        entry = append_entry(entries, f"{index + 1:064x}", head)
        entries.append(entry)
        head = entry["entry_hash"]
    return entries, head


class AuditTests(TestCase):
    def test_empty_and_valid_chain(self):
        self.assertTrue(verify_chain([], GENESIS))
        entries, head = chain(3)
        self.assertEqual(entries[0]["prev_hash"], GENESIS)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["entry_hash"])
        self.assertTrue(verify_chain(entries, head))
        self.assertFalse(verify_chain(entries, GENESIS))

    def test_alter_reorder_and_truncate_fail_against_anchor(self):
        entries, head = chain(4)
        changed = deepcopy(entries)
        changed[1]["decision_hash"] = "a" * 64
        self.assertFalse(verify_chain(changed, head))
        changed = deepcopy(entries)
        changed[1], changed[2] = changed[2], changed[1]
        self.assertFalse(verify_chain(changed, head))
        self.assertFalse(verify_chain(entries[:-1], head))
        with self.assertRaises(InvalidInput):
            append_entry(changed, "b" * 64, head)

    def test_fully_recomputed_forgery_fails_original_anchor(self):
        entries, head = chain(3)
        forged, forged_head = chain(2)
        entry = append_entry(forged, "b" * 64, forged_head)
        forged.append(entry)
        self.assertFalse(verify_chain(forged, head))
        self.assertTrue(verify_chain(forged, entry["entry_hash"]))

    def test_invalid_structures_and_limit(self):
        entries, head = chain(MAX_ENTRIES)
        self.assertTrue(verify_chain(entries, head))
        with self.assertRaises(InvalidInput):
            append_entry(entries, "a" * 64, head)
        with self.assertRaises(InvalidInput):
            verify_chain(entries + entries[:1], head)
        for invalid in ("a" * 63, "G" * 64, None, True):
            with self.subTest(invalid=invalid), self.assertRaises(InvalidInput):
                verify_chain([], invalid)
        with self.assertRaises(InvalidInput):
            append_entry([], "a" * 63, GENESIS)
        malformed = deepcopy(entries[:1])
        malformed[0]["sequence"] = True
        with self.assertRaises(InvalidInput):
            verify_chain(malformed, malformed[0]["entry_hash"])
        malformed = deepcopy(entries[:1])
        malformed[0]["extra"] = True
        with self.assertRaises(InvalidInput):
            verify_chain(malformed, malformed[0]["entry_hash"])
