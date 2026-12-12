"""SQLite reservation ledger for action idempotency on one persistent filesystem."""
import sqlite3
from pathlib import Path


class IdempotencyConflict(Exception):
    """A key was reused with different proposal, context, or policy."""


class ActionInProgress(Exception):
    """The action has a reservation whose final outcome is unresolved."""


class OutcomeUnknown(Exception):
    """The external effect may have occurred and must be reconciled."""


class Ledger:
    def __init__(self, path):
        if not isinstance(path, (str, bytes)) and not hasattr(path, "__fspath__"):
            raise ValueError("ledger path must be a filesystem path")
        if str(path) == ":memory:":
            raise ValueError("a persistent SQLite database path is required")
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect()
        try:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS reservations (
                    tenant TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    action_key TEXT NOT NULL,
                    proposal_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('reserved', 'completed', 'unknown')),
                    result BLOB,
                    PRIMARY KEY (tenant, principal, action_key)
                )
            """)
        finally:
            connection.close()

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def reserve(self, tenant, principal, key, proposal_hash, policy_hash):
        """Reserve an action, or return its stored completed result bytes."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT proposal_hash, policy_hash, state, result FROM reservations "
                "WHERE tenant = ? AND principal = ? AND action_key = ?",
                (tenant, principal, key),
            ).fetchone()
            if row is not None:
                if row[0] != proposal_hash or row[1] != policy_hash:
                    raise IdempotencyConflict("key is bound to different input")
                if row[2] == "reserved":
                    raise ActionInProgress("existing action is reserved")
                if row[2] == "unknown":
                    raise OutcomeUnknown("existing action requires reconciliation")
                result = bytes(row[3])
                connection.commit()
                return result

            connection.execute(
                "INSERT INTO reservations "
                "(tenant, principal, action_key, proposal_hash, policy_hash, state, result) "
                "VALUES (?, ?, ?, ?, ?, 'reserved', NULL)",
                (tenant, principal, key, proposal_hash, policy_hash),
            )
            connection.commit()
            return None
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def complete(self, tenant, principal, key, result):
        """Record a completed action after the callback and result validation."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                "UPDATE reservations SET state = 'completed', result = ? "
                "WHERE tenant = ? AND principal = ? AND action_key = ? AND state = 'reserved'",
                (result, tenant, principal, key),
            ).rowcount
            if updated != 1:
                raise RuntimeError("reservation is not active")
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def mark_unknown(self, tenant, principal, key):
        """Best-effort marking; a retained reservation is also unresolved."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "UPDATE reservations SET state = 'unknown' "
                "WHERE tenant = ? AND principal = ? AND action_key = ? AND state = 'reserved'",
                (tenant, principal, key),
            )
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()
