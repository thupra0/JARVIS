"""Authenticated SQLite reference adapter with external anti-rollback anchoring.

This is a protocol-backed reference implementation. Production use requires a
service-scoped Windows key provider and a genuinely non-rollbackable external
monotonic anchor. The in-memory test providers are not production security.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Protocol

from guardian.contracts import PersistedGuardianState
from guardian.sqlite_backup import (
    _validate_database,
    _validated_path,
    create_verified_backup,
    restore_verified_backup,
)
from guardian.sqlite_repository import SQLiteGuardianRepository


_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_INTEGRITY_SCHEMA_VERSION = 1


@dataclass(frozen=True, slots=True)
class AnchorCheckpoint:
    counter: int
    digest: str

    def __post_init__(self) -> None:
        if type(self.counter) is not int or self.counter < 0:
            raise ValueError("anchor counter must be a non-negative integer")
        if type(self.digest) is not str or not _HEX_64.fullmatch(self.digest):
            raise ValueError("anchor digest must be a lowercase SHA-256 hex digest")


class GuardianIntegrityKeyProvider(Protocol):
    """Production implementation must keep key material outside the database."""

    def get_key(self) -> bytes:
        ...


class GuardianMonotonicAnchor(Protocol):
    """Production implementation must be external to rollbackable SQLite data."""

    def read(self) -> AnchorCheckpoint | None:
        ...

    def initialize_if_empty(self, *, counter: int, digest: str) -> bool:
        ...

    def advance(self, *, expected_counter: int, new_counter: int, digest: str) -> bool:
        ...


class AuthenticatedSQLiteGuardianRepository(SQLiteGuardianRepository):
    _supports_authenticated_schema = True

    """SQLite repository with keyed state/audit integrity and external anchoring.

    The anchor is advanced inside the SQLite transaction before COMMIT. If the
    transaction subsequently fails or the process crashes, the anchor may be
    ahead of the database. That mismatch deliberately fails closed on the next
    read; availability is sacrificed rather than accepting rollback/ambiguity.
    """

    def __init__(
        self,
        database_path,
        *,
        key_provider: GuardianIntegrityKeyProvider,
        monotonic_anchor: GuardianMonotonicAnchor,
        busy_timeout_ms: int = 3000,
    ) -> None:
        if not callable(getattr(key_provider, "get_key", None)):
            raise TypeError("key_provider must expose get_key()")
        for name in ("read", "initialize_if_empty", "advance"):
            if not callable(getattr(monotonic_anchor, name, None)):
                raise TypeError("monotonic_anchor must expose read/initialize_if_empty/advance")
        self._key_provider = key_provider
        self._monotonic_anchor = monotonic_anchor
        super().__init__(database_path, busy_timeout_ms=busy_timeout_ms)

    def _create_schema(self) -> None:
        super()._create_schema()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                # The subclass opens a second connection after the base schema
                # transaction; re-check under this write lock before mutation.
                self._assert_safe_schema(connection)
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS guardian_integrity (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        schema_version INTEGER NOT NULL CHECK (schema_version = 1),
                        revision INTEGER NOT NULL CHECK (revision >= 0),
                        state_mac TEXT NOT NULL CHECK (length(state_mac) = 64),
                        audit_head_mac TEXT NOT NULL CHECK (length(audit_head_mac) = 64),
                        checkpoint_digest TEXT NOT NULL CHECK (length(checkpoint_digest) = 64)
                    )
                    """
                )
                self._assert_safe_schema(connection)
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        finally:
            connection.close()

    def _key(self) -> bytes:
        key = self._key_provider.get_key()
        if type(key) is not bytes or not 32 <= len(key) <= 4096:
            raise ValueError("Guardian integrity key must be 32 to 4096 bytes")
        return key

    @staticmethod
    def _canonical_bytes(value: dict) -> bytes:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")

    def _calculate_integrity(
        self, connection: sqlite3.Connection, key: bytes
    ) -> tuple[int, str, str, str]:
        state_row = connection.execute(
            """
            SELECT schema_version, state, epoch, revision, runtime_id, updated_utc
            FROM guardian_state WHERE singleton = 1
            """
        ).fetchone()
        if state_row is None:
            raise ValueError("cannot authenticate an absent Guardian state row")

        state_payload = {
            "schema_version": state_row["schema_version"],
            "state": state_row["state"],
            "epoch": state_row["epoch"],
            "revision": state_row["revision"],
            "runtime_id": state_row["runtime_id"],
            "updated_utc": state_row["updated_utc"],
        }
        state_mac = hmac.new(
            key,
            b"JARVIS-GUARDIAN-STATE-v1\0" + self._canonical_bytes(state_payload),
            hashlib.sha256,
        ).hexdigest()

        previous = bytes(32)
        audit_rows = connection.execute(
            """
            SELECT sequence, schema_version, event_type, epoch, state,
                   request_id, operation_id, reason_code, action_epoch, created_utc,
                   runtime_id, canonical_action_digest, challenge_digest,
                   reconciliation_outcome, authorization_id
            FROM guardian_audit ORDER BY sequence ASC
            """
        )
        # Stream the append-only history. Verification remains O(n) time, but
        # memory use no longer scales with the number of audit events.
        for row in audit_rows:
            event_payload = {
                "sequence": row["sequence"],
                "schema_version": row["schema_version"],
                "event_type": row["event_type"],
                "epoch": row["epoch"],
                "state": row["state"],
                "request_id": row["request_id"],
                "operation_id": row["operation_id"],
                "reason_code": row["reason_code"],
                "action_epoch": row["action_epoch"],
                "created_utc": row["created_utc"],
            }
            # Included only when present, so rows written before these columns
            # existed keep their MAC. Adding or removing a value changes it.
            for column in (
                "runtime_id", "canonical_action_digest", "challenge_digest",
                "reconciliation_outcome", "authorization_id",
            ):
                if row[column] is not None:
                    event_payload[column] = row[column]
            previous = hmac.new(
                key,
                b"JARVIS-GUARDIAN-AUDIT-v1\0"
                + previous
                + self._canonical_bytes(event_payload),
                hashlib.sha256,
            ).digest()
        audit_head_mac = previous.hex()

        revision = state_row["revision"]
        checkpoint_payload = (
            b"JARVIS-GUARDIAN-CHECKPOINT-v1\0"
            + str(revision).encode("ascii")
            + b"\0"
            + bytes.fromhex(state_mac)
            + bytes.fromhex(audit_head_mac)
        )
        checkpoint_digest = hmac.new(
            key, checkpoint_payload, hashlib.sha256
        ).hexdigest()
        return revision, state_mac, audit_head_mac, checkpoint_digest

    def _write_integrity(
        self,
        connection: sqlite3.Connection,
        *,
        expected_revision: int | None,
    ) -> None:
        key = self._key()
        revision, state_mac, audit_head_mac, checkpoint_digest = (
            self._calculate_integrity(connection, key)
        )
        connection.execute(
            """
            INSERT INTO guardian_integrity (
                singleton, schema_version, revision,
                state_mac, audit_head_mac, checkpoint_digest
            ) VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(singleton) DO UPDATE SET
                schema_version=excluded.schema_version,
                revision=excluded.revision,
                state_mac=excluded.state_mac,
                audit_head_mac=excluded.audit_head_mac,
                checkpoint_digest=excluded.checkpoint_digest
            """,
            (
                _INTEGRITY_SCHEMA_VERSION,
                revision,
                state_mac,
                audit_head_mac,
                checkpoint_digest,
            ),
        )

        # This external advance is intentionally fail-closed if SQLite later
        # rolls back or crashes before COMMIT.
        if expected_revision is None:
            advanced = self._monotonic_anchor.initialize_if_empty(
                counter=revision, digest=checkpoint_digest
            )
        else:
            if revision != expected_revision + 1:
                raise ValueError("authenticated repository revision must advance once")
            advanced = self._monotonic_anchor.advance(
                expected_counter=expected_revision,
                new_counter=revision,
                digest=checkpoint_digest,
            )
        if advanced is not True:
            raise RuntimeError("Guardian monotonic anti-rollback anchor refused advancement")

    def _on_initialize_transaction(
        self,
        connection: sqlite3.Connection,
        record: PersistedGuardianState,
        event,
    ) -> None:
        self._write_integrity(connection, expected_revision=None)

    def _on_commit_transaction(
        self,
        connection: sqlite3.Connection,
        new_state: PersistedGuardianState,
        event,
        *,
        expected_revision: int,
    ) -> None:
        self._write_integrity(connection, expected_revision=expected_revision)

    def _verify_integrity(
        self,
        connection: sqlite3.Connection,
        record: PersistedGuardianState | None,
    ) -> None:
        integrity_row = connection.execute(
            """
            SELECT schema_version, revision, state_mac, audit_head_mac, checkpoint_digest
            FROM guardian_integrity WHERE singleton = 1
            """
        ).fetchone()
        anchor = self._monotonic_anchor.read()

        if record is None:
            if integrity_row is not None or anchor is not None:
                raise ValueError("authenticated metadata exists without Guardian state")
            return
        if integrity_row is None:
            raise ValueError("authenticated Guardian integrity metadata is missing")
        if integrity_row["schema_version"] != _INTEGRITY_SCHEMA_VERSION:
            raise ValueError("unsupported Guardian integrity metadata version")

        revision, state_mac, audit_head_mac, checkpoint_digest = (
            self._calculate_integrity(connection, self._key())
        )
        if integrity_row["revision"] != record.revision or revision != record.revision:
            raise ValueError("Guardian integrity revision mismatch")
        if not hmac.compare_digest(integrity_row["state_mac"], state_mac):
            raise ValueError("Guardian state authentication failed")
        if not hmac.compare_digest(integrity_row["audit_head_mac"], audit_head_mac):
            raise ValueError("Guardian audit-chain authentication failed")
        if not hmac.compare_digest(integrity_row["checkpoint_digest"], checkpoint_digest):
            raise ValueError("Guardian checkpoint authentication failed")
        if (
            type(anchor) is not AnchorCheckpoint
            or anchor.counter != record.revision
            or not hmac.compare_digest(anchor.digest, checkpoint_digest)
        ):
            raise ValueError("Guardian anti-rollback anchor mismatch")

    def verify_integrity(self) -> PersistedGuardianState | None:
        connection = self._connect()
        try:
            self._quick_check(connection)
            record = self._read_state_record(connection)
            self._verify_integrity(connection, record)
            return record
        finally:
            connection.close()


def create_authenticated_backup(
    repository: AuthenticatedSQLiteGuardianRepository,
    destination,
):
    """Create and re-verify a backup against the current external anchor."""
    if type(repository) is not AuthenticatedSQLiteGuardianRepository:
        raise TypeError("repository must be an AuthenticatedSQLiteGuardianRepository")
    current_state = repository.verify_integrity()
    if current_state is None:
        raise ValueError("cannot back up an uninitialized Guardian database")
    backup_path = create_verified_backup(repository.database_path, destination)
    probe = AuthenticatedSQLiteGuardianRepository(
        backup_path,
        key_provider=repository._key_provider,
        monotonic_anchor=repository._monotonic_anchor,
        busy_timeout_ms=repository._busy_timeout_ms,
    )
    probe.verify_integrity()
    return backup_path


def restore_authenticated_backup(
    backup_path,
    destination,
    *,
    key_provider: GuardianIntegrityKeyProvider,
    monotonic_anchor: GuardianMonotonicAnchor,
    busy_timeout_ms: int = 3000,
):
    """Restore only a backup matching the current external anti-rollback anchor."""
    validated_backup = _validated_path(backup_path, "backup")
    if not validated_backup.is_file():
        raise ValueError("authenticated backup database does not exist")
    # Validate before constructing SQLiteGuardianRepository: its constructor
    # creates the schema and would otherwise open/adopt a missing or empty file.
    _validate_database(validated_backup)
    source = AuthenticatedSQLiteGuardianRepository(
        validated_backup,
        key_provider=key_provider,
        monotonic_anchor=monotonic_anchor,
        busy_timeout_ms=busy_timeout_ms,
    )
    if source.verify_integrity() is None:
        raise ValueError("authenticated backup contains no initialized Guardian state")
    restored_path = restore_verified_backup(validated_backup, destination)
    restored = AuthenticatedSQLiteGuardianRepository(
        restored_path,
        key_provider=key_provider,
        monotonic_anchor=monotonic_anchor,
        busy_timeout_ms=busy_timeout_ms,
    )
    if restored.verify_integrity() is None:
        raise ValueError("restored authenticated backup contains no Guardian state")
    return restored_path
