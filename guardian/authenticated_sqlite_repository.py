"""Authenticated SQLite Guardian repository reference adapter.

This adapter signs state/audit records and compares the committed snapshot to
an external monotonic-anchor store. It is not production-ready until a real
Windows registry anchor store, CNG key provisioning/ACL verification, crash
recovery and owner Windows 11 acceptance are implemented.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path, PureWindowsPath
from typing import Protocol

from guardian.authenticated_records import (
    AuthenticatedPersistenceError,
    GuardianRecordSigner,
    canonical_anchor_bytes,
    canonical_audit_event_payload,
    canonical_state_record_payload,
    create_authenticated_audit_event,
    create_authenticated_state_record,
    create_monotonic_anchor,
    decode_authenticated_audit_event,
    verify_encoded_snapshot,
)
from guardian.contracts import (
    AuditEvent,
    AuditEventType,
    GuardianRepository,
    PersistedGuardianState,
)
from guardian.state import GuardianState


_APPLICATION_ID = 0x4A475241  # "JGRA", distinct from the plaintext SQLite adapter.
_SCHEMA_VERSION = 1
_MAX_AUDIT_EVENTS = 100_000


class GuardianMonotonicAnchorStore(Protocol):
    """Single-writer, atomic compare-and-swap storage for one canonical anchor."""

    def read_anchor(self) -> bytes | None:
        ...

    def compare_and_swap(self, expected: bytes | None, replacement: bytes) -> bool:
        ...


class AuthenticatedSQLiteGuardianRepository(GuardianRepository):
    """SQLite state/audit repository with signed records and external anchor.

    Commit order is intentionally SQLite first, anchor second. A crash between
    those writes leaves the database ahead of the anchor and therefore fails
    closed on next startup. The repository never lowers or repairs an anchor.
    """

    def __init__(
        self,
        database_path: str | Path,
        *,
        signer: GuardianRecordSigner,
        key_id: str,
        anchor_store: GuardianMonotonicAnchorStore,
        busy_timeout_ms: int = 3000,
    ) -> None:
        if type(busy_timeout_ms) is not int or not 100 <= busy_timeout_ms <= 30000:
            raise ValueError("busy_timeout_ms must be between 100 and 30000")
        if not callable(getattr(signer, "sign", None)) or not callable(
            getattr(signer, "verify", None)
        ):
            raise ValueError("signer must implement sign and verify")
        if not callable(getattr(anchor_store, "read_anchor", None)) or not callable(
            getattr(anchor_store, "compare_and_swap", None)
        ):
            raise ValueError("anchor_store must implement read_anchor and compare_and_swap")
        if type(key_id) is not str or not 1 <= len(key_id) <= 64:
            raise ValueError("key_id must be a bounded identifier")

        self._path = Path(database_path)
        if not self._path.is_absolute():
            raise ValueError("database_path must be absolute")
        win_path = PureWindowsPath(str(self._path))
        if str(self._path).startswith(("\\\\", "//")) or win_path.drive.startswith("\\\\"):
            raise ValueError("UNC/network database paths are not allowed")
        if self._path.suffix.lower() not in (".sqlite", ".sqlite3", ".db"):
            raise ValueError("database_path must use .sqlite, .sqlite3 or .db")

        self._signer = signer
        self._key_id = key_id
        self._anchor_store = anchor_store
        self._busy_timeout_ms = busy_timeout_ms
        self._lock = threading.RLock()
        self._poisoned = False
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._create_schema()

    @property
    def database_path(self) -> Path:
        return self._path

    def _ensure_healthy(self) -> None:
        if self._poisoned:
            raise AuthenticatedPersistenceError("REPOSITORY_POISONED")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self._path),
            timeout=self._busy_timeout_ms / 1000,
            isolation_level=None,
        )
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA trusted_schema = OFF")
            return connection
        except Exception:
            connection.close()
            raise

    def _create_schema(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = DELETE")
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            user_version = connection.execute("PRAGMA user_version").fetchone()[0]
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            if application_id not in (0, _APPLICATION_ID):
                raise ValueError("database belongs to another application")
            if user_version not in (0, _SCHEMA_VERSION):
                raise ValueError("unsupported authenticated Guardian schema version")
            if application_id == 0 and (user_version != 0 or tables):
                raise ValueError("refusing to adopt a non-empty unrelated SQLite database")
            required = {"guardian_authenticated_state", "guardian_authenticated_audit"}
            if application_id == _APPLICATION_ID and (
                user_version != _SCHEMA_VERSION or not required.issubset(tables)
            ):
                raise ValueError("authenticated Guardian schema is incomplete or corrupt")

            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS guardian_authenticated_state (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 4096),
                        digest BLOB NOT NULL CHECK (length(digest) = 32),
                        signature BLOB NOT NULL CHECK (length(signature) BETWEEN 1 AND 512)
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS guardian_authenticated_audit (
                        sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
                        payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 4096),
                        digest BLOB NOT NULL CHECK (length(digest) = 32),
                        signature BLOB NOT NULL CHECK (length(signature) BETWEEN 1 AND 512)
                    )
                    """
                )
                connection.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        finally:
            connection.close()

    def _read_anchor(self) -> bytes | None:
        try:
            value = self._anchor_store.read_anchor()
        except Exception as exc:
            raise AuthenticatedPersistenceError("ANCHOR_UNAVAILABLE") from exc
        if value is not None and (type(value) is not bytes or not 1 <= len(value) <= 4096):
            raise AuthenticatedPersistenceError("ANCHOR_BYTES_INVALID")
        return value

    def _read_verified(self, connection: sqlite3.Connection):
        self._ensure_healthy()
        result = connection.execute("PRAGMA quick_check").fetchone()
        if result is None or result[0] != "ok":
            raise AuthenticatedPersistenceError("SQLITE_QUICK_CHECK_FAILED")

        state_row = connection.execute(
            """
            SELECT payload, digest, signature
            FROM guardian_authenticated_state WHERE singleton = 1
            """
        ).fetchone()
        audit_count_row = connection.execute(
            "SELECT COUNT(*) FROM guardian_authenticated_audit"
        ).fetchone()
        if (
            audit_count_row is None
            or type(audit_count_row[0]) is not int
            or not 0 <= audit_count_row[0] <= _MAX_AUDIT_EVENTS
        ):
            raise AuthenticatedPersistenceError("AUDIT_COLLECTION_TOO_LARGE")
        audit_rows = connection.execute(
            """
            SELECT sequence, payload, digest, signature
            FROM guardian_authenticated_audit ORDER BY sequence ASC
            """
        ).fetchall()
        anchor_payload = self._read_anchor()

        if state_row is None:
            if audit_rows or anchor_payload is not None:
                raise AuthenticatedPersistenceError("STATE_RECORD_MISSING")
            return None, (), None
        if not audit_rows:
            raise AuthenticatedPersistenceError("AUDIT_CHAIN_MISSING")

        state_payload = state_row["payload"]
        state_digest = state_row["digest"]
        state_signature = state_row["signature"]
        if (
            type(state_payload) is not bytes
            or not 1 <= len(state_payload) <= 4096
            or type(state_digest) is not bytes
            or len(state_digest) != 32
            or type(state_signature) is not bytes
            or not 1 <= len(state_signature) <= 512
        ):
            raise AuthenticatedPersistenceError("STATE_RECORD_COLUMNS_INVALID")

        audit_payload_list = []
        for row in audit_rows:
            sequence = row["sequence"]
            payload = row["payload"]
            digest = row["digest"]
            signature = row["signature"]
            if (
                type(sequence) is not int
                or sequence <= 0
                or type(payload) is not bytes
                or not 1 <= len(payload) <= 4096
                or type(digest) is not bytes
                or len(digest) != 32
                or type(signature) is not bytes
                or not 1 <= len(signature) <= 512
            ):
                raise AuthenticatedPersistenceError("AUDIT_RECORD_COLUMNS_INVALID")
            audit_payload_list.append((payload, digest, signature))
        audit_payloads = tuple(audit_payload_list)
        verified = verify_encoded_snapshot(
            state_payload,
            state_digest,
            state_signature,
            audit_payloads,
            anchor_payload,
            self._signer,
        )
        authenticated_events = tuple(
            decode_authenticated_audit_event(payload, digest=digest, signature=signature)
            for payload, digest, signature in audit_payloads
        )
        events = tuple(record.event for record in authenticated_events)
        return verified, events, anchor_payload

    def _verify_committed_snapshot(
        self,
        *,
        expected_state: PersistedGuardianState,
        expected_sequence: int,
        expected_audit_head_digest: bytes,
    ) -> None:
        """Re-read the database against the newly advanced external anchor.

        This catches trigger-induced or concurrent post-write tampering before
        the repository reports a successful commit to Guardian. It cannot make
        SQLite and the external anchor one atomic transaction; any mismatch
        poisons this instance and requires fail-closed recovery.
        """
        try:
            connection = self._connect()
            try:
                verified, _events, _anchor = self._read_verified(connection)
                if (
                    verified is None
                    or verified.state_record.record != expected_state
                    or verified.audit_chain.sequence != expected_sequence
                    or verified.audit_chain.head_digest != expected_audit_head_digest
                ):
                    raise AuthenticatedPersistenceError(
                        "POST_COMMIT_SNAPSHOT_MISMATCH"
                    )
            finally:
                connection.close()
        except Exception as exc:
            self._poisoned = True
            if isinstance(exc, AuthenticatedPersistenceError):
                raise
            raise AuthenticatedPersistenceError(
                "POST_COMMIT_VERIFICATION_FAILED"
            ) from exc

    def load_state(self) -> PersistedGuardianState | None:
        with self._lock:
            self._ensure_healthy()
            connection = self._connect()
            try:
                try:
                    verified, _events, _anchor = self._read_verified(connection)
                except AuthenticatedPersistenceError:
                    self._poisoned = True
                    raise
                return None if verified is None else verified.state_record.record
            finally:
                connection.close()

    def initialize_frozen(self, *, runtime_id: str) -> PersistedGuardianState:
        """Explicit first-install initialization; never repairs existing data."""
        with self._lock:
            self._ensure_healthy()
            if self._read_anchor() is not None:
                raise AuthenticatedPersistenceError("FIRST_INSTALL_ANCHOR_ALREADY_EXISTS")
            record = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=0,
                revision=0,
                runtime_id=runtime_id,
            )
            event = AuditEvent(
                event_type=AuditEventType.STARTUP_FAIL_CLOSED,
                epoch=0,
                state=GuardianState.FROZEN,
                reason_code="EXPLICIT_FIRST_INSTALL_FROZEN",
            )
            committed_at = time.time_ns()
            audit_record = create_authenticated_audit_event(
                event,
                sequence=1,
                committed_at_unix_ns=committed_at,
                previous_digest=bytes(32),
                key_id=self._key_id,
                signer=self._signer,
            )
            state_record = create_authenticated_state_record(
                record,
                committed_at_unix_ns=committed_at,
                audit_sequence=1,
                previous_audit_digest=bytes(32),
                audit_head_digest=audit_record.digest,
                key_id=self._key_id,
                signer=self._signer,
            )
            anchor = canonical_anchor_bytes(create_monotonic_anchor(state_record))
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    if connection.execute(
                        "SELECT 1 FROM guardian_authenticated_state WHERE singleton=1"
                    ).fetchone():
                        raise AuthenticatedPersistenceError("FIRST_INSTALL_STATE_ALREADY_EXISTS")
                    if connection.execute(
                        "SELECT 1 FROM guardian_authenticated_audit LIMIT 1"
                    ).fetchone():
                        raise AuthenticatedPersistenceError("FIRST_INSTALL_AUDIT_ALREADY_EXISTS")
                    connection.execute(
                        """
                        INSERT INTO guardian_authenticated_audit
                            (sequence, payload, digest, signature)
                        VALUES (1, ?, ?, ?)
                        """,
                        (
                            canonical_audit_event_payload(audit_record),
                            audit_record.digest,
                            audit_record.signature,
                        ),
                    )
                    connection.execute(
                        """
                        INSERT INTO guardian_authenticated_state
                            (singleton, payload, digest, signature)
                        VALUES (1, ?, ?, ?)
                        """,
                        (
                            canonical_state_record_payload(state_record),
                            state_record.digest,
                            state_record.signature,
                        ),
                    )
                    connection.execute("COMMIT")
                except Exception:
                    connection.execute("ROLLBACK")
                    raise
            finally:
                connection.close()

            try:
                result = self._anchor_store.compare_and_swap(None, anchor)
            except Exception as exc:
                self._poisoned = True
                raise AuthenticatedPersistenceError("ANCHOR_INITIALIZATION_FAILED") from exc
            if type(result) is not bool or result is not True:
                self._poisoned = True
                raise AuthenticatedPersistenceError("ANCHOR_INITIALIZATION_FAILED")
            self._verify_committed_snapshot(
                expected_state=record,
                expected_sequence=1,
                expected_audit_head_digest=audit_record.digest,
            )
            return record

    def commit(
        self,
        *,
        expected_revision: int,
        new_state: PersistedGuardianState,
        event: AuditEvent,
    ) -> PersistedGuardianState:
        if type(expected_revision) is not int or expected_revision < 0:
            raise ValueError("expected_revision must be a non-negative integer")
        if type(new_state) is not PersistedGuardianState:
            raise TypeError("new_state must be a PersistedGuardianState")
        if type(event) is not AuditEvent:
            raise TypeError("event must be an AuditEvent")
        if new_state.revision != expected_revision + 1:
            raise ValueError("new revision must advance exactly once")
        if event.state is not new_state.state or event.epoch != new_state.epoch:
            raise ValueError("audit event must describe the exact committed state")

        with self._lock:
            self._ensure_healthy()
            connection = self._connect()
            try:
                try:
                    verified, events, old_anchor = self._read_verified(connection)
                except AuthenticatedPersistenceError:
                    self._poisoned = True
                    raise
                if verified is None:
                    raise AuthenticatedPersistenceError("STATE_NOT_INITIALIZED")
                current = verified.state_record.record
                if current.revision != expected_revision:
                    raise RuntimeError("Guardian state revision conflict")
                if new_state.schema_version != current.schema_version:
                    raise ValueError("unsupported new Guardian state schema")
                if new_state.runtime_id != current.runtime_id:
                    raise ValueError("runtime_id cannot change within one runtime")
                state_changed = current.state is not new_state.state
                if state_changed and new_state.epoch != current.epoch + 1:
                    raise ValueError("state transition must advance epoch exactly once")
                if not state_changed and new_state.epoch not in (
                    current.epoch,
                    current.epoch + 1,
                ):
                    raise ValueError("same-state commit may keep or advance epoch by one")
                if new_state.epoch < current.epoch or new_state.epoch > current.epoch + 1:
                    raise ValueError("state epoch rollback or jump is forbidden")

                committed_at = time.time_ns()
                previous_digest = verified.audit_chain.head_digest
                sequence = verified.audit_chain.sequence + 1
                if sequence > _MAX_AUDIT_EVENTS:
                    raise AuthenticatedPersistenceError("AUDIT_COLLECTION_TOO_LARGE")
                audit_record = create_authenticated_audit_event(
                    event,
                    sequence=sequence,
                    committed_at_unix_ns=committed_at,
                    previous_digest=previous_digest,
                    key_id=self._key_id,
                    signer=self._signer,
                )
                state_record = create_authenticated_state_record(
                    new_state,
                    committed_at_unix_ns=committed_at,
                    audit_sequence=sequence,
                    previous_audit_digest=previous_digest,
                    audit_head_digest=audit_record.digest,
                    key_id=self._key_id,
                    signer=self._signer,
                )
                new_anchor = canonical_anchor_bytes(create_monotonic_anchor(state_record))
                audit_payload = canonical_audit_event_payload(audit_record)
                state_payload = canonical_state_record_payload(state_record)

                connection.execute("BEGIN IMMEDIATE")
                try:
                    # Re-verify the complete signed chain after taking the
                    # SQLite write lock. Checking only the latest row would miss
                    # a concurrent rewrite of an earlier audit record.
                    verified_again, events_again, anchor_again = self._read_verified(
                        connection
                    )
                    if (
                        verified_again is None
                        or verified_again.state_record != verified.state_record
                        or verified_again.audit_chain != verified.audit_chain
                        or events_again != events
                        or anchor_again != old_anchor
                    ):
                        raise AuthenticatedPersistenceError(
                            "AUTHENTICATED_SNAPSHOT_CHANGED_CONCURRENTLY"
                        )

                    connection.execute(
                        """
                        INSERT INTO guardian_authenticated_audit
                            (sequence, payload, digest, signature)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            sequence,
                            audit_payload,
                            audit_record.digest,
                            audit_record.signature,
                        ),
                    )
                    connection.execute(
                        """
                        UPDATE guardian_authenticated_state
                        SET payload=?, digest=?, signature=?
                        WHERE singleton=1
                        """,
                        (state_payload, state_record.digest, state_record.signature),
                    )
                    if connection.execute("SELECT changes()").fetchone()[0] != 1:
                        raise RuntimeError("authenticated state update failed")
                    connection.execute("COMMIT")
                except Exception as exc:
                    connection.execute("ROLLBACK")
                    if isinstance(exc, AuthenticatedPersistenceError):
                        self._poisoned = True
                    raise
            finally:
                connection.close()

            try:
                anchor_updated = self._anchor_store.compare_and_swap(old_anchor, new_anchor)
            except Exception as exc:
                self._poisoned = True
                raise AuthenticatedPersistenceError("ANCHOR_UPDATE_FAILED") from exc
            if type(anchor_updated) is not bool or anchor_updated is not True:
                self._poisoned = True
                raise AuthenticatedPersistenceError("ANCHOR_UPDATE_FAILED")
            self._verify_committed_snapshot(
                expected_state=new_state,
                expected_sequence=sequence,
                expected_audit_head_digest=audit_record.digest,
            )
            return new_state

    def read_audit_events(self, *, limit: int = 1000) -> tuple[AuditEvent, ...]:
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("limit must be between 1 and 10000")
        with self._lock:
            self._ensure_healthy()
            connection = self._connect()
            try:
                verified, events, _anchor = self._read_verified(connection)
                if verified is None:
                    return ()
                return events[-limit:]
            except AuthenticatedPersistenceError:
                self._poisoned = True
                raise
            finally:
                connection.close()

    def unresolved_action_ids(self) -> frozenset[str]:
        with self._lock:
            self._ensure_healthy()
            connection = self._connect()
            try:
                verified, events, _anchor = self._read_verified(connection)
                if verified is None:
                    return frozenset()
                unresolved: set[tuple[int, str]] = set()
                for event in events:
                    request_id = event.request_id
                    if request_id is None:
                        continue
                    action_epoch = event.action_epoch if event.action_epoch is not None else event.epoch
                    key = (action_epoch, request_id)
                    if event.event_type is AuditEventType.ACTION_START_REQUESTED:
                        unresolved.add(key)
                        if len(unresolved) > 4096:
                            raise AuthenticatedPersistenceError("UNRESOLVED_ACTION_HISTORY_TOO_LARGE")
                    elif event.event_type in (
                        AuditEventType.ACTION_COMPLETED,
                        AuditEventType.ACTION_ABORTED,
                    ):
                        unresolved.discard(key)
                return frozenset(f"{epoch}:{request_id}" for epoch, request_id in unresolved)
            except AuthenticatedPersistenceError:
                self._poisoned = True
                raise
            finally:
                connection.close()
