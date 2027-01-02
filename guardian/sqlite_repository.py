"""SQLite reference repository for Guardian state and audit commits.

This is a standard-library candidate adapter, not an approved production
storage boundary. It provides transactional consistency and corruption checks,
but it does NOT provide cryptographic tamper detection, rollback protection,
Windows ACL hardening, secret-key management or secure deletion. Do not wire
it into an operational Guardian until the owner approves the path, ACL,
integrity/key and recovery design.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from guardian.contracts import (
    AuditEvent,
    AuditEventType,
    ActionReconciliationOutcome,
    UnresolvedActionRecord,
    GuardianRepository,
    PersistedGuardianState,
)
from guardian.state import GuardianState


_SCHEMA_VERSION = 4  # SQLite file schema
_RECORD_SCHEMA_VERSION = 1  # PersistedGuardianState/AuditEvent row schema
_APPLICATION_ID = 0x4A415256  # ASCII-like "JARV", identifying this SQLite file.
_ALLOWED_SCHEMA_OBJECTS = {
    "guardian_state": ("table", "guardian_state"),
    "guardian_audit": ("table", "guardian_audit"),
    "ix_guardian_audit_epoch": ("index", "guardian_audit"),
    # Present only in AuthenticatedSQLiteGuardianRepository.
    "guardian_integrity": ("table", "guardian_integrity"),
}


def _validate_schema_objects(connection: sqlite3.Connection) -> set[str]:
    """Validate the complete non-internal schema-object allowlist."""
    rows = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%'"
    ).fetchall()
    object_names = set()
    for row in rows:
        object_names.add(row["name"])
        expected = _ALLOWED_SCHEMA_OBJECTS.get(row["name"])
        if expected is None:
            raise ValueError("Guardian SQLite repository contains an unexpected schema object")
        if row["type"] != expected[0] or row["tbl_name"] != expected[1]:
            raise ValueError("Guardian SQLite repository schema object type/owner mismatch")
        sql = row["sql"] or ""
        if row["type"] == "table" and "VIRTUAL TABLE" in sql.upper():
            raise ValueError("Guardian SQLite repository does not permit virtual tables")
    return object_names


class SQLiteGuardianRepository(GuardianRepository):
    _supports_authenticated_schema = False

    """Transactional local SQLite repository candidate.

    Construction creates only the schema, never an active state. A missing
    state record continues to load as None and the Guardian remains fail-closed.
    First-install initialization is explicit through initialize_frozen().

    Connections are short-lived and never shared between threads. Each commit
    uses BEGIN IMMEDIATE and compares the expected revision before atomically
    updating the single state record and appending the corresponding audit row.
    """

    def __init__(self, database_path: str | Path, *, busy_timeout_ms: int = 3000):
        if type(busy_timeout_ms) is not int or not 100 <= busy_timeout_ms <= 30000:
            raise ValueError("busy_timeout_ms must be between 100 and 30000")

        self._path = Path(database_path)
        if not self._path.is_absolute():
            raise ValueError("database_path must be absolute")
        win_path = PureWindowsPath(str(self._path))
        if str(self._path).startswith(("\\\\", "//")) or win_path.drive.startswith("\\\\"):
            raise ValueError("UNC/network database paths are not allowed")
        if self._path.suffix.lower() not in (".sqlite", ".sqlite3", ".db"):
            raise ValueError("database_path must use .sqlite, .sqlite3 or .db")
        self._busy_timeout_ms = busy_timeout_ms
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._create_schema()

    @property
    def database_path(self) -> Path:
        return self._path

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
            # A pragma can fail before _connect() returns to its caller.
            # Close here so a malformed database cannot retain a Windows
            # file handle through an exception traceback.
            connection.close()
            raise

    def _assert_safe_schema(self, connection: sqlite3.Connection) -> None:
        """Reject executable/unknown objects and adapter downgrades before writes."""
        object_names = _validate_schema_objects(connection)
        if (
            "guardian_integrity" in object_names
            and not self._supports_authenticated_schema
        ):
            raise ValueError(
                "authenticated Guardian database requires the authenticated repository adapter"
            )

    def _create_schema(self) -> None:
        connection = self._connect()
        try:
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            user_version = connection.execute("PRAGMA user_version").fetchone()[0]
            existing_schema_objects = {
                row["name"]: row["type"]
                for row in connection.execute(
                    "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            if application_id not in (0, _APPLICATION_ID):
                raise ValueError("database belongs to another application")
            if user_version not in (0, 1, 2, 3, _SCHEMA_VERSION):
                raise ValueError("unsupported Guardian repository schema version")
            if application_id == 0 and (user_version != 0 or existing_schema_objects):
                raise ValueError("refusing to adopt a non-empty unrelated SQLite database")
            if application_id == _APPLICATION_ID:
                required_tables = {"guardian_state", "guardian_audit"}
                if user_version not in (1, 2, 3, _SCHEMA_VERSION) or not required_tables.issubset(existing_schema_objects):
                    raise ValueError("Guardian SQLite repository schema is incomplete or corrupt")
                self._assert_safe_schema(connection)
                audit_columns = {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(guardian_audit)"
                    ).fetchall()
                }
                required_columns = set()
                if user_version >= 2:
                    required_columns.add("action_epoch")
                if user_version >= 3:
                    required_columns.update(("runtime_id", "canonical_action_digest"))
                if user_version == _SCHEMA_VERSION:
                    required_columns.update(("reconciliation_outcome", "authorization_id"))
                if not required_columns.issubset(audit_columns):
                    raise ValueError("Guardian SQLite audit schema is incomplete or corrupt")

            journal_mode = connection.execute(
                "PRAGMA journal_mode = DELETE"
            ).fetchone()[0]
            if type(journal_mode) is not str or journal_mode.lower() != "delete":
                raise RuntimeError("Guardian SQLite repository could not select rollback-journal mode")

            connection.execute("BEGIN IMMEDIATE")
            try:
                # Re-check under the write lock to close the validation-to-write race.
                self._assert_safe_schema(connection)
                if application_id == _APPLICATION_ID and user_version == 1:
                    # Existing v1 rows retain NULL action_epoch and therefore
                    # fall back to their event epoch. Any ambiguous old
                    # cross-epoch completion remains unresolved, fail-closed.
                    connection.execute(
                        "ALTER TABLE guardian_audit ADD COLUMN action_epoch "
                        "INTEGER CHECK (action_epoch IS NULL OR action_epoch >= 0)"
                    )
                if application_id == _APPLICATION_ID and user_version in (1, 2):
                    # Older rows keep NULL identity; they are never back-filled.
                    connection.execute(
                        "ALTER TABLE guardian_audit ADD COLUMN runtime_id TEXT"
                    )
                    connection.execute(
                        "ALTER TABLE guardian_audit ADD COLUMN canonical_action_digest TEXT"
                    )
                if application_id == _APPLICATION_ID and user_version in (1, 2, 3):
                    # Reconciliation metadata is NULL for all historical events.
                    connection.execute(
                        "ALTER TABLE guardian_audit ADD COLUMN reconciliation_outcome TEXT"
                    )
                    connection.execute(
                        "ALTER TABLE guardian_audit ADD COLUMN authorization_id TEXT"
                    )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS guardian_state (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        schema_version INTEGER NOT NULL CHECK (schema_version = 1),
                        state TEXT NOT NULL CHECK (
                            state IN ('RUNNING', 'FROZEN', 'DISENGAGING', 'DISENGAGED')
                        ),
                        epoch INTEGER NOT NULL CHECK (epoch >= 0),
                        revision INTEGER NOT NULL CHECK (revision >= 0),
                        runtime_id TEXT NOT NULL,
                        updated_utc TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS guardian_audit (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        schema_version INTEGER NOT NULL CHECK (schema_version = 1),
                        event_type TEXT NOT NULL,
                        epoch INTEGER NOT NULL CHECK (epoch >= 0),
                        state TEXT NOT NULL CHECK (
                            state IN ('RUNNING', 'FROZEN', 'DISENGAGING', 'DISENGAGED')
                        ),
                        request_id TEXT,
                        operation_id TEXT,
                        reason_code TEXT,
                        action_epoch INTEGER CHECK (
                            action_epoch IS NULL OR action_epoch >= 0
                        ),
                        created_utc TEXT NOT NULL,
                        runtime_id TEXT,
                        canonical_action_digest TEXT,
                        reconciliation_outcome TEXT,
                        authorization_id TEXT
                    )
                    """
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS ix_guardian_audit_epoch "
                    "ON guardian_audit(epoch, sequence)"
                )
                connection.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                self._assert_safe_schema(connection)
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        finally:
            connection.close()

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _insert_event(connection: sqlite3.Connection, event: AuditEvent) -> None:
        if type(event) is not AuditEvent:
            raise TypeError("event must be an AuditEvent")
        connection.execute(
            """
            INSERT INTO guardian_audit (
                schema_version, event_type, epoch, state,
                request_id, operation_id, reason_code, action_epoch, created_utc,
                runtime_id, canonical_action_digest,
                reconciliation_outcome, authorization_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _RECORD_SCHEMA_VERSION,
                event.event_type.value,
                event.epoch,
                event.state.value,
                event.request_id,
                event.operation_id,
                event.reason_code,
                event.action_epoch,
                SQLiteGuardianRepository._utc_now(),
                event.runtime_id,
                event.canonical_action_digest,
                event.reconciliation_outcome.value if event.reconciliation_outcome is not None else None,
                event.authorization_id,
            ),
        )

    def _quick_check(self, connection: sqlite3.Connection) -> None:
        self._assert_safe_schema(connection)
        rows = connection.execute("PRAGMA quick_check").fetchall()
        if len(rows) != 1 or rows[0][0] != "ok":
            raise ValueError("Guardian SQLite repository integrity check failed")
        if connection.execute("PRAGMA application_id").fetchone()[0] != _APPLICATION_ID:
            raise ValueError("Guardian SQLite application_id mismatch")
        if connection.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION:
            raise ValueError("Guardian SQLite schema version mismatch")

    def _read_state_record(
        self, connection: sqlite3.Connection
    ) -> PersistedGuardianState | None:
        row = connection.execute(
            """
            SELECT schema_version, state, epoch, revision, runtime_id
            FROM guardian_state WHERE singleton = 1
            """
        ).fetchone()
        if row is None:
            return None
        if row["schema_version"] != _RECORD_SCHEMA_VERSION:
            raise ValueError("unsupported persisted Guardian state version")
        try:
            state = GuardianState(row["state"])
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid persisted Guardian state") from exc
        return PersistedGuardianState(
            state=state,
            epoch=row["epoch"],
            revision=row["revision"],
            runtime_id=row["runtime_id"],
            schema_version=row["schema_version"],
        )

    # Optional hooks used by the authenticated subclass. The reference
    # repository intentionally performs no cryptographic integrity checks.
    def _verify_integrity(
        self,
        connection: sqlite3.Connection,
        record: PersistedGuardianState | None,
    ) -> None:
        return None

    def _on_initialize_transaction(
        self,
        connection: sqlite3.Connection,
        record: PersistedGuardianState,
        event: AuditEvent,
    ) -> None:
        return None

    def _on_commit_transaction(
        self,
        connection: sqlite3.Connection,
        new_state: PersistedGuardianState,
        event: AuditEvent,
        *,
        expected_revision: int,
    ) -> None:
        return None

    def load_state(self) -> PersistedGuardianState | None:
        connection = self._connect()
        try:
            self._quick_check(connection)
            record = self._read_state_record(connection)
            self._verify_integrity(connection, record)
            return record
        finally:
            connection.close()

    def initialize_frozen(self, *, runtime_id: str) -> PersistedGuardianState:
        """Explicitly create a new FROZEN runtime; never called automatically."""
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
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._assert_safe_schema(connection)
                if connection.execute(
                    "SELECT 1 FROM guardian_state WHERE singleton = 1"
                ).fetchone():
                    raise RuntimeError("Guardian state is already initialized")
                self._verify_integrity(connection, None)
                connection.execute(
                    """
                    INSERT INTO guardian_state (
                        singleton, schema_version, state, epoch,
                        revision, runtime_id, updated_utc
                    ) VALUES (1, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.schema_version,
                        record.state.value,
                        record.epoch,
                        record.revision,
                        record.runtime_id,
                        self._utc_now(),
                    ),
                )
                self._insert_event(connection, event)
                self._on_initialize_transaction(connection, record, event)
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
            return record
        finally:
            connection.close()

    @staticmethod
    def _validate_reconciliation_event(
        connection: sqlite3.Connection, event: AuditEvent
    ) -> None:
        if event.event_type not in (
            AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
            AuditEventType.ACTION_RECONCILED,
        ):
            return
        started = connection.execute(
            """
            SELECT 1 FROM guardian_audit
            WHERE event_type = ?
              AND request_id = ?
              AND operation_id = ?
              AND action_epoch = ?
              AND runtime_id = ?
              AND canonical_action_digest = ?
            LIMIT 1
            """,
            (
                AuditEventType.ACTION_START_REQUESTED.value,
                event.request_id,
                event.operation_id,
                event.action_epoch,
                event.runtime_id,
                event.canonical_action_digest,
            ),
        ).fetchone()
        if started is None:
            raise ValueError("reconciliation does not match an exact durable action start")
        terminal = connection.execute(
            """
            SELECT 1 FROM guardian_audit
            WHERE event_type IN (?, ?)
              AND request_id = ?
              AND operation_id = ?
              AND action_epoch = ?
            LIMIT 1
            """,
            (
                AuditEventType.ACTION_COMPLETED.value,
                AuditEventType.ACTION_ABORTED.value,
                event.request_id,
                event.operation_id,
                event.action_epoch,
            ),
        ).fetchone()
        if terminal is not None:
            raise RuntimeError("action already has a durable terminal lifecycle event")
        prior_terminal = connection.execute(
            """
            SELECT 1 FROM guardian_audit
            WHERE event_type = ?
              AND request_id = ?
              AND operation_id = ?
              AND action_epoch = ?
              AND runtime_id = ?
              AND canonical_action_digest = ?
              AND reconciliation_outcome IN (?, ?)
            LIMIT 1
            """,
            (
                AuditEventType.ACTION_RECONCILED.value,
                event.request_id,
                event.operation_id,
                event.action_epoch,
                event.runtime_id,
                event.canonical_action_digest,
                ActionReconciliationOutcome.OBSERVED_SUCCEEDED.value,
                ActionReconciliationOutcome.OBSERVED_FAILED.value,
            ),
        ).fetchone()
        if prior_terminal is not None:
            raise RuntimeError("action already has a durable terminal reconciliation disposition")
        if event.reconciliation_outcome is ActionReconciliationOutcome.OUTCOME_UNKNOWN:
            prior_unknown = connection.execute(
                """
                SELECT 1 FROM guardian_audit
                WHERE event_type = ?
                  AND request_id = ?
                  AND operation_id = ?
                  AND action_epoch = ?
                  AND runtime_id = ?
                  AND canonical_action_digest = ?
                  AND reconciliation_outcome = ?
                LIMIT 1
                """,
                (
                    AuditEventType.ACTION_RECONCILED.value,
                    event.request_id,
                    event.operation_id,
                    event.action_epoch,
                    event.runtime_id,
                    event.canonical_action_digest,
                    ActionReconciliationOutcome.OUTCOME_UNKNOWN.value,
                ),
            ).fetchone()
            if prior_unknown is not None:
                raise RuntimeError("action already has an unknown reconciliation disposition")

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
        if new_state.schema_version != _RECORD_SCHEMA_VERSION:
            raise ValueError("unsupported new Guardian state schema")
        if event.state is not new_state.state or event.epoch != new_state.epoch:
            raise ValueError("audit event must describe the exact committed state")
        if new_state.revision != expected_revision + 1:
            raise ValueError("new revision must advance exactly once")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._assert_safe_schema(connection)
                row = connection.execute(
                    """
                    SELECT schema_version, state, epoch, revision, runtime_id
                    FROM guardian_state WHERE singleton = 1
                    """
                ).fetchone()
                if row is None:
                    raise RuntimeError("Guardian state has not been initialized")
                if row["schema_version"] != _RECORD_SCHEMA_VERSION:
                    raise ValueError("unsupported current Guardian state schema")
                if row["revision"] != expected_revision:
                    raise RuntimeError("Guardian state revision conflict")
                current_state = GuardianState(row["state"])
                current_epoch = row["epoch"]
                current_record = PersistedGuardianState(
                    state=current_state,
                    epoch=current_epoch,
                    revision=row["revision"],
                    runtime_id=row["runtime_id"],
                    schema_version=row["schema_version"],
                )
                self._verify_integrity(connection, current_record)
                self._validate_reconciliation_event(connection, event)
                runtime_changed = row["runtime_id"] != new_state.runtime_id
                if runtime_changed and not (
                    event.event_type is AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED
                    and event.reason_code == "HUMAN_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED"
                    and current_state is GuardianState.DISENGAGING
                    and new_state.state is GuardianState.FROZEN
                    and new_state.epoch == current_epoch + 1
                ):
                    raise ValueError(
                        "runtime_id may change only during evidence-verified interrupted shutdown recovery"
                    )
                state_changed = current_state is not new_state.state
                if state_changed and new_state.epoch != current_epoch + 1:
                    raise ValueError("state transition must advance epoch exactly once")
                if not state_changed and new_state.epoch not in (
                    current_epoch,
                    current_epoch + 1,
                ):
                    raise ValueError("same-state commit may keep or advance epoch by one")
                if new_state.epoch < current_epoch or new_state.epoch > current_epoch + 1:
                    raise ValueError("state epoch rollback or jump is forbidden")

                connection.execute(
                    """
                    UPDATE guardian_state
                    SET schema_version = ?, state = ?, epoch = ?,
                        revision = ?, runtime_id = ?, updated_utc = ?
                    WHERE singleton = 1 AND revision = ?
                    """,
                    (
                        new_state.schema_version,
                        new_state.state.value,
                        new_state.epoch,
                        new_state.revision,
                        new_state.runtime_id,
                        self._utc_now(),
                        expected_revision,
                    ),
                )
                if connection.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RuntimeError("Guardian state compare-and-swap failed")
                self._insert_event(connection, event)
                self._on_commit_transaction(
                    connection, new_state, event, expected_revision=expected_revision
                )
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
            return new_state
        finally:
            connection.close()

    def read_audit_events(self, *, limit: int = 1000) -> tuple[AuditEvent, ...]:
        """Read a bounded audit tail; no secrets are stored by this schema."""
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("limit must be between 1 and 10000")
        connection = self._connect()
        try:
            self._quick_check(connection)
            self._verify_integrity(connection, self._read_state_record(connection))
            rows = connection.execute(
                """
                SELECT event_type, epoch, state, request_id, operation_id,
                       reason_code, action_epoch, runtime_id, canonical_action_digest,
                       reconciliation_outcome, authorization_id
                FROM guardian_audit
                ORDER BY sequence DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            events = []
            for row in reversed(rows):
                events.append(
                    AuditEvent(
                        event_type=AuditEventType(row["event_type"]),
                        epoch=row["epoch"],
                        state=GuardianState(row["state"]),
                        request_id=row["request_id"],
                        operation_id=row["operation_id"],
                        reason_code=row["reason_code"],
                        action_epoch=row["action_epoch"],
                        runtime_id=row["runtime_id"],
                        canonical_action_digest=row["canonical_action_digest"],
                        reconciliation_outcome=(
                            ActionReconciliationOutcome(row["reconciliation_outcome"])
                            if row["reconciliation_outcome"] is not None else None
                        ),
                        authorization_id=row["authorization_id"],
                    )
                )
            return tuple(events)
        finally:
            connection.close()


    def unresolved_action_records(self) -> tuple[UnresolvedActionRecord, ...]:
        """Return exact action identities without a durable terminal disposition."""
        connection = self._connect()
        try:
            self._quick_check(connection)
            self._verify_integrity(connection, self._read_state_record(connection))
            rows = connection.execute(
                """
                SELECT event_type, epoch, request_id, operation_id, action_epoch,
                       runtime_id, canonical_action_digest, reconciliation_outcome
                FROM guardian_audit
                WHERE request_id IS NOT NULL
                ORDER BY sequence ASC
                """
            )
            unresolved = {}
            for row in rows:
                event_type = row["event_type"]
                request_id = row["request_id"]
                action_epoch = (
                    row["action_epoch"]
                    if row["action_epoch"] is not None
                    else row["epoch"]
                )
                key = (action_epoch, request_id)
                if event_type == AuditEventType.ACTION_START_REQUESTED.value:
                    if (
                        row["action_epoch"] is None
                        or row["runtime_id"] is None
                        or row["operation_id"] is None
                        or row["canonical_action_digest"] is None
                    ):
                        raise ValueError("durable action start is missing its exact identity")
                    if key in unresolved:
                        raise ValueError("duplicate unresolved action identity in durable history")
                    unresolved[key] = UnresolvedActionRecord(
                        runtime_id=row["runtime_id"],
                        request_id=request_id,
                        operation_id=row["operation_id"],
                        action_epoch=action_epoch,
                        canonical_action_digest=row["canonical_action_digest"],
                    )
                    if len(unresolved) > 4096:
                        raise ValueError("Guardian unresolved-action history exceeds its safety limit")
                elif event_type in (
                    AuditEventType.ACTION_COMPLETED.value,
                    AuditEventType.ACTION_ABORTED.value,
                ):
                    prior = unresolved.get(key)
                    if prior is not None and prior.operation_id == row["operation_id"]:
                        unresolved.pop(key, None)
                elif event_type == AuditEventType.ACTION_RECONCILED.value and row["reconciliation_outcome"] in (
                    ActionReconciliationOutcome.OBSERVED_SUCCEEDED.value,
                    ActionReconciliationOutcome.OBSERVED_FAILED.value,
                ):
                    prior = unresolved.get(key)
                    if (
                        prior is not None
                        and prior.operation_id == row["operation_id"]
                        and prior.runtime_id == row["runtime_id"]
                        and prior.canonical_action_digest == row["canonical_action_digest"]
                    ):
                        unresolved.pop(key, None)
            return tuple(unresolved.values())
        finally:
            connection.close()

    def unresolved_action_ids(self) -> frozenset[str]:
        """Return epoch-qualified unresolved IDs, including legacy incomplete starts."""
        connection = self._connect()
        try:
            self._quick_check(connection)
            self._verify_integrity(connection, self._read_state_record(connection))
            rows = connection.execute(
                """
                SELECT event_type, epoch, request_id, operation_id, action_epoch,
                       runtime_id, canonical_action_digest, reconciliation_outcome
                FROM guardian_audit
                WHERE request_id IS NOT NULL
                ORDER BY sequence ASC
                """
            )
            unresolved: dict[tuple[int, str], tuple[str | None, str | None, str | None]] = {}
            for row in rows:
                event_type = row["event_type"]
                request_id = row["request_id"]
                epoch = (
                    row["action_epoch"]
                    if row["action_epoch"] is not None
                    else row["epoch"]
                )
                key = (epoch, request_id)
                if event_type == AuditEventType.ACTION_START_REQUESTED.value:
                    unresolved[key] = (
                        row["operation_id"],
                        row["runtime_id"],
                        row["canonical_action_digest"],
                    )
                    if len(unresolved) > 4096:
                        raise ValueError("Guardian unresolved-action history exceeds its safety limit")
                elif event_type in (
                    AuditEventType.ACTION_COMPLETED.value,
                    AuditEventType.ACTION_ABORTED.value,
                ):
                    if key in unresolved and unresolved[key][0] == row["operation_id"]:
                        unresolved.pop(key, None)
                elif (
                    event_type == AuditEventType.ACTION_RECONCILED.value
                    and row["reconciliation_outcome"] in (
                        ActionReconciliationOutcome.OBSERVED_SUCCEEDED.value,
                        ActionReconciliationOutcome.OBSERVED_FAILED.value,
                    )
                    and key in unresolved
                    and unresolved[key] == (
                        row["operation_id"],
                        row["runtime_id"],
                        row["canonical_action_digest"],
                    )
                ):
                    unresolved.pop(key, None)
            return frozenset(f"{epoch}:{request_id}" for epoch, request_id in unresolved)
        finally:
            connection.close()
