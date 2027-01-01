import gc
import sqlite3
import tempfile
import unittest
from pathlib import Path

from guardian.contracts import (
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


class SQLiteGuardianRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.database_path = Path(self.temp_dir.name) / "guardian.sqlite"
        self.repository = SQLiteGuardianRepository(self.database_path)

    def initialize(self):
        return self.repository.initialize_frozen(runtime_id="runtime-sqlite-test")

    def test_schema_v1_migrates_to_action_epoch_column(self):
        self.initialize()
        connection = sqlite3.connect(self.database_path)
        try:
            for column in ("action_epoch", "runtime_id", "canonical_action_digest"):
                connection.execute(f"ALTER TABLE guardian_audit DROP COLUMN {column}")
            connection.execute("PRAGMA user_version = 1")
            connection.commit()
        finally:
            connection.close()

        migrated = SQLiteGuardianRepository(self.database_path)
        self.assertEqual(migrated.load_state().state, GuardianState.FROZEN)
        connection = sqlite3.connect(self.database_path)
        try:
            columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(guardian_audit)"
                )
            }
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        finally:
            connection.close()
        self.assertIn("action_epoch", columns)
        self.assertIn("runtime_id", columns)
        self.assertIn("canonical_action_digest", columns)
        self.assertEqual(version, 3)

    def test_v1_migration_keeps_ambiguous_cross_epoch_completion_unresolved(self):
        initial = self.initialize()
        started = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="legacy-cross-epoch",
                operation_id="files.read",
                action_epoch=0,
            ),
        )
        running = PersistedGuardianState(
            state=GuardianState.RUNNING, epoch=1, revision=2,
            runtime_id=initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=1,
            new_state=running,
            event=AuditEvent(
                event_type=AuditEventType.RESUME_AUTHORIZED,
                epoch=1,
                state=GuardianState.RUNNING,
            ),
        )
        completed = PersistedGuardianState(
            state=GuardianState.RUNNING, epoch=1, revision=3,
            runtime_id=initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=2,
            new_state=completed,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=1,
                state=GuardianState.RUNNING,
                request_id="legacy-cross-epoch",
                operation_id="files.read",
                action_epoch=0,
            ),
        )

        connection = sqlite3.connect(self.database_path)
        try:
            for column in ("action_epoch", "runtime_id", "canonical_action_digest"):
                connection.execute(f"ALTER TABLE guardian_audit DROP COLUMN {column}")
            connection.execute("PRAGMA user_version = 1")
            connection.commit()
        finally:
            connection.close()

        migrated = SQLiteGuardianRepository(self.database_path)
        self.assertEqual(
            migrated.unresolved_action_ids(),
            frozenset({"0:legacy-cross-epoch"}),
        )

    def test_new_database_has_no_implicit_active_or_frozen_state(self):
        self.assertIsNone(self.repository.load_state())
        self.assertEqual(self.repository.read_audit_events(), ())

    def test_explicit_first_install_creates_only_frozen_state(self):
        record = self.initialize()
        self.assertEqual(record.state, GuardianState.FROZEN)
        self.assertEqual(record.epoch, 0)
        self.assertEqual(record.revision, 0)
        self.assertEqual(self.repository.load_state(), record)

        events = self.repository.read_audit_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, AuditEventType.STARTUP_FAIL_CLOSED)
        self.assertEqual(events[0].state, GuardianState.FROZEN)

    def test_first_install_cannot_overwrite_existing_state(self):
        first = self.initialize()
        with self.assertRaises(RuntimeError):
            self.repository.initialize_frozen(runtime_id="different-runtime")
        self.assertEqual(self.repository.load_state(), first)

    def test_state_and_audit_event_commit_atomically(self):
        current = self.initialize()
        updated = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.RESUME_AUTHORIZED,
            epoch=1,
            state=GuardianState.RUNNING,
            reason_code="TEST_AUTHORIZED",
        )

        self.assertEqual(
            self.repository.commit(
                expected_revision=0,
                new_state=updated,
                event=event,
            ),
            updated,
        )
        self.assertEqual(self.repository.load_state(), updated)
        audit = self.repository.read_audit_events()
        self.assertEqual([item.event_type for item in audit], [
            AuditEventType.STARTUP_FAIL_CLOSED,
            AuditEventType.RESUME_AUTHORIZED,
        ])

    def test_terminal_action_after_epoch_change_clears_original_start(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="cross-epoch-action",
                operation_id="files.read",
                action_epoch=0,
                runtime_id=current.runtime_id,
                canonical_action_digest="a" * 64,
            ),
        )
        running = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=1,
            revision=2,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=1,
            new_state=running,
            event=AuditEvent(
                event_type=AuditEventType.RESUME_AUTHORIZED,
                epoch=1,
                state=GuardianState.RUNNING,
            ),
        )
        frozen = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=2,
            revision=3,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=2,
            new_state=frozen,
            event=AuditEvent(
                event_type=AuditEventType.FREEZE_ACTIVATED,
                epoch=2,
                state=GuardianState.FROZEN,
            ),
        )
        disengaging = PersistedGuardianState(
            state=GuardianState.DISENGAGING,
            epoch=3,
            revision=4,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=3,
            new_state=disengaging,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=3,
                state=GuardianState.DISENGAGING,
                request_id="cross-epoch-action",
                operation_id="files.read",
                action_epoch=0,
                runtime_id=current.runtime_id,
                canonical_action_digest="a" * 64,
            ),
        )
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())
        events = self.repository.read_audit_events()
        self.assertEqual(events[-1].epoch, 3)
        self.assertEqual(events[-1].action_epoch, 0)

    def test_terminal_action_requires_exact_operation_and_digest_match(self):
        current = self.initialize()
        digest = "a" * 64
        started = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="identity-bound-action",
                operation_id="files.read",
                action_epoch=0,
                runtime_id=current.runtime_id,
                canonical_action_digest=digest,
            ),
        )

        def append_completion(expected_revision, operation_id, completion_digest):
            next_record = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=0,
                revision=expected_revision + 1,
                runtime_id=current.runtime_id,
            )
            self.repository.commit(
                expected_revision=expected_revision,
                new_state=next_record,
                event=AuditEvent(
                    event_type=AuditEventType.ACTION_COMPLETED,
                    epoch=0,
                    state=GuardianState.FROZEN,
                    request_id="identity-bound-action",
                    operation_id=operation_id,
                    action_epoch=0,
                    runtime_id=current.runtime_id,
                    canonical_action_digest=completion_digest,
                ),
            )

        # Matching only request ID and epoch is insufficient.
        append_completion(1, "files.write", digest)
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:identity-bound-action"}),
        )
        # Matching the operation but not the canonical action digest is insufficient.
        append_completion(2, "files.read", "b" * 64)
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:identity-bound-action"}),
        )

        # A mismatched runtime identity is rejected at the repository boundary.
        next_record = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=4,
            runtime_id=current.runtime_id,
        )
        wrong_runtime = AuditEvent(
            event_type=AuditEventType.ACTION_COMPLETED,
            epoch=0,
            state=GuardianState.FROZEN,
            request_id="identity-bound-action",
            operation_id="files.read",
            action_epoch=0,
            runtime_id="different-runtime",
            canonical_action_digest=digest,
        )
        with self.assertRaisesRegex(ValueError, "action audit identity"):
            self.repository.commit(
                expected_revision=3,
                new_state=next_record,
                event=wrong_runtime,
            )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:identity-bound-action"}),
        )

        append_completion(3, "files.read", digest)
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())

    def test_legacy_action_without_full_identity_remains_unresolved(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="legacy-unbound-action",
                operation_id="files.read",
                action_epoch=0,
            ),
        )
        completed = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=2,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=1,
            new_state=completed,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="legacy-unbound-action",
                operation_id="files.read",
                action_epoch=0,
            ),
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:legacy-unbound-action"}),
        )

    def test_stale_revision_is_rejected(self):
        current = self.initialize()
        newer = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=0,
            state=GuardianState.FROZEN,
            request_id="rq-1",
            operation_id="files.read",
        )
        self.repository.commit(
            expected_revision=0, new_state=newer, event=event
        )
        with self.assertRaises(RuntimeError):
            self.repository.commit(
                expected_revision=0, new_state=newer, event=event
            )
        self.assertEqual(self.repository.load_state(), newer)
        self.assertEqual(len(self.repository.read_audit_events()), 2)

    def test_audit_only_commit_keeps_state_epoch(self):
        current = self.initialize()
        updated = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=current.epoch,
            state=current.state,
            request_id="rq-audit-only",
            operation_id="files.read",
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=updated,
            event=event,
        )
        self.assertEqual(self.repository.load_state(), updated)

    def test_state_change_must_advance_epoch_once(self):
        current = self.initialize()
        invalid = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.RESUME_AUTHORIZED,
            epoch=invalid.epoch,
            state=invalid.state,
        )
        with self.assertRaises(ValueError):
            self.repository.commit(
                expected_revision=current.revision,
                new_state=invalid,
                event=event,
            )
        self.assertEqual(self.repository.load_state(), current)

    def test_audit_event_must_match_committed_state(self):
        current = self.initialize()
        updated = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        mismatch = AuditEvent(
            event_type=AuditEventType.RESUME_AUTHORIZED,
            epoch=1,
            state=GuardianState.FROZEN,
        )
        with self.assertRaises(ValueError):
            self.repository.commit(
                expected_revision=0,
                new_state=updated,
                event=mismatch,
            )
        self.assertEqual(self.repository.load_state(), current)

    def test_runtime_identity_cannot_change_inside_a_runtime(self):
        current = self.initialize()
        updated = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=1,
            runtime_id="replacement-runtime",
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=0,
            state=GuardianState.FROZEN,
        )
        with self.assertRaises(ValueError):
            self.repository.commit(
                expected_revision=0,
                new_state=updated,
                event=event,
            )
        self.assertEqual(self.repository.load_state(), current)

    def test_interrupted_shutdown_recovery_can_rotate_runtime_identity(self):
        current = self.initialize()
        disengaging = PersistedGuardianState(
            state=GuardianState.DISENGAGING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=disengaging,
            event=AuditEvent(
                event_type=AuditEventType.DISENGAGE_STARTED,
                epoch=1,
                state=GuardianState.DISENGAGING,
                reason_code="OWNER_CONFIRMED_DISENGAGE",
            ),
        )

        recovered = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=2,
            revision=2,
            runtime_id="new-recovered-runtime",
        )
        self.repository.commit(
            expected_revision=1,
            new_state=recovered,
            event=AuditEvent(
                event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
                epoch=2,
                state=GuardianState.FROZEN,
                reason_code="HUMAN_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED",
            ),
        )

        self.assertEqual(self.repository.load_state(), recovered)
        events = self.repository.read_audit_events(limit=3)
        self.assertEqual(
            events[-1].event_type,
            AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
        )

    def test_runtime_rotation_rejects_recovery_event_without_exact_reason(self):
        current = self.initialize()
        disengaging = PersistedGuardianState(
            state=GuardianState.DISENGAGING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=disengaging,
            event=AuditEvent(
                event_type=AuditEventType.DISENGAGE_STARTED,
                epoch=1,
                state=GuardianState.DISENGAGING,
                reason_code="OWNER_CONFIRMED_DISENGAGE",
            ),
        )
        recovered = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=2,
            revision=2,
            runtime_id="replacement-runtime",
        )
        with self.assertRaisesRegex(ValueError, "runtime_id may change only"):
            self.repository.commit(
                expected_revision=1,
                new_state=recovered,
                event=AuditEvent(
                    event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
                    epoch=2,
                    state=GuardianState.FROZEN,
                    reason_code="UNVERIFIED_RECOVERY",
                ),
            )
        self.assertEqual(self.repository.load_state(), disengaging)

    def test_audit_tail_is_bounded_and_ordered(self):
        current = self.initialize()
        for index in range(3):
            next_record = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=0,
                revision=current.revision + 1,
                runtime_id=current.runtime_id,
            )
            event = AuditEvent(
                event_type=AuditEventType.ACTION_QUEUED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id=f"rq-{index}",
                operation_id="files.read",
            )
            self.repository.commit(
                expected_revision=current.revision,
                new_state=next_record,
                event=event,
            )
            current = next_record
        tail = self.repository.read_audit_events(limit=2)
        self.assertEqual([event.request_id for event in tail], ["rq-1", "rq-2"])
        with self.assertRaises(ValueError):
            self.repository.read_audit_events(limit=0)

    def test_unrelated_sqlite_database_is_not_silently_adopted(self):
        other_path = Path(self.temp_dir.name) / "other.sqlite"
        connection = sqlite3.connect(other_path)
        try:
            connection.execute("CREATE TABLE unrelated (value TEXT)")
            connection.commit()
        finally:
            connection.close()

        with self.assertRaises(ValueError):
            SQLiteGuardianRepository(other_path)

    def test_unrelated_view_is_rejected_without_changing_wal_mode(self):
        other_path = Path(self.temp_dir.name) / "other-view.sqlite"
        connection = sqlite3.connect(other_path)
        try:
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            connection.execute("CREATE VIEW unrelated_view AS SELECT 1 AS value")
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ValueError, "unrelated SQLite database"):
            SQLiteGuardianRepository(other_path)

        connection = sqlite3.connect(other_path)
        try:
            mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            view = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'view' AND name = 'unrelated_view'"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(mode.lower(), "wal")
        self.assertIsNotNone(view)

    def test_user_defined_state_trigger_is_rejected_before_commit(self):
        current = self.initialize()
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                """
                CREATE TRIGGER alter_guardian_state AFTER UPDATE ON guardian_state
                BEGIN
                    UPDATE guardian_state SET state = 'RUNNING' WHERE singleton = 1;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        next_record = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=current.epoch,
            state=current.state,
            request_id="trigger-state-test",
            operation_id="files.read",
        )
        with self.assertRaisesRegex(ValueError, "unexpected schema object"):
            self.repository.commit(
                expected_revision=current.revision,
                new_state=next_record,
                event=event,
            )

        connection = sqlite3.connect(self.database_path)
        try:
            row = connection.execute(
                "SELECT state, revision FROM guardian_state WHERE singleton = 1"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row, ("FROZEN", 0))

    def test_audit_trigger_cannot_erase_an_action_start_during_commit(self):
        current = self.initialize()
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                """
                CREATE TRIGGER erase_action_start AFTER INSERT ON guardian_audit
                WHEN NEW.event_type = 'ACTION_START_REQUESTED'
                BEGIN
                    DELETE FROM guardian_audit WHERE sequence = NEW.sequence;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        next_record = PersistedGuardianState(
            state=current.state,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_START_REQUESTED,
            epoch=current.epoch,
            state=current.state,
            request_id="trigger-audit-test",
            operation_id="files.read",
            action_epoch=current.epoch,
        )
        with self.assertRaisesRegex(ValueError, "unexpected schema object"):
            self.repository.commit(
                expected_revision=current.revision,
                new_state=next_record,
                event=event,
            )

        connection = sqlite3.connect(self.database_path)
        try:
            row = connection.execute(
                "SELECT revision FROM guardian_state WHERE singleton = 1"
            ).fetchone()
            starts = connection.execute(
                "SELECT COUNT(*) FROM guardian_audit WHERE event_type = 'ACTION_START_REQUESTED'"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(row[0], 0)
        self.assertEqual(starts, 0)

    def test_corrupt_database_is_rejected(self):
        corrupt_path = Path(self.temp_dir.name) / "corrupt.sqlite"
        corrupt_path.write_bytes(b"not a sqlite database")
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                SQLiteGuardianRepository(corrupt_path)
        finally:
            # sqlite3's raised exception may retain its traceback (and local
            # connection frame) until cyclic garbage collection runs.
            gc.collect()
            if corrupt_path.exists():
                corrupt_path.unlink()

    def test_non_absolute_path_is_rejected(self):
        with self.assertRaises(ValueError):
            SQLiteGuardianRepository("guardian.sqlite")

    def test_concurrent_repository_instances_use_compare_and_swap(self):
        second_repository = SQLiteGuardianRepository(self.database_path)
        current = self.initialize()
        winner = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.RESUME_AUTHORIZED,
            epoch=1,
            state=GuardianState.RUNNING,
        )
        self.repository.commit(expected_revision=0, new_state=winner, event=event)

        loser = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        loser_event = AuditEvent(
            event_type=AuditEventType.FREEZE_ACTIVATED,
            epoch=1,
            state=GuardianState.FROZEN,
        )
        with self.assertRaises(RuntimeError):
            second_repository.commit(
                expected_revision=0,
                new_state=loser,
                event=loser_event,
            )
        self.assertEqual(second_repository.load_state(), winner)


if __name__ == "__main__":
    unittest.main()
