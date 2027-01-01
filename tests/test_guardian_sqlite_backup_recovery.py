import sqlite3
import tempfile
import unittest
import stat
from types import SimpleNamespace
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState
from guardian.sqlite_backup import (
    _validated_path,
    create_verified_backup,
    restore_verified_backup,
)
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


class SQLiteBackupRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "guardian.sqlite"
        self.backup = self.root / "backup.sqlite"
        self.repository = SQLiteGuardianRepository(self.database)
        self.initial = self.repository.initialize_frozen(runtime_id="backup-test-runtime")

    def test_backup_and_restore_preserve_state_and_audit(self):
        updated = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=self.initial.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED, epoch=0,
            state=GuardianState.FROZEN, request_id="backup-rq-1",
            operation_id="files.read",
        )
        self.repository.commit(expected_revision=0, new_state=updated, event=event)
        expected_audit = self.repository.read_audit_events()

        create_verified_backup(self.database, self.backup)

        changed = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=2,
            runtime_id=self.initial.runtime_id,
        )
        later_event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED, epoch=0,
            state=GuardianState.FROZEN, request_id="backup-rq-2",
            operation_id="files.read",
        )
        self.repository.commit(expected_revision=1, new_state=changed, event=later_event)
        restore_verified_backup(self.backup, self.database)

        restored = SQLiteGuardianRepository(self.database)
        self.assertEqual(restored.load_state(), updated)
        self.assertEqual(restored.read_audit_events(), expected_audit)

    def test_corrupt_backup_is_rejected_without_changing_destination(self):
        before = self.repository.load_state()
        self.backup.write_bytes(b"not a sqlite database")
        with self.assertRaises(sqlite3.DatabaseError):
            restore_verified_backup(self.backup, self.database)
        self.assertEqual(self.repository.load_state(), before)

    def test_unrelated_sqlite_file_is_not_accepted_as_guardian_backup(self):
        connection = sqlite3.connect(self.backup)
        try:
            connection.execute("CREATE TABLE unrelated (value TEXT)")
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(ValueError):
            restore_verified_backup(self.backup, self.database)
        self.assertEqual(self.repository.load_state(), self.initial)

    def test_backup_creation_rejects_executable_schema_objects(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                """
                CREATE TRIGGER alter_state_on_backup AFTER UPDATE ON guardian_state
                BEGIN
                    UPDATE guardian_state SET state = 'RUNNING' WHERE singleton = 1;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ValueError, "unexpected schema object"):
            create_verified_backup(self.database, self.backup)
        self.assertFalse(self.backup.exists())

    def test_backup_restore_rejects_executable_schema_objects(self):
        create_verified_backup(self.database, self.backup)
        connection = sqlite3.connect(self.backup)
        try:
            connection.execute(
                """
                CREATE TRIGGER erase_audit_after_insert AFTER INSERT ON guardian_audit
                BEGIN
                    DELETE FROM guardian_audit WHERE sequence = NEW.sequence;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        before = self.repository.load_state()
        with self.assertRaisesRegex(ValueError, "unexpected schema object"):
            restore_verified_backup(self.backup, self.database)
        self.assertEqual(self.repository.load_state(), before)

    def test_backup_path_rejects_reparse_point_parent(self):
        real_lstat = Path.lstat

        def fake_lstat(candidate):
            if Path(candidate) == self.root:
                return SimpleNamespace(
                    st_mode=stat.S_IFLNK,
                    st_file_attributes=0x400,
                )
            return real_lstat(candidate)

        with patch.object(Path, "lstat", new=fake_lstat):
            with self.assertRaisesRegex(ValueError, "parent contains"):
                _validated_path(self.root / "backup.sqlite", "backup")

    def test_backup_path_rejects_reparse_point_destination(self):
        self.backup.write_bytes(b"placeholder")
        real_lstat = Path.lstat

        def fake_lstat(candidate):
            if Path(candidate) == self.backup:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG,
                    st_file_attributes=0x400,
                )
            return real_lstat(candidate)

        with patch.object(Path, "lstat", new=fake_lstat):
            with self.assertRaisesRegex(ValueError, "symbolic link or reparse point"):
                _validated_path(self.backup, "backup")

    def test_backup_path_checks_lstat_even_when_leaf_appears_missing(self):
        real_lstat = Path.lstat

        def fake_lstat(candidate):
            if Path(candidate) == self.backup:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG,
                    st_file_attributes=0x400,
                )
            return real_lstat(candidate)

        with patch.object(Path, "lstat", new=fake_lstat), \
             patch.object(Path, "exists", return_value=False), \
             patch.object(Path, "is_symlink", return_value=False):
            with self.assertRaisesRegex(ValueError, "symbolic link or reparse point"):
                _validated_path(self.backup, "backup")

    def test_backup_refuses_source_overwrite(self):
        with self.assertRaises(ValueError):
            create_verified_backup(self.database, self.database)


    def test_backup_preserves_unresolved_action_for_fail_closed_recovery(self):
        started = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=self.initial.runtime_id,
        )
        start_event = AuditEvent(
            event_type=AuditEventType.ACTION_START_REQUESTED, epoch=0,
            state=GuardianState.FROZEN, request_id="crash-window-action",
            operation_id="files.read", action_epoch=0,
            runtime_id=self.initial.runtime_id,
            canonical_action_digest="a" * 64,
        )
        self.repository.commit(
            expected_revision=0, new_state=started, event=start_event
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:crash-window-action"}),
        )
        create_verified_backup(self.database, self.backup)

        completed = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=2,
            runtime_id=self.initial.runtime_id,
        )
        complete_event = AuditEvent(
            event_type=AuditEventType.ACTION_COMPLETED, epoch=0,
            state=GuardianState.FROZEN, request_id="crash-window-action",
            operation_id="files.read", action_epoch=0,
            runtime_id=self.initial.runtime_id,
            canonical_action_digest="a" * 64,
        )
        self.repository.commit(
            expected_revision=1, new_state=completed, event=complete_event
        )
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())

        restore_verified_backup(self.backup, self.database)
        recovered = SQLiteGuardianRepository(self.database)
        self.assertEqual(
            recovered.unresolved_action_ids(),
            frozenset({"0:crash-window-action"}),
        )

    def test_later_epoch_completion_cannot_clear_older_unresolved_action(self):
        request_id = "reused-after-restart"
        frozen_started = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=self.initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=frozen_started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED, epoch=0,
                state=GuardianState.FROZEN, request_id=request_id,
                operation_id="files.read", action_epoch=0,
                runtime_id=self.initial.runtime_id,
                canonical_action_digest="a" * 64,
            ),
        )

        running = PersistedGuardianState(
            state=GuardianState.RUNNING, epoch=1, revision=2,
            runtime_id=self.initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=1,
            new_state=running,
            event=AuditEvent(
                event_type=AuditEventType.RESUME_AUTHORIZED, epoch=1,
                state=GuardianState.RUNNING,
                reason_code="TEST_NEW_EPOCH",
            ),
        )
        later_started = PersistedGuardianState(
            state=GuardianState.RUNNING, epoch=1, revision=3,
            runtime_id=self.initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=2,
            new_state=later_started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED, epoch=1,
                state=GuardianState.RUNNING, request_id=request_id,
                operation_id="files.read", action_epoch=1,
                runtime_id=self.initial.runtime_id,
                canonical_action_digest="b" * 64,
            ),
        )
        later_completed = PersistedGuardianState(
            state=GuardianState.RUNNING, epoch=1, revision=4,
            runtime_id=self.initial.runtime_id,
        )
        self.repository.commit(
            expected_revision=3,
            new_state=later_completed,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED, epoch=1,
                state=GuardianState.RUNNING, request_id=request_id,
                operation_id="files.read", action_epoch=1,
                runtime_id=self.initial.runtime_id,
                canonical_action_digest="b" * 64,
            ),
        )

        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:" + request_id}),
        )

    def test_backup_supports_reserved_characters_in_windows_style_names(self):
        source = self.root / "guardian snapshot #1.sqlite"
        destination = self.root / "backup snapshot #1.sqlite"
        SQLiteGuardianRepository(source).initialize_frozen(
            runtime_id="reserved-name-test"
        )
        create_verified_backup(source, destination)
        restored = SQLiteGuardianRepository(destination)
        self.assertEqual(restored.load_state().state, GuardianState.FROZEN)

    def test_concurrent_writers_have_one_compare_and_swap_winner(self):
        contender_count = 16

        def attempt(index):
            repository = SQLiteGuardianRepository(self.database, busy_timeout_ms=10000)
            candidate = PersistedGuardianState(
                state=GuardianState.FROZEN, epoch=0, revision=1,
                runtime_id=self.initial.runtime_id,
            )
            event = AuditEvent(
                event_type=AuditEventType.ACTION_QUEUED, epoch=0,
                state=GuardianState.FROZEN, request_id=f"stress-rq-{index}",
                operation_id="files.read",
            )
            try:
                repository.commit(expected_revision=0, new_state=candidate, event=event)
                return "won"
            except RuntimeError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=contender_count) as pool:
            results = list(pool.map(attempt, range(contender_count)))

        self.assertEqual(results.count("won"), 1)
        self.assertEqual(results.count("conflict"), contender_count - 1)
        self.assertEqual(self.repository.load_state().revision, 1)
        self.assertEqual(len(self.repository.read_audit_events()), 2)



class SQLiteStaleSidecarTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "guardian.sqlite"
        self.backup = self.root / "backup.sqlite"
        SQLiteGuardianRepository(self.database).initialize_frozen(
            runtime_id="sidecar-test-runtime"
        )
        create_verified_backup(self.database, self.backup)

    def test_restore_refuses_a_destination_with_leftover_sidecar_files(self):
        original = self.database.read_bytes()
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(f"{self.database}{suffix}")
            sidecar.write_bytes(b"leftover")
            with self.subTest(suffix=suffix):
                with self.assertRaises(ValueError):
                    restore_verified_backup(self.backup, self.database)
                self.assertEqual(self.database.read_bytes(), original)
                self.assertEqual(sidecar.read_bytes(), b"leftover")
            sidecar.unlink()
        restore_verified_backup(self.backup, self.database)

    def test_backup_refuses_a_destination_with_a_leftover_journal(self):
        target = self.root / "second.sqlite"
        Path(f"{target}-journal").write_bytes(b"leftover")
        with self.assertRaises(ValueError):
            create_verified_backup(self.database, target)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
