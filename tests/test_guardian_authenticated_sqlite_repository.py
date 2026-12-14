from __future__ import annotations

import hashlib
import hmac
import shutil
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path

from guardian.authenticated_records import AuthenticatedPersistenceError
from guardian.authenticated_sqlite_repository import (
    AuthenticatedSQLiteGuardianRepository,
)
from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState
from guardian.state import GuardianState


class TestRecordSigner:
    def __init__(self):
        self._keys = {"test-key-1": b"synthetic-test-key-material-only"}

    def sign(self, key_id, digest):
        return hmac.new(self._keys[key_id], digest, hashlib.sha256).digest()

    def verify(self, key_id, digest, signature):
        key = self._keys.get(key_id)
        if key is None:
            return False
        expected = hmac.new(key, digest, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)


class MemoryAnchorStore:
    def __init__(self):
        self.value = None
        self.fail_next_update = False

    def read_anchor(self):
        return self.value

    def compare_and_swap(self, expected, replacement):
        if self.fail_next_update:
            self.fail_next_update = False
            return False
        if self.value != expected:
            return False
        self.value = replacement
        return True


class AuthenticatedSQLiteGuardianRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "guardian-authenticated.sqlite"
        self.signer = TestRecordSigner()
        self.anchor = MemoryAnchorStore()
        self.repository = self.make_repository()

    def tearDown(self):
        self.temp.cleanup()

    def make_repository(self, anchor=None):
        return AuthenticatedSQLiteGuardianRepository(
            self.path,
            signer=self.signer,
            key_id="test-key-1",
            anchor_store=anchor or self.anchor,
        )

    def initialize(self):
        return self.repository.initialize_frozen(runtime_id="guardian-runtime-test")

    def commit_event(
        self,
        *,
        event_type=AuditEventType.ACTION_QUEUED,
        request_id=None,
        action_epoch=None,
        reason_code="TEST_COMMIT",
    ):
        current = self.repository.load_state()
        candidate = PersistedGuardianState(
            state=current.state,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=event_type,
            epoch=candidate.epoch,
            state=candidate.state,
            request_id=request_id,
            action_epoch=action_epoch,
            reason_code=reason_code,
        )
        return self.repository.commit(
            expected_revision=current.revision,
            new_state=candidate,
            event=event,
        )

    def test_empty_database_without_anchor_is_uninitialized_not_repaired(self):
        self.assertIsNone(self.repository.load_state())
        self.assertEqual(self.repository.read_audit_events(), ())
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())
        self.assertIsNone(self.anchor.value)

    def test_explicit_first_install_writes_frozen_state_audit_and_anchor(self):
        record = self.initialize()
        self.assertEqual(record.state, GuardianState.FROZEN)
        self.assertEqual(record.epoch, 0)
        self.assertEqual(record.revision, 0)
        self.assertEqual(self.repository.load_state(), record)
        events = self.repository.read_audit_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, AuditEventType.STARTUP_FAIL_CLOSED)
        self.assertIsNotNone(self.anchor.value)

    def test_first_install_refuses_existing_state_or_anchor(self):
        self.initialize()
        with self.assertRaises(AuthenticatedPersistenceError):
            self.repository.initialize_frozen(runtime_id="another-runtime")

    def test_commit_signs_state_and_audit_and_advances_anchor(self):
        self.initialize()
        old_anchor = self.anchor.value
        saved = self.commit_event()
        self.assertEqual(saved.revision, 1)
        self.assertEqual(self.repository.load_state(), saved)
        self.assertEqual(len(self.repository.read_audit_events()), 2)
        self.assertNotEqual(self.anchor.value, old_anchor)

    def test_stale_revision_is_rejected_without_anchor_change(self):
        self.initialize()
        old_anchor = self.anchor.value
        candidate = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=9,
            runtime_id="guardian-runtime-test",
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=0,
            state=GuardianState.FROZEN,
            reason_code="STALE",
        )
        with self.assertRaises(RuntimeError):
            self.repository.commit(
                expected_revision=8,
                new_state=candidate,
                event=event,
            )
        self.assertEqual(self.anchor.value, old_anchor)
        # A stale caller is rejected, but the repository itself remains healthy.
        self.assertEqual(self.repository.load_state().revision, 0)

    def test_two_repository_instances_cannot_commit_from_the_same_snapshot(self):
        self.initialize()
        second_repository = self.make_repository()
        barrier = threading.Barrier(2)
        results = []

        def writer(repository, reason):
            current = repository.load_state()
            candidate = PersistedGuardianState(
                state=current.state,
                epoch=current.epoch,
                revision=current.revision + 1,
                runtime_id=current.runtime_id,
            )
            event = AuditEvent(
                event_type=AuditEventType.ACTION_QUEUED,
                epoch=candidate.epoch,
                state=candidate.state,
                reason_code=reason,
            )
            barrier.wait(timeout=5)
            try:
                results.append(
                    repository.commit(
                        expected_revision=current.revision,
                        new_state=candidate,
                        event=event,
                    )
                )
            except Exception as exc:
                results.append(exc)

        workers = (
            threading.Thread(target=writer, args=(self.repository, "WRITER_A")),
            threading.Thread(target=writer, args=(second_repository, "WRITER_B")),
        )
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(10)
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(sum(type(item) is PersistedGuardianState for item in results), 1)
        # Either writer instance may have observed the SQLite-first/anchor-second
        # intermediate state and conservatively poisoned itself. A fresh reader
        # must nevertheless see the single committed, fully anchored snapshot.
        fresh_reader = self.make_repository()
        self.assertEqual(fresh_reader.load_state().revision, 1)
        self.assertEqual(len(fresh_reader.read_audit_events()), 2)

    def test_unresolved_action_start_survives_and_completion_reconciles(self):
        self.initialize()
        self.commit_event(
            event_type=AuditEventType.ACTION_START_REQUESTED,
            request_id="action-001",
            action_epoch=0,
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:action-001"}),
        )
        self.commit_event(
            event_type=AuditEventType.ACTION_COMPLETED,
            request_id="action-001",
            action_epoch=0,
        )
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())

    def test_commit_does_not_report_success_when_sqlite_trigger_tampers_with_state(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                """
                CREATE TRIGGER tamper_state_after_update
                AFTER UPDATE ON guardian_authenticated_state
                BEGIN
                    UPDATE guardian_authenticated_state
                    SET payload = X'74616d7065726564'
                    WHERE singleton = 1;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        old_anchor = self.anchor.value
        with self.assertRaises(AuthenticatedPersistenceError):
            self.commit_event()
        # The transaction is rolled back before the anchor is advanced.
        self.assertEqual(self.anchor.value, old_anchor)
        with self.assertRaises(AuthenticatedPersistenceError):
            self.repository.load_state()
        reopened = self.make_repository()
        self.assertEqual(reopened.load_state().revision, 0)

    def test_first_install_does_not_report_success_when_insert_trigger_tampers(self):
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                """
                CREATE TRIGGER tamper_state_after_insert
                AFTER INSERT ON guardian_authenticated_state
                BEGIN
                    UPDATE guardian_authenticated_state
                    SET payload = X'74616d7065726564'
                    WHERE singleton = 1;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaises(AuthenticatedPersistenceError):
            self.initialize()
        # The first-install transaction is rolled back; no anchor is created.
        self.assertIsNone(self.anchor.value)
        self.assertIsNone(self.repository.load_state())

    def test_missing_anchor_fails_closed(self):
        self.initialize()
        self.anchor.value = None
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_anchor_ahead_of_database_fails_closed_after_database_restore(self):
        self.initialize()
        backup = Path(self.temp.name) / "old.sqlite"
        shutil.copy2(self.path, backup)
        self.commit_event()
        shutil.copy2(backup, self.path)
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_anchor_compare_and_swap_failure_poisons_repository(self):
        self.initialize()
        self.anchor.fail_next_update = True
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            self.commit_event()
        self.assertEqual(caught.exception.code, "ANCHOR_UPDATE_FAILED")
        with self.assertRaises(AuthenticatedPersistenceError):
            self.repository.load_state()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_text_state_columns_are_rejected_without_coercion(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                "UPDATE guardian_authenticated_state SET payload = 'tampered' WHERE singleton = 1"
            )
            connection.commit()
        finally:
            connection.close()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            reopened.load_state()
        self.assertEqual(caught.exception.code, "STATE_RECORD_COLUMNS_INVALID")

    def test_text_audit_columns_are_rejected_without_coercion(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                "UPDATE guardian_authenticated_audit SET signature = 'tampered' WHERE sequence = 1"
            )
            connection.commit()
        finally:
            connection.close()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            reopened.load_state()
        self.assertEqual(caught.exception.code, "AUDIT_RECORD_COLUMNS_INVALID")

    def test_audit_history_limit_is_checked_before_loading_rows(self):
        self.initialize()
        self.commit_event()
        reopened = self.make_repository()
        with patch(
            "guardian.authenticated_sqlite_repository._MAX_AUDIT_EVENTS", 1
        ):
            with self.assertRaises(AuthenticatedPersistenceError) as caught:
                reopened.load_state()
        self.assertEqual(caught.exception.code, "AUDIT_COLLECTION_TOO_LARGE")

    def test_tampered_state_payload_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                "UPDATE guardian_authenticated_state SET payload = ? WHERE singleton = 1",
                (b"tampered",),
            )
            connection.commit()
        finally:
            connection.close()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_tampered_state_signature_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                "UPDATE guardian_authenticated_state SET signature = ? WHERE singleton = 1",
                (b"invalid-signature",),
            )
            connection.commit()
        finally:
            connection.close()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_tampered_audit_digest_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(
                "UPDATE guardian_authenticated_audit SET digest = ? WHERE sequence = 1",
                (bytes(32),),
            )
            connection.commit()
        finally:
            connection.close()
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_tampered_anchor_is_rejected(self):
        self.initialize()
        self.anchor.value = b"not-a-canonical-anchor"
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_anchor_without_state_is_rejected(self):
        self.anchor.value = b"unexpected-anchor"
        reopened = self.make_repository()
        with self.assertRaises(AuthenticatedPersistenceError):
            reopened.load_state()

    def test_database_from_plaintext_repository_is_not_adopted(self):
        from guardian.sqlite_repository import SQLiteGuardianRepository

        plain_path = Path(self.temp.name) / "plain.sqlite"
        SQLiteGuardianRepository(plain_path)
        with self.assertRaises(ValueError):
            AuthenticatedSQLiteGuardianRepository(
                plain_path,
                signer=self.signer,
                key_id="test-key-1",
                anchor_store=self.anchor,
            )

    def test_audit_tail_is_bounded_and_preserves_order(self):
        self.initialize()
        self.commit_event(reason_code="SECOND")
        self.commit_event(reason_code="THIRD")
        tail = self.repository.read_audit_events(limit=2)
        self.assertEqual(len(tail), 2)
        self.assertEqual([event.reason_code for event in tail], ["SECOND", "THIRD"])

    def test_anchor_store_errors_fail_closed(self):
        class BrokenAnchorStore(MemoryAnchorStore):
            def read_anchor(self):
                raise OSError("synthetic anchor failure")

        repository = self.make_repository(BrokenAnchorStore())
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            repository.load_state()
        self.assertEqual(caught.exception.code, "ANCHOR_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
