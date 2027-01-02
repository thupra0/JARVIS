import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from guardian.authenticated_sqlite import (
    AnchorCheckpoint,
    AuthenticatedSQLiteGuardianRepository,
)
from guardian.contracts import (
    ActionReconciliationOutcome,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


class FakeKeyProvider:
    def get_key(self):
        return b"JARVIS-reconciliation-test-key-material-32-bytes"


class InMemoryMonotonicAnchor:
    def __init__(self):
        self.checkpoint = None

    def read(self):
        return self.checkpoint

    def initialize_if_empty(self, *, counter, digest):
        if self.checkpoint is not None:
            return False
        self.checkpoint = AnchorCheckpoint(counter, digest)
        return True

    def advance(self, *, expected_counter, new_counter, digest):
        if (
            self.checkpoint is None
            or self.checkpoint.counter != expected_counter
            or new_counter != expected_counter + 1
        ):
            return False
        self.checkpoint = AnchorCheckpoint(new_counter, digest)
        return True


class DurableReconciliationAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "guardian.sqlite"
        self.repository = SQLiteGuardianRepository(self.database)
        self.record = self.repository.initialize_frozen(
            runtime_id="reconciliation-runtime"
        )

    def commit(self, event):
        updated = PersistedGuardianState(
            state=self.record.state,
            epoch=self.record.epoch,
            revision=self.record.revision + 1,
            runtime_id=self.record.runtime_id,
        )
        self.record = self.repository.commit(
            expected_revision=self.record.revision,
            new_state=updated,
            event=event,
        )

    def start_action(self, request_id="request-1", *, digest="a" * 64):
        self.commit(
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=self.record.epoch,
                state=self.record.state,
                request_id=request_id,
                operation_id="files.read",
                action_epoch=self.record.epoch,
                runtime_id=self.record.runtime_id,
                canonical_action_digest=digest,
            )
        )

    def reconcile(
        self,
        outcome,
        *,
        request_id="request-1",
        digest="a" * 64,
        event_type=AuditEventType.ACTION_RECONCILED,
        authorization_id="owner-auth-1",
    ):
        self.commit(
            AuditEvent(
                event_type=event_type,
                epoch=self.record.epoch,
                state=self.record.state,
                request_id=request_id,
                operation_id="files.read",
                reason_code="OWNER_REVIEWED_OUTCOME",
                action_epoch=self.record.epoch,
                runtime_id=self.record.runtime_id,
                canonical_action_digest=digest,
                reconciliation_outcome=outcome,
                authorization_id=(
                    authorization_id
                    if event_type is AuditEventType.ACTION_RECONCILED
                    else None
                ),
            )
        )

    def test_unknown_disposition_is_durable_but_remains_operationally_unresolved(self):
        self.start_action()
        records = self.repository.unresolved_action_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].runtime_id, self.record.runtime_id)
        self.assertEqual(records[0].request_id, "request-1")
        self.assertEqual(records[0].operation_id, "files.read")
        self.assertEqual(records[0].action_epoch, self.record.epoch)
        self.assertEqual(records[0].canonical_action_digest, "a" * 64)
        self.reconcile(ActionReconciliationOutcome.OUTCOME_UNKNOWN)
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:request-1"}),
        )
        events = self.repository.read_audit_events()
        self.assertEqual(
            events[-1].reconciliation_outcome,
            ActionReconciliationOutcome.OUTCOME_UNKNOWN,
        )
        self.assertEqual(events[-1].authorization_id, "owner-auth-1")

    def test_observed_terminal_outcomes_clear_exact_matching_action(self):
        for outcome in (
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            ActionReconciliationOutcome.OBSERVED_FAILED,
        ):
            with self.subTest(outcome=outcome):
                temp = tempfile.TemporaryDirectory()
                self.addCleanup(temp.cleanup)
                repository = SQLiteGuardianRepository(
                    Path(temp.name) / "guardian.sqlite"
                )
                record = repository.initialize_frozen(
                    runtime_id="terminal-reconciliation-runtime"
                )
                start = PersistedGuardianState(
                    state=record.state,
                    epoch=record.epoch,
                    revision=record.revision + 1,
                    runtime_id=record.runtime_id,
                )
                repository.commit(
                    expected_revision=record.revision,
                    new_state=start,
                    event=AuditEvent(
                        event_type=AuditEventType.ACTION_START_REQUESTED,
                        epoch=record.epoch,
                        state=record.state,
                        request_id="terminal-request",
                        operation_id="files.read",
                        action_epoch=record.epoch,
                        runtime_id=record.runtime_id,
                        canonical_action_digest="b" * 64,
                    ),
                )
                reconciled = PersistedGuardianState(
                    state=record.state,
                    epoch=record.epoch,
                    revision=start.revision + 1,
                    runtime_id=record.runtime_id,
                )
                repository.commit(
                    expected_revision=start.revision,
                    new_state=reconciled,
                    event=AuditEvent(
                        event_type=AuditEventType.ACTION_RECONCILED,
                        epoch=record.epoch,
                        state=record.state,
                        request_id="terminal-request",
                        operation_id="files.read",
                        reason_code="OWNER_REVIEWED_OUTCOME",
                        action_epoch=record.epoch,
                        runtime_id=record.runtime_id,
                        canonical_action_digest="b" * 64,
                        reconciliation_outcome=outcome,
                        authorization_id="owner-auth-terminal",
                    ),
                )
                self.assertEqual(repository.unresolved_action_ids(), frozenset())

    def test_legacy_unresolved_start_without_exact_identity_stays_pending(self):
        self.commit(
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=self.record.epoch,
                state=self.record.state,
                request_id="legacy-request",
                operation_id="files.read",
                reason_code="LEGACY_ACTION_START",
            )
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:legacy-request"}),
        )
        with self.assertRaisesRegex(ValueError, "missing its exact identity"):
            self.repository.unresolved_action_records()

    def test_reconciliation_requires_exact_durable_start_identity(self):
        self.start_action()
        with self.assertRaisesRegex(ValueError, "exact durable action start"):
            self.reconcile(
                ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
                digest="c" * 64,
            )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:request-1"}),
        )

    def test_duplicate_approved_disposition_is_rejected(self):
        self.start_action()
        self.reconcile(ActionReconciliationOutcome.OUTCOME_UNKNOWN)
        with self.assertRaisesRegex(RuntimeError, "unknown reconciliation disposition"):
            self.reconcile(ActionReconciliationOutcome.OUTCOME_UNKNOWN)
        self.assertEqual(
            sum(
                event.event_type is AuditEventType.ACTION_RECONCILED
                for event in self.repository.read_audit_events()
            ),
            1,
        )

    def test_later_observed_terminal_evidence_can_resolve_prior_unknown(self):
        self.start_action()
        self.reconcile(ActionReconciliationOutcome.OUTCOME_UNKNOWN)
        self.reconcile(ActionReconciliationOutcome.OBSERVED_SUCCEEDED)
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())
        self.assertEqual(self.repository.unresolved_action_records(), ())
        events = self.repository.read_audit_events()
        self.assertEqual(
            events[-2].reconciliation_outcome,
            ActionReconciliationOutcome.OUTCOME_UNKNOWN,
        )
        self.assertEqual(
            events[-1].reconciliation_outcome,
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
        )

    def test_authorization_denial_is_audited_without_resolving_action(self):
        self.start_action()
        self.reconcile(
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            event_type=AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:request-1"}),
        )
        self.assertEqual(
            self.repository.read_audit_events()[-1].event_type,
            AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
        )

    def test_v3_database_migrates_reconciliation_columns_without_rewriting_history(self):
        self.start_action()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "ALTER TABLE guardian_audit DROP COLUMN reconciliation_outcome"
            )
            connection.execute(
                "ALTER TABLE guardian_audit DROP COLUMN authorization_id"
            )
            connection.execute("PRAGMA user_version = 3")
            connection.commit()
        finally:
            connection.close()

        migrated = SQLiteGuardianRepository(self.database)
        self.assertEqual(
            migrated.unresolved_action_ids(),
            frozenset({"0:request-1"}),
        )
        connection = sqlite3.connect(self.database)
        try:
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(guardian_audit)")
            }
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        finally:
            connection.close()
        self.assertIn("reconciliation_outcome", columns)
        self.assertIn("authorization_id", columns)
        self.assertEqual(version, 4)

    def test_unrelated_operation_terminal_does_not_clear_matching_action(self):
        self.start_action()
        self.commit(
            AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=self.record.epoch,
                state=self.record.state,
                request_id="request-1",
                operation_id="files.delete",
                action_epoch=self.record.epoch,
            )
        )
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({"0:request-1"}),
        )
        self.assertEqual(
            self.repository.unresolved_action_records()[0].operation_id,
            "files.read",
        )
        self.reconcile(ActionReconciliationOutcome.OBSERVED_SUCCEEDED)
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())

    def test_terminal_lifecycle_event_prevents_later_reconciliation(self):
        self.start_action()
        self.commit(
            AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=self.record.epoch,
                state=self.record.state,
                request_id="request-1",
                operation_id="files.read",
                action_epoch=self.record.epoch,
            )
        )
        with self.assertRaisesRegex(RuntimeError, "terminal lifecycle event"):
            self.reconcile(ActionReconciliationOutcome.OBSERVED_SUCCEEDED)

    def test_authenticated_audit_chain_covers_reconciliation_metadata(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        database = Path(temp.name) / "authenticated.sqlite"
        anchor = InMemoryMonotonicAnchor()
        repository = AuthenticatedSQLiteGuardianRepository(
            database,
            key_provider=FakeKeyProvider(),
            monotonic_anchor=anchor,
        )
        record = repository.initialize_frozen(
            runtime_id="authenticated-reconciliation-runtime"
        )
        started = PersistedGuardianState(
            state=record.state,
            epoch=record.epoch,
            revision=record.revision + 1,
            runtime_id=record.runtime_id,
        )
        repository.commit(
            expected_revision=record.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=record.epoch,
                state=record.state,
                request_id="auth-request",
                operation_id="files.read",
                action_epoch=record.epoch,
                runtime_id=record.runtime_id,
                canonical_action_digest="d" * 64,
            ),
        )
        reconciled = PersistedGuardianState(
            state=record.state,
            epoch=record.epoch,
            revision=started.revision + 1,
            runtime_id=record.runtime_id,
        )
        repository.commit(
            expected_revision=started.revision,
            new_state=reconciled,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_RECONCILED,
                epoch=record.epoch,
                state=record.state,
                request_id="auth-request",
                operation_id="files.read",
                reason_code="OWNER_REVIEWED_OUTCOME",
                action_epoch=record.epoch,
                runtime_id=record.runtime_id,
                canonical_action_digest="d" * 64,
                reconciliation_outcome=ActionReconciliationOutcome.OUTCOME_UNKNOWN,
                authorization_id="owner-auth-2",
            ),
        )
        self.assertEqual(repository.verify_integrity(), reconciled)

        for column, value in (
            ("authorization_id", "tampered-auth-id"),
            ("reconciliation_outcome", "OBSERVED_SUCCEEDED"),
        ):
            copy = Path(temp.name) / f"tampered-{column}.sqlite"
            shutil.copy2(database, copy)
            connection = sqlite3.connect(copy)
            try:
                connection.execute(
                    f"UPDATE guardian_audit SET {column} = ? "
                    "WHERE event_type = ?",
                    (value, AuditEventType.ACTION_RECONCILED.value),
                )
                connection.commit()
            finally:
                connection.close()
            tampered = AuthenticatedSQLiteGuardianRepository(
                copy,
                key_provider=FakeKeyProvider(),
                monotonic_anchor=anchor,
            )
            with self.subTest(column=column):
                with self.assertRaisesRegex(ValueError, "audit-chain authentication failed"):
                    tampered.verify_integrity()


if __name__ == "__main__":
    unittest.main()
