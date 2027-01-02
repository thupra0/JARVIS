"""Cross-process crash-window tests for Guardian's SQLite reference journal.

These tests validate SQLite transaction recovery and durable action identity
across actual child-process termination. They do not establish production
storage integrity, anti-rollback or Windows ACL security.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from guardian.contracts import (
    ActionReconciliationAuthorization,
    ActionReconciliationEvidence,
    ActionReconciliationOutcome,
    AuditEventType,
)
from guardian.controller import GuardianController
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


_CHILD = r"""
import sys
import time
from pathlib import Path

from guardian.contracts import (
    ActionReconciliationAuthorization,
    ActionReconciliationEvidence,
    ActionReconciliationOutcome,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.controller import GuardianController
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState

database = Path(sys.argv[1])
marker = Path(sys.argv[2])
mode = sys.argv[3]

class CrashInsideCommitRepository(SQLiteGuardianRepository):
    def _insert_event(self, connection, event):
        SQLiteGuardianRepository._insert_event(connection, event)
        should_block = (
            mode == "before_commit"
            and event.event_type is AuditEventType.ACTION_START_REQUESTED
        ) or (
            mode == "during_reconciliation"
            and event.event_type is AuditEventType.ACTION_RECONCILED
        )
        if should_block:
            marker.write_text("INSERTED_NOT_COMMITTED", encoding="ascii")
            while True:
                time.sleep(1)

repository_type = (
    CrashInsideCommitRepository
    if mode in ("before_commit", "during_reconciliation")
    else SQLiteGuardianRepository
)
repository = repository_type(database)
record = repository.initialize_frozen(runtime_id="crash-runtime")
next_record = PersistedGuardianState(
    state=record.state,
    epoch=record.epoch,
    revision=record.revision + 1,
    runtime_id=record.runtime_id,
)
repository.commit(
    expected_revision=record.revision,
    new_state=next_record,
    event=AuditEvent(
        event_type=AuditEventType.ACTION_START_REQUESTED,
        epoch=record.epoch,
        state=record.state,
        request_id="crash-request",
        operation_id="files.read",
        reason_code="EXECUTOR_REQUESTED_ACTION_START",
        action_epoch=record.epoch,
        runtime_id=record.runtime_id,
        canonical_action_digest="d" * 64,
    ),
)
if mode == "during_reconciliation":
    action = repository.unresolved_action_records()[0]

    class EvidenceProvider:
        def collect_terminal_evidence(self, snapshot, unresolved):
            return ActionReconciliationEvidence(
                action=unresolved,
                outcome=ActionReconciliationOutcome.OBSERVED_FAILED,
                evidence_id="child-independent-proof",
                reason_code="EXTERNAL_TERMINAL_FAILURE_VERIFIED",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                expires_at_monotonic=time.monotonic() + 30.0,
            )

    class Authorizer:
        def authorize_action_reconciliation(self, snapshot, evidence):
            return ActionReconciliationAuthorization(
                authorization_id="child-owner-approval",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                action=evidence.action,
                outcome=evidence.outcome,
                evidence_id=evidence.evidence_id,
                expires_at_monotonic=time.monotonic() + 30.0,
            )

    controller = GuardianController(
        repository=repository,
        authorization=object(),
        action_registry=type("Registry", (), {"in_flight_action_ids": lambda self: frozenset()})(),
        shutdown_evidence=object(),
        shutdown_coordinator=object(),
        freeze_coordinator=object(),
        resume_coordinator=object(),
        max_queued_actions=0,
        reconciliation_evidence=EvidenceProvider(),
        reconciliation_authorizer=Authorizer(),
    )
    controller.reconcile_action(request_id=action.request_id)
else:
    marker.write_text("COMMITTED", encoding="ascii")
while True:
    time.sleep(1)
"""


class _EmptyRegistry:
    def in_flight_action_ids(self):
        return frozenset()


class _IndependentEvidence:
    def __init__(self, action):
        self.action = action

    def collect_terminal_evidence(self, snapshot, action):
        if action != self.action:
            return None
        return ActionReconciliationEvidence(
            action=action,
            outcome=ActionReconciliationOutcome.OBSERVED_FAILED,
            evidence_id="external-proof-after-restart",
            reason_code="EXTERNAL_TERMINAL_FAILURE_VERIFIED",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            expires_at_monotonic=time.monotonic() + 30.0,
        )


class _HumanAuthorizer:
    def authorize_action_reconciliation(self, snapshot, evidence):
        return ActionReconciliationAuthorization(
            authorization_id="owner-approval-after-restart",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            action=evidence.action,
            outcome=evidence.outcome,
            evidence_id=evidence.evidence_id,
            expires_at_monotonic=time.monotonic() + 30.0,
        )


class GuardianReconciliationProcessRestartTests(unittest.TestCase):
    def _start_and_kill_child(self, database: Path, marker: Path, mode: str) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", _CHILD, str(database), str(marker), mode],
            cwd=Path.cwd(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if marker.exists():
                    return_code = process.poll()
                    if return_code is not None:
                        self.fail(
                            f"child exited with {return_code} after writing crash marker"
                        )
                    process.terminate()
                    process.wait(timeout=10.0)
                    return
                return_code = process.poll()
                if return_code is not None:
                    self.fail(f"child exited before crash marker with {return_code}")
                time.sleep(0.02)
            self.fail(f"child did not reach {mode} crash point")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10.0)

    def test_process_death_before_commit_rolls_back_state_and_action_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "guardian.sqlite"
            marker = root / "inserted.marker"
            self._start_and_kill_child(database, marker, "before_commit")

            reopened = SQLiteGuardianRepository(database)
            record = reopened.load_state()
            self.assertIsNotNone(record)
            self.assertEqual(record.state, GuardianState.FROZEN)
            self.assertEqual(record.revision, 0)
            self.assertEqual(reopened.unresolved_action_records(), ())
            self.assertEqual(
                tuple(event.event_type for event in reopened.read_audit_events()),
                (AuditEventType.STARTUP_FAIL_CLOSED,),
            )

    def test_process_death_during_reconciliation_commit_keeps_action_unresolved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "guardian.sqlite"
            marker = root / "reconcile-inserted.marker"
            self._start_and_kill_child(database, marker, "during_reconciliation")

            reopened = SQLiteGuardianRepository(database)
            record = reopened.load_state()
            self.assertIsNotNone(record)
            self.assertEqual(record.state, GuardianState.FROZEN)
            # Controller startup commits a fresh FROZEN epoch before reconciliation.
            self.assertEqual(record.revision, 2)
            unresolved = reopened.unresolved_action_records()
            self.assertEqual(len(unresolved), 1)
            self.assertEqual(unresolved[0].request_id, "crash-request")
            self.assertFalse(
                any(
                    event.event_type is AuditEventType.ACTION_RECONCILED
                    for event in reopened.read_audit_events()
                )
            )

            controller = GuardianController(
                repository=reopened,
                authorization=object(),
                action_registry=_EmptyRegistry(),
                shutdown_evidence=object(),
                shutdown_coordinator=object(),
                freeze_coordinator=object(),
                resume_coordinator=object(),
                max_queued_actions=0,
                reconciliation_evidence=_IndependentEvidence(unresolved[0]),
                reconciliation_authorizer=_HumanAuthorizer(),
            )
            result = controller.reconcile_action(request_id="crash-request")
            self.assertTrue(result.applied, result.reason_code)
            verified = SQLiteGuardianRepository(database)
            self.assertEqual(verified.unresolved_action_records(), ())

    def test_process_death_after_commit_reconstructs_action_and_controller_reconciles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "guardian.sqlite"
            marker = root / "committed.marker"
            self._start_and_kill_child(database, marker, "after_commit")

            repository = SQLiteGuardianRepository(database)
            records = repository.unresolved_action_records()
            self.assertEqual(len(records), 1)
            action = records[0]
            self.assertEqual(action.request_id, "crash-request")
            self.assertEqual(action.operation_id, "files.read")
            self.assertEqual(action.runtime_id, "crash-runtime")

            controller = GuardianController(
                repository=repository,
                authorization=object(),
                action_registry=_EmptyRegistry(),
                shutdown_evidence=object(),
                shutdown_coordinator=object(),
                freeze_coordinator=object(),
                resume_coordinator=object(),
                max_queued_actions=0,
                reconciliation_evidence=_IndependentEvidence(action),
                reconciliation_authorizer=_HumanAuthorizer(),
            )
            self.assertEqual(controller.state, GuardianState.FROZEN)
            self.assertIn("0:crash-request", controller.recovery_pending_action_ids)
            result = controller.reconcile_action(request_id="crash-request")
            self.assertTrue(result.applied, result.reason_code)

            verified = SQLiteGuardianRepository(database)
            self.assertEqual(verified.unresolved_action_records(), ())
            self.assertEqual(verified.unresolved_action_ids(), frozenset())
            self.assertEqual(
                verified.read_audit_events()[-1].authorization_id,
                "owner-approval-after-restart",
            )


if __name__ == "__main__":
    unittest.main()
