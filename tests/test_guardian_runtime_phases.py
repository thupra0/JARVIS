import unittest

from guardian.contracts import (
    ActionAbortDecision,
    ActionCompletionDecision,
    ActionRequest,
    ActionReservationDecision,
    ActionStartDecision,
    AuthenticatedExecutorConnection,
    GuardianSnapshot,
)
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.state import GuardianState


def running_snapshot(epoch=4, runtime_id="runtime-phase-test", gate=True):
    return GuardianSnapshot(
        state=GuardianState.RUNNING if gate else GuardianState.FROZEN,
        epoch=epoch,
        revision=epoch + 10,
        runtime_id=runtime_id,
        action_gate_open=gate,
        startup_recovery_required=False,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class ActionReservationPhaseTests(unittest.TestCase):
    def setUp(self):
        self.registry = InMemoryActionRuntimeRegistry()
        self.executor = AuthenticatedExecutorConnection(
            principal_id="executor-phase-role",
            connection_id="executor-phase-connection",
        )
        self.request = ActionRequest(
            request_id="phase-request-1",
            operation_id="files.read",
            canonical_action_digest="b" * 64,
        )
        self.snapshot = running_snapshot()

    def reserve(self):
        return self.registry.reserve_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=self.snapshot.epoch,
            runtime_id=self.snapshot.runtime_id,
        )

    def start(self):
        return self.registry.start_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=self.snapshot.epoch,
            snapshot=self.snapshot,
        )

    def complete(self):
        return self.registry.complete_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=self.snapshot.epoch,
            runtime_id=self.snapshot.runtime_id,
        )

    def abort(self):
        return self.registry.abort_unstarted_action(
            executor=self.executor,
            request=self.request,
            state_epoch=self.snapshot.epoch,
            runtime_id=self.snapshot.runtime_id,
        )

    def test_reserved_is_visible_but_not_completable_until_started(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )
        self.assertEqual(self.complete(), ActionCompletionDecision.NOT_STARTED)

        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        self.assertEqual(self.start(), ActionStartDecision.ALREADY_STARTED)
        self.assertEqual(self.complete(), ActionCompletionDecision.COMPLETED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_reserved_action_can_be_aborted_before_start(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.abort(), ActionAbortDecision.ABORTED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())
        self.assertEqual(self.start(), ActionStartDecision.NOT_FOUND)

    def test_started_action_cannot_be_aborted(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        self.assertEqual(self.abort(), ActionAbortDecision.ALREADY_STARTED)
        self.assertEqual(
            self.registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )
        self.assertEqual(self.complete(), ActionCompletionDecision.COMPLETED)

    def test_start_refuses_a_closed_or_stale_guardian_snapshot(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        frozen = running_snapshot(epoch=self.snapshot.epoch + 1, gate=False)
        self.assertEqual(
            self.registry.start_authorized_action(
                executor=self.executor,
                request=self.request,
                state_epoch=frozen.epoch,
                snapshot=frozen,
            ),
            ActionStartDecision.ACTION_GATE_CLOSED,
        )
        # A closed gate does not delete the reservation; a trusted adapter may
        # explicitly abort it without ever starting the side effect.
        self.assertEqual(self.abort(), ActionAbortDecision.ABORTED)

    def test_wrong_identity_cannot_start_or_abort_reservation(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        wrong = AuthenticatedExecutorConnection(
            principal_id="another-executor",
            connection_id="another-connection",
        )
        self.assertEqual(
            self.registry.start_authorized_action(
                executor=wrong,
                request=self.request,
                state_epoch=self.snapshot.epoch,
                snapshot=self.snapshot,
            ),
            ActionStartDecision.IDENTITY_MISMATCH,
        )
        self.assertEqual(
            self.registry.abort_unstarted_action(
                executor=wrong,
                request=self.request,
                state_epoch=self.snapshot.epoch,
                runtime_id=self.snapshot.runtime_id,
            ),
            ActionAbortDecision.IDENTITY_MISMATCH,
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({self.request.request_id}))


if __name__ == "__main__":
    unittest.main()
