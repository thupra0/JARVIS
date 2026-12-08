import unittest

from guardian.contracts import (
    ActionCompletionDecision,
    ActionRequest,
    ActionReservationDecision,
    AuthenticatedExecutorConnection,
    GuardianSnapshot,
)
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.state import GuardianState


def make_snapshot(
    state=GuardianState.RUNNING,
    *,
    epoch=5,
    runtime_id="runtime-1",
    gate=True,
):
    return GuardianSnapshot(
        state=state,
        epoch=epoch,
        revision=epoch + 10,
        runtime_id=runtime_id,
        action_gate_open=gate,
        startup_recovery_required=False,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class InMemoryActionRuntimeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = InMemoryActionRuntimeRegistry(
            max_in_flight=2, max_seen_per_runtime=4
        )
        self.executor = AuthenticatedExecutorConnection(
            "executor-role-1", "connection-1"
        )
        self.request = ActionRequest("action-1", "files.read", "a" * 64)
        self.snapshot = make_snapshot()

    def reserve(self):
        return self.registry.reserve_authorized_action(
            executor=self.executor, request=self.request, snapshot=self.snapshot
        )

    def test_reservation_is_visible_until_exact_completion(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.registry.in_flight_action_ids(), frozenset({"action-1"})
        )
        self.assertEqual(
            self.registry.complete_authorized_action(
                executor=self.executor, request=self.request, state_epoch=5,
                runtime_id="runtime-1",
            ),
            ActionCompletionDecision.COMPLETED,
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_duplicate_request_cannot_be_reserved_twice(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.reserve(), ActionReservationDecision.DUPLICATE_REQUEST
        )
        self.assertEqual(len(self.registry.in_flight_action_ids()), 1)

    def test_wrong_executor_cannot_complete_an_action(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        wrong = AuthenticatedExecutorConnection("other-executor", "connection-1")
        result = self.registry.complete_authorized_action(
            executor=wrong, request=self.request, state_epoch=5,
                runtime_id="runtime-1",
        )
        self.assertEqual(result, ActionCompletionDecision.IDENTITY_MISMATCH)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_changed_digest_or_epoch_cannot_complete_an_action(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        altered = ActionRequest("action-1", "files.read", "b" * 64)
        self.assertEqual(
            self.registry.complete_authorized_action(
                executor=self.executor, request=altered, state_epoch=5,
                runtime_id="runtime-1",
            ),
            ActionCompletionDecision.ACTION_MISMATCH,
        )
        self.assertEqual(
            self.registry.complete_authorized_action(
                executor=self.executor, request=self.request, state_epoch=6,
                runtime_id="runtime-1",
            ),
            ActionCompletionDecision.ACTION_MISMATCH,
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_capacity_exhaustion_fails_closed(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        second = ActionRequest("action-2", "files.read", "b" * 64)
        self.assertEqual(
            self.registry.reserve_authorized_action(
                executor=self.executor, request=second, snapshot=self.snapshot
            ),
            ActionReservationDecision.RESERVED,
        )
        third = ActionRequest("action-3", "files.read", "c" * 64)
        self.assertEqual(
            self.registry.reserve_authorized_action(
                executor=self.executor, request=third, snapshot=self.snapshot
            ),
            ActionReservationDecision.CAPACITY_EXCEEDED,
        )

    def test_closed_or_stale_guardian_snapshot_cannot_reserve(self):
        frozen = make_snapshot(GuardianState.FROZEN, epoch=6, gate=False)
        self.assertEqual(
            self.registry.reserve_authorized_action(
                executor=self.executor, request=self.request, snapshot=frozen
            ),
            ActionReservationDecision.ACTION_GATE_CLOSED,
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_runtime_change_never_discards_an_active_reservation(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        next_runtime = make_snapshot(epoch=0, runtime_id="runtime-2")
        other = ActionRequest("action-2", "files.read", "b" * 64)
        self.assertEqual(
            self.registry.reserve_authorized_action(
                executor=self.executor, request=other, snapshot=next_runtime
            ),
            ActionReservationDecision.UNAVAILABLE,
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))


if __name__ == "__main__":
    unittest.main()
