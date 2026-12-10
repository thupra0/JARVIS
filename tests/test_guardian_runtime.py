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


def make_snapshot(
    state=GuardianState.RUNNING,
    *,
    epoch=5,
    runtime_id="runtime-1",
    gate=True,
    recovery=False,
    interrupted=False,
):
    return GuardianSnapshot(
        state=state,
        epoch=epoch,
        revision=epoch + 10,
        runtime_id=runtime_id,
        action_gate_open=gate,
        startup_recovery_required=recovery,
        interrupted_shutdown=interrupted,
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

    def reserve(self, request=None, snapshot=None):
        return self.registry.reserve_authorized_action(
            executor=self.executor,
            request=request or self.request,
            snapshot=snapshot or self.snapshot,
        )

    def start(self, request=None, snapshot=None, executor=None, epoch=None):
        snapshot = snapshot or self.snapshot
        return self.registry.start_authorized_action(
            executor=executor or self.executor,
            request=request or self.request,
            state_epoch=snapshot.epoch if epoch is None else epoch,
            snapshot=snapshot,
        )

    def complete(self, request=None, executor=None, epoch=5, runtime="runtime-1"):
        return self.registry.complete_authorized_action(
            executor=executor or self.executor,
            request=request or self.request,
            state_epoch=epoch,
            runtime_id=runtime,
        )

    def abort(self, request=None, executor=None, epoch=5, runtime="runtime-1"):
        return self.registry.abort_unstarted_action(
            executor=executor or self.executor,
            request=request or self.request,
            state_epoch=epoch,
            runtime_id=runtime,
        )

    def test_registry_rejects_contract_subclasses_at_mutation_boundaries(self):
        class HostileExecutor(AuthenticatedExecutorConnection):
            def __eq__(self, other):
                raise AssertionError("executor equality override executed")
        class HostileRequest(ActionRequest):
            def __eq__(self, other):
                raise AssertionError("request equality override executed")
        class HostileSnapshot(GuardianSnapshot):
            def __eq__(self, other):
                raise AssertionError("snapshot equality override executed")

        hostile_executor = HostileExecutor("executor-role-1", "connection-1")
        hostile_request = HostileRequest("action-1", "files.read", "a" * 64)
        hostile_snapshot = HostileSnapshot(
            state=GuardianState.RUNNING, epoch=5, revision=15,
            runtime_id="runtime-1", action_gate_open=True,
            startup_recovery_required=False, interrupted_shutdown=False,
            queued_request_ids=(),
        )
        with self.assertRaises(TypeError):
            self.registry.reserve_authorized_action(
                executor=hostile_executor, request=self.request, snapshot=self.snapshot
            )
        with self.assertRaises(TypeError):
            self.registry.reserve_authorized_action(
                executor=self.executor, request=hostile_request, snapshot=self.snapshot
            )
        with self.assertRaises(TypeError):
            self.registry.reserve_authorized_action(
                executor=self.executor, request=self.request, snapshot=hostile_snapshot
            )

        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        calls = (
            lambda: self.registry.start_authorized_action(
                executor=hostile_executor, request=self.request,
                state_epoch=5, snapshot=self.snapshot,
            ),
            lambda: self.registry.abort_unstarted_action(
                executor=hostile_executor, request=self.request,
                state_epoch=5, runtime_id="runtime-1",
            ),
            lambda: self.registry.complete_authorized_action(
                executor=hostile_executor, request=self.request,
                state_epoch=5, runtime_id="runtime-1",
            ),
        )
        for call in calls:
            with self.assertRaises(TypeError):
                call()


    def test_reserved_action_cannot_complete_before_start_boundary(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.complete(), ActionCompletionDecision.NOT_STARTED
        )
        self.assertEqual(
            self.registry.in_flight_action_ids(), frozenset({"action-1"})
        )

    def test_reservation_is_visible_until_exact_started_completion(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        self.assertEqual(
            self.registry.in_flight_action_ids(), frozenset({"action-1"})
        )
        self.assertEqual(self.complete(), ActionCompletionDecision.COMPLETED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_duplicate_request_cannot_be_reserved_twice(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.reserve(), ActionReservationDecision.DUPLICATE_REQUEST
        )
        self.assertEqual(len(self.registry.in_flight_action_ids()), 1)

    def test_wrong_executor_cannot_start_or_complete_an_action(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        wrong = AuthenticatedExecutorConnection("other-executor", "connection-1")
        self.assertEqual(
            self.start(executor=wrong), ActionStartDecision.IDENTITY_MISMATCH
        )
        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        self.assertEqual(
            self.complete(executor=wrong), ActionCompletionDecision.IDENTITY_MISMATCH
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_changed_digest_or_epoch_cannot_complete_an_action(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        altered = ActionRequest("action-1", "files.read", "b" * 64)
        self.assertEqual(
            self.complete(request=altered), ActionCompletionDecision.ACTION_MISMATCH
        )
        self.assertEqual(
            self.complete(epoch=6), ActionCompletionDecision.ACTION_MISMATCH
        )
        self.assertEqual(
            self.complete(runtime="runtime-2"), ActionCompletionDecision.ACTION_MISMATCH
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_started_action_cannot_be_started_again_or_aborted(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.start(), ActionStartDecision.STARTED)
        self.assertEqual(self.start(), ActionStartDecision.ALREADY_STARTED)
        self.assertEqual(self.abort(), ActionAbortDecision.ALREADY_STARTED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_unstarted_action_can_be_aborted_once(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(self.abort(), ActionAbortDecision.ABORTED)
        self.assertEqual(self.abort(), ActionAbortDecision.NOT_FOUND)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_wrong_executor_cannot_abort_reserved_action(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        wrong = AuthenticatedExecutorConnection("other-executor", "connection-1")
        self.assertEqual(
            self.abort(executor=wrong), ActionAbortDecision.IDENTITY_MISMATCH
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

    def test_capacity_exhaustion_fails_closed(self):
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        second = ActionRequest("action-2", "files.read", "b" * 64)
        self.assertEqual(
            self.reserve(request=second), ActionReservationDecision.RESERVED
        )
        third = ActionRequest("action-3", "files.read", "c" * 64)
        self.assertEqual(
            self.reserve(request=third), ActionReservationDecision.CAPACITY_EXCEEDED
        )

    def test_closed_or_recovery_required_snapshot_cannot_reserve_or_start(self):
        frozen = make_snapshot(GuardianState.FROZEN, epoch=6, gate=False)
        self.assertEqual(
            self.reserve(snapshot=frozen), ActionReservationDecision.ACTION_GATE_CLOSED
        )
        recovery = make_snapshot(epoch=5, recovery=True)
        self.assertEqual(
            self.reserve(snapshot=recovery), ActionReservationDecision.ACTION_GATE_CLOSED
        )
        self.assertEqual(self.reserve(), ActionReservationDecision.RESERVED)
        self.assertEqual(
            self.start(snapshot=frozen, epoch=5), ActionStartDecision.ACTION_GATE_CLOSED
        )
        self.assertEqual(
            self.start(snapshot=recovery), ActionStartDecision.ACTION_GATE_CLOSED
        )
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({"action-1"}))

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
