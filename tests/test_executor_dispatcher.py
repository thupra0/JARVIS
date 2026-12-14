from __future__ import annotations

import threading
import time
import unittest
from unittest.mock import patch

from executor.dispatcher import (
    DispatchStatus,
    ExecutionContext,
    ExecutionTimedOut,
    InProcessDispatcher,
)
from executor.registry import (
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)


def make_registry(*, timeout=1000, output=16):
    spec = OperationSpec(
        operation_id="fixture.echo",
        schema_version=1,
        description="Echo a bounded fixture",
        risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False,
        max_timeout_ms=timeout,
        max_output_bytes=output,
        parameters=(ParameterRule("value", ParameterKind.STRING, min_length=1, max_length=32),),
    )
    return OperationRegistry((spec,))


def make_proposal(*, timeout=500, output=8, value="hello"):
    return OperationProposal("fixture.echo", 1, {"value": value}, timeout, output)


class InProcessDispatcherTests(unittest.TestCase):
    def dispatcher(self, handler, *, authorize=lambda proposal: True, timeout=1000, output=16):
        return InProcessDispatcher(
            make_registry(timeout=timeout, output=output),
            {"fixture.echo": handler},
            authorizer=authorize,
        )

    def test_success_returns_exact_bounded_bytes(self):
        dispatcher = self.dispatcher(lambda ctx, params: params["value"].encode())
        result = dispatcher.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"hello")

    def test_handler_can_write_incremental_output(self):
        def handler(ctx, params):
            ctx.write(b"he")
            ctx.write(b"llo")
            return b""
        result = self.dispatcher(handler).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"hello")

    def test_registry_rejection_prevents_handler(self):
        called = []
        result = self.dispatcher(lambda ctx, params: called.append(True) or b"").dispatch(
            OperationProposal("not.registered", 1, {}, 1, 0)
        )
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "OPERATION_NOT_REGISTERED")
        self.assertEqual(called, [])

    def test_authorization_false_denies_before_handler(self):
        called = []
        result = self.dispatcher(
            lambda ctx, params: called.append(True) or b"",
            authorize=lambda proposal: False,
        ).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "AUTHORIZATION_REQUIRED")
        self.assertEqual(called, [])

    def test_invalid_cancellation_token_is_rejected_before_authorizer(self):
        called = []
        result = self.dispatcher(
            lambda ctx, params: b"",
            authorize=lambda proposal: called.append(True) or True,
        ).dispatch(make_proposal(), cancel_event=object())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "INVALID_CANCELLATION_TOKEN")
        self.assertEqual(called, [])

    def test_pre_cancelled_request_does_not_call_authorizer(self):
        event = threading.Event()
        event.set()
        called = []
        result = self.dispatcher(
            lambda ctx, params: b"",
            authorize=lambda proposal: called.append(True) or True,
        ).dispatch(make_proposal(), cancel_event=event)
        self.assertEqual(result.status, DispatchStatus.CANCELLED)
        self.assertEqual(called, [])

    def test_authorizer_latency_consumes_request_deadline(self):
        called = []
        handler_called = []
        def authorizer(proposal):
            called.append(True)
            time.sleep(0.03)
            return True
        result = self.dispatcher(
            lambda ctx, params: handler_called.append(True) or b"",
            authorize=authorizer,
            timeout=1000,
        ).dispatch(make_proposal(timeout=1))
        self.assertEqual(result.status, DispatchStatus.TIMED_OUT)
        self.assertEqual(called, [True])
        self.assertEqual(handler_called, [])

    def test_queued_request_times_out_before_consuming_authorization(self):
        entered = threading.Event()
        release = threading.Event()
        authorizations = []
        results = []

        def authorizer(proposal):
            authorizations.append(proposal.operation_id)
            return True

        def handler(ctx, params):
            entered.set()
            release.wait(timeout=2)
            return b"first"

        dispatcher = self.dispatcher(handler, authorize=authorizer, timeout=1000)
        first = threading.Thread(
            target=lambda: results.append(dispatcher.dispatch(make_proposal(timeout=1000)))
        )
        first.start()
        self.assertTrue(entered.wait(timeout=1))

        second = dispatcher.dispatch(make_proposal(timeout=30))
        self.assertEqual(second.status, DispatchStatus.TIMED_OUT)
        self.assertEqual(authorizations, ["fixture.echo"])

        release.set()
        first.join(timeout=2)
        self.assertFalse(first.is_alive())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, DispatchStatus.SUCCEEDED)

    def test_start_callback_overrun_enters_handler_before_timeout_checkpoint(self):
        events = []
        clock = {"value": 0.0}

        def monotonic():
            return clock["value"]

        def start(proposal):
            events.append("start")
            # Deterministically overrun the proposal budget after Guardian has
            # acknowledged STARTED; avoid a wall-clock sleep that can expire
            # before the pre-start checkpoint on a busy CI runner.
            clock["value"] = 0.03
            return True

        def handler(context, parameters):
            events.append("handler-entered")
            context.checkpoint()
            return b"unreachable"

        dispatcher = InProcessDispatcher(
            make_registry(timeout=1000),
            {"fixture.echo": handler},
            authorizer=lambda proposal: True,
            start_callback=start,
            terminal_observer=lambda proposal: events.append("terminal"),
            admission_clock=lambda: 0.0,
        )
        with patch("executor.dispatcher.time.monotonic", side_effect=monotonic):
            result = dispatcher.dispatch(make_proposal(timeout=10))
        self.assertEqual(result.status, DispatchStatus.TIMED_OUT)
        self.assertEqual(events, ["start", "handler-entered", "terminal"])

    def test_terminal_observer_runs_after_successful_handler(self):
        events = []
        dispatcher = InProcessDispatcher(
            make_registry(),
            {"fixture.echo": lambda ctx, params: events.append("handler") or b"ok"},
            authorizer=lambda proposal: events.append("authorize") or True,
            terminal_observer=lambda proposal: events.append("terminal"),
            start_callback=lambda proposal: True,
        )
        result = dispatcher.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(events, ["authorize", "handler", "terminal"])

    def test_terminal_observer_runs_after_handler_failure(self):
        events = []
        def broken(ctx, params):
            events.append("handler")
            raise RuntimeError("synthetic")
        dispatcher = InProcessDispatcher(
            make_registry(),
            {"fixture.echo": broken},
            authorizer=lambda proposal: events.append("authorize") or True,
            terminal_observer=lambda proposal: events.append("terminal"),
            start_callback=lambda proposal: True,
        )
        result = dispatcher.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(events, ["authorize", "handler", "terminal"])

    def test_terminal_observer_runs_when_authorizer_raises(self):
        events = []
        def broken(proposal):
            events.append("authorize")
            raise RuntimeError("synthetic")
        dispatcher = InProcessDispatcher(
            make_registry(),
            {"fixture.echo": lambda ctx, params: b"never"},
            authorizer=broken,
            terminal_observer=lambda proposal: events.append("terminal"),
            start_callback=lambda proposal: True,
        )
        result = dispatcher.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(events, ["authorize", "terminal"])

    def test_terminal_observer_runs_for_cancel_timeout_and_output_overflow(self):
        cases = (
            (
                lambda event: (lambda ctx, params: event.set() or b""),
                DispatchStatus.CANCELLED,
            ),
            (
                lambda event: (lambda ctx, params: (time.sleep(0.03), b"")[1]),
                DispatchStatus.TIMED_OUT,
            ),
            (
                lambda event: (lambda ctx, params: b"x" * 9),
                DispatchStatus.OUTPUT_LIMIT_EXCEEDED,
            ),
        )
        for make_handler, expected in cases:
            with self.subTest(expected=expected):
                observed = []
                event = threading.Event()
                dispatcher = InProcessDispatcher(
                    make_registry(timeout=10, output=16),
                    {"fixture.echo": make_handler(event)},
                    authorizer=lambda proposal: True,
                    terminal_observer=lambda proposal: observed.append(True),
                    start_callback=lambda proposal: True,
                )
                result = dispatcher.dispatch(
                    make_proposal(timeout=10, output=8),
                    cancel_event=event,
                )
                self.assertEqual(result.status, expected)
                self.assertEqual(observed, [True])

    def test_terminal_observer_failure_is_not_silently_reported_as_dispatch_success(self):
        def failed_observer(proposal):
            raise RuntimeError("terminal evidence unavailable")
        dispatcher = InProcessDispatcher(
            make_registry(),
            {"fixture.echo": lambda ctx, params: b"side-effect"},
            authorizer=lambda proposal: True,
            terminal_observer=failed_observer,
            start_callback=lambda proposal: True,
        )
        with self.assertRaisesRegex(RuntimeError, "terminal evidence unavailable"):
            dispatcher.dispatch(make_proposal())

    def test_authorization_exception_fails_closed(self):
        def broken(_):
            raise RuntimeError("secret detail")
        result = self.dispatcher(lambda ctx, params: b"", authorize=broken).dispatch(
            make_proposal()
        )
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "AUTHORIZATION_CHECK_FAILED")

    def test_authorizer_must_return_exact_true(self):
        for value in (1, "true", None):
            with self.subTest(value=value):
                result = self.dispatcher(
                    lambda ctx, params: b"", authorize=lambda _: value
                ).dispatch(make_proposal())
                self.assertEqual(result.status, DispatchStatus.DENIED)

    def test_handler_receives_immutable_parameter_snapshot(self):
        def handler(ctx, params):
            with self.assertRaises(TypeError):
                params["value"] = "changed"
            return b"ok"
        self.assertEqual(
            self.dispatcher(handler).dispatch(make_proposal()).status,
            DispatchStatus.SUCCEEDED,
        )

    def test_cancellation_before_start(self):
        event = threading.Event()
        event.set()
        called = []
        result = self.dispatcher(
            lambda ctx, params: called.append(True) or b""
        ).dispatch(make_proposal(), cancel_event=event)
        self.assertEqual(result.status, DispatchStatus.CANCELLED)
        self.assertEqual(called, [])

    def test_cooperative_cancellation_during_handler(self):
        event = threading.Event()
        def handler(ctx, params):
            event.set()
            ctx.checkpoint()
            return b"unreachable"
        result = self.dispatcher(handler).dispatch(
            make_proposal(), cancel_event=event
        )
        self.assertEqual(result.status, DispatchStatus.CANCELLED)
        self.assertEqual(result.output, b"")

    def test_deadline_is_checked_after_handler_returns(self):
        def handler(ctx, params):
            time.sleep(0.03)
            return b"late"
        result = self.dispatcher(handler, timeout=1000).dispatch(
            make_proposal(timeout=1)
        )
        self.assertEqual(result.status, DispatchStatus.TIMED_OUT)
        self.assertEqual(result.output, b"")

    def test_expired_context_deadline_is_rejected_deterministically(self):
        from executor.output import BoundedOutputBuffer
        context = ExecutionContext(
            time.monotonic() - 1,
            threading.Event(),
            BoundedOutputBuffer(8),
        )
        with self.assertRaises(ExecutionTimedOut):
            context.checkpoint()

    def test_output_overflow_discards_partial_result(self):
        def handler(ctx, params):
            ctx.write(b"12345678")
            return b"x"
        result = self.dispatcher(handler, output=8).dispatch(
            make_proposal(output=8)
        )
        self.assertEqual(result.status, DispatchStatus.OUTPUT_LIMIT_EXCEEDED)
        self.assertEqual(result.output, b"")

    def test_non_bytes_return_is_rejected(self):
        result = self.dispatcher(lambda ctx, params: "not bytes").dispatch(
            make_proposal()
        )
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "TypeError")

    def test_handler_exception_does_not_leak_message(self):
        def handler(ctx, params):
            raise RuntimeError("sensitive payload")
        result = self.dispatcher(handler).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "RuntimeError")
        self.assertNotIn("sensitive", repr(result))

    def test_queue_wait_is_bounded_by_request_deadline(self):
        started = threading.Event()
        release = threading.Event()
        first_result = []

        def handler(ctx, params):
            started.set()
            release.wait(1)
            return b"first"

        dispatcher = self.dispatcher(handler)
        worker = threading.Thread(
            target=lambda: first_result.append(dispatcher.dispatch(make_proposal(timeout=500)))
        )
        worker.start()
        self.assertTrue(started.wait(1))
        queued = dispatcher.dispatch(make_proposal(timeout=20))
        self.assertEqual(queued.status, DispatchStatus.TIMED_OUT)
        release.set()
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(first_result[0].status, DispatchStatus.SUCCEEDED)

    def test_handlers_must_exactly_match_registry(self):
        registry = make_registry()
        with self.assertRaisesRegex(ValueError, "exactly match"):
            InProcessDispatcher(registry, {}, authorizer=lambda _: True)
        with self.assertRaisesRegex(ValueError, "exactly match"):
            InProcessDispatcher(
                registry,
                {"fixture.echo": lambda ctx, params: b"", "shell.run": lambda ctx, params: b""},
                authorizer=lambda _: True,
            )


    def test_empty_registry_constructs_but_denies_every_request(self):
        dispatcher = InProcessDispatcher(
            OperationRegistry(), {}, authorizer=lambda _: True
        )
        result = dispatcher.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "OPERATION_NOT_REGISTERED")

    def test_authorizer_is_mandatory(self):
        with self.assertRaises(TypeError):
            InProcessDispatcher(make_registry(), {"fixture.echo": lambda c, p: b""}, authorizer=None)

    def test_invalid_cancellation_token_is_denied(self):
        result = self.dispatcher(lambda ctx, params: b"").dispatch(
            make_proposal(), cancel_event=object()
        )
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "INVALID_CANCELLATION_TOKEN")


    def test_dispatcher_rejects_operation_registry_subclasses(self):
        class RegistryChild(OperationRegistry):
            def validate(self, proposal):
                raise AssertionError("overridden validator must never run")
        child = RegistryChild((make_registry()._specs["fixture.echo"],))
        with self.assertRaisesRegex(TypeError, "OperationRegistry"):
            InProcessDispatcher(
                child,
                {"fixture.echo": lambda ctx, params: b""},
                authorizer=lambda _: True,
            )

    def test_handler_keys_are_type_checked_before_set_comparison(self):
        class HostileKey(str):
            def __eq__(self, other):
                raise AssertionError("caller-controlled equality executed")
            __hash__ = str.__hash__

        registry = make_registry()
        with self.assertRaisesRegex(TypeError, "exact string ID"):
            InProcessDispatcher(
                registry,
                {HostileKey("fixture.echo"): lambda ctx, params: b""},
                authorizer=lambda _: True,
            )

    def test_cancel_event_subclasses_are_rejected_without_invoking_overrides(self):
        class HostileEvent(threading.Event):
            def is_set(self):
                raise AssertionError("caller-controlled event method executed")
        result = self.dispatcher(
            lambda ctx, params: b"",
        ).dispatch(make_proposal(), cancel_event=HostileEvent())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "INVALID_CANCELLATION_TOKEN")

    def test_proposal_subclass_is_rejected_without_reading_overridden_fields(self):
        class HostileProposal(OperationProposal):
            def __getattribute__(self, name):
                if name == "operation_id":
                    raise AssertionError("caller-controlled attribute access executed")
                return super().__getattribute__(name)
        proposal_child = object.__new__(HostileProposal)
        result = self.dispatcher(lambda ctx, params: b"").dispatch(proposal_child)
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "INVALID_PROPOSAL_TYPE")


if __name__ == "__main__":
    unittest.main()
