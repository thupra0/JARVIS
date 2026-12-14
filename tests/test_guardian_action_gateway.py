from __future__ import annotations

import hashlib
import threading
import unittest

from guardian.action_gateway import GuardianActionGateway
from guardian.action_policy import (
    GuardianActionPolicy,
    GuardianOperationRegistry,
    GuardianOperationSpec,
    GuardianParameterKind,
    GuardianParameterRule,
)
from guardian.contracts import AuthenticatedExecutorConnection
from guardian.controller import GuardianController
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.windows_identity import WindowsPipePeerIdentity
from guardian.windows_ipc import GuardianExecutorChannel
from ipc.authenticated_protocol import AuthenticatedSession

from tests.test_guardian_capability_controller import (
    AcceptedShutdown,
    AllowHumanAuth,
    CompleteEvidence,
    DeliveredFreeze,
    DeliveredResume,
    MemoryRepository,
)


KEY = b"G" * 32
SESSION = b"S" * 16
PEER = WindowsPipePeerIdentity(
    user_sid="S-1-5-80-1-2-3-4-5",
    appcontainer_sid="S-1-15-2-10-20-30",
    integrity_rid=0x1000,
    is_appcontainer=True,
)
COMPLETION_PROOF = "EXECUTOR_READ_ONLY_HANDLER_RETURNED"


def request_message(request_id, message_type, body):
    return {
        "schema_version": 1,
        "message_type": message_type,
        "request_id": request_id,
        "body": body,
    }


class GuardianActionGatewayTests(unittest.TestCase):
    def setUp(self):
        self.registry = GuardianOperationRegistry((
            GuardianOperationSpec(
                operation_id="files.read",
                schema_version=1,
                risk="READ_ONLY",
                retry_policy="IDEMPOTENT",
                requires_human_approval=False,
                max_timeout_ms=1000,
                max_output_bytes=1024,
                freeze_policy="CANCEL_BEFORE_SIDE_EFFECT",
                parameters=(
                    GuardianParameterRule(
                        "path",
                        GuardianParameterKind.STRING,
                        min_length=1,
                        max_length=128,
                    ),
                ),
            ),
        ))
        policy = GuardianActionPolicy(
            self.registry,
            allowed_executor_principals=frozenset({"executor"}),
        )
        self.controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=policy,
        )
        resumed = self.controller.resume()
        self.assertTrue(resumed.applied, resumed.reason_code)
        self.connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id="authenticated-pipe-001"
        )
        self.channel = GuardianExecutorChannel(
            pipe_handle=123,
            session=AuthenticatedSession(
                key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
            ),
            peer_identity=PEER,
            executor_connection=self.connection,
        )
        # Crucially, Guardian receives no handler map.
        self.gateway = GuardianActionGateway(
            controller=self.controller,
            operation_registry=self.registry,
        )

    def tearDown(self):
        # Tests use a fabricated handle, never a native pipe.
        self.channel._closed = True

    def authorize(self, request_id="action-001", *, operation_id="files.read"):
        return self.gateway.handle_message(
            self.channel,
            request_message(
                request_id,
                "ACTION_AUTHORIZE",
                {
                    "operation_id": operation_id,
                    "schema_version": 1,
                    "timeout_ms": 500,
                    "max_output_bytes": 512,
                    "parameters": {"path": r"C:\safe\readme.txt"},
                },
            ),
        )

    def execute(self, request_id, token):
        return self.gateway.handle_message(
            self.channel,
            request_message(request_id, "ACTION_EXECUTE", {"capability": token}),
        )

    def complete(self, request_id, *, output=b"read-only-result", **overrides):
        body = {
            "operation_id": "files.read",
            "status": "SUCCEEDED",
            "completion_proof": COMPLETION_PROOF,
            "output_bytes": len(output),
            "output_sha256": hashlib.sha256(output).hexdigest(),
        }
        body.update(overrides)
        return self.gateway.handle_message(
            self.channel,
            request_message(request_id, "ACTION_COMPLETE", body),
        )

    def test_authorize_then_start_creates_inflight_without_running_handler(self):
        authorization = self.authorize()
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        started = self.execute("action-001", authorization["body"]["capability"])

        self.assertEqual(started["message_type"], "ACTION_STARTED")
        self.assertEqual(started["body"]["operation_id"], "files.read")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset({"action-001"}),
        )

    def test_unknown_operation_is_denied_without_reserving_an_action(self):
        denied = self.authorize(operation_id="process.launch")
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "UNKNOWN_OPERATION")
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_execute_without_authorization_is_denied(self):
        denied = self.execute("never-authorized", "x" * 48)
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_wrong_capability_does_not_consume_the_valid_one(self):
        authorization = self.authorize()
        wrong = self.execute(
            "action-001", "x" * len(authorization["body"]["capability"])
        )
        self.assertEqual(wrong["message_type"], "ACTION_DENIED")
        self.assertEqual(wrong["body"]["reason_code"], "CAPABILITY_MISMATCH")
        valid = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(valid["message_type"], "ACTION_STARTED")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))

    def test_freeze_after_authorize_blocks_start_and_side_effect_boundary(self):
        authorization = self.authorize()
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        denied = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "ACTION_GATE_CLOSED")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_replay_after_start_never_creates_a_second_reservation(self):
        authorization = self.authorize()
        token = authorization["body"]["capability"]
        first = self.execute("action-001", token)
        second = self.execute("action-001", token)
        self.assertEqual(first["message_type"], "ACTION_STARTED")
        self.assertEqual(second["message_type"], "ACTION_DENIED")
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset({"action-001"}))

    def test_other_authenticated_connection_cannot_use_pending_capability(self):
        authorization = self.authorize()
        other_connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id="authenticated-pipe-002"
        )
        other_channel = GuardianExecutorChannel(
            pipe_handle=124,
            session=AuthenticatedSession(
                key=b"X" * 32, session_id=b"Y" * 16,
                local_id="guardian", peer_id="executor",
            ),
            peer_identity=PEER,
            executor_connection=other_connection,
        )
        denied = self.gateway.handle_message(
            other_channel,
            request_message(
                "action-001",
                "ACTION_EXECUTE",
                {"capability": authorization["body"]["capability"]},
            ),
        )
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        other_channel._closed = True

    def test_abort_before_start_revokes_unused_capability(self):
        authorization = self.authorize()
        aborted = self.gateway.handle_message(
            self.channel,
            request_message(
                "action-001", "ACTION_ABORT",
                {"capability": authorization["body"]["capability"]},
            ),
        )
        self.assertEqual(aborted["message_type"], "ACTION_ABORTED")
        replay = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(replay["message_type"], "ACTION_DENIED")
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_completion_before_start_is_denied(self):
        authorization = self.authorize()
        denied = self.complete("action-001")
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "UNKNOWN_OR_NOT_STARTED_REQUEST")
        self.assertEqual(self.gateway.pending_count, 1)
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())
        self.gateway._pending.clear()
        self.controller.revoke_executor_connection(executor=self.connection)

    def test_valid_completion_closes_started_action(self):
        authorization = self.authorize()
        self.assertEqual(
            self.execute("action-001", authorization["body"]["capability"])["message_type"],
            "ACTION_STARTED",
        )
        completed = self.complete("action-001")
        self.assertEqual(completed["message_type"], "ACTION_COMPLETED")
        self.assertEqual(completed["body"]["status"], "SUCCEEDED")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_invalid_completion_proof_leaves_action_inflight(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        denied = self.complete("action-001", completion_proof="HANDLER_SAYS_DONE")
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "INVALID_EXECUTOR_COMPLETION_PROOF")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset({"action-001"}))

    def test_oversized_completion_receipt_leaves_action_inflight(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        denied = self.complete("action-001", output_bytes=513)
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "INVALID_COMPLETION_RECEIPT")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))

    def test_completion_after_freeze_can_close_an_already_started_read_only_action(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        completed = self.complete("action-001")
        self.assertEqual(completed["message_type"], "ACTION_COMPLETED")
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_disconnect_revokes_pending_but_preserves_started_actions(self):
        authorization = self.authorize("pending-001")
        revoked = self.gateway.drop_connection(self.connection)
        self.assertEqual(revoked, 1)
        denied = self.execute("pending-001", authorization["body"]["capability"])
        self.assertEqual(denied["message_type"], "ACTION_DENIED")

        self.connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id="authenticated-pipe-003"
        )
        self.channel.executor_connection = self.connection
        authorization = self.authorize("started-001")
        started = self.execute("started-001", authorization["body"]["capability"])
        self.assertEqual(started["message_type"], "ACTION_STARTED")
        self.gateway.drop_connection(self.connection)
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"started-001"}))
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset({"started-001"}))

    def test_abort_after_start_is_denied_and_preserves_inflight(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        denied = self.gateway.handle_message(
            self.channel,
            request_message(
                "action-001", "ACTION_ABORT",
                {"capability": authorization["body"]["capability"]},
            ),
        )
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(
            denied["body"]["reason_code"],
            "UNKNOWN_OR_ALREADY_CONSUMED_REQUEST",
        )
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset({"action-001"}),
        )

    def test_completion_from_a_different_authenticated_connection_is_denied(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        foreign_connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id="authenticated-pipe-foreign"
        )
        foreign_channel = GuardianExecutorChannel(
            pipe_handle=125,
            session=AuthenticatedSession(
                key=b"F" * 32, session_id=b"Q" * 16,
                local_id="guardian", peer_id="executor",
            ),
            peer_identity=PEER,
            executor_connection=foreign_connection,
        )
        body = {
            "operation_id": "files.read",
            "status": "SUCCEEDED",
            "completion_proof": COMPLETION_PROOF,
            "output_bytes": 2,
            "output_sha256": hashlib.sha256(b"ok").hexdigest(),
        }
        denied = self.gateway.handle_message(
            foreign_channel,
            request_message("action-001", "ACTION_COMPLETE", body),
        )
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(
            denied["body"]["reason_code"],
            "UNKNOWN_OR_NOT_STARTED_REQUEST",
        )
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))
        foreign_channel._closed = True

    def test_duplicate_completion_after_success_is_rejected(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        first = self.complete("action-001")
        second = self.complete("action-001")
        self.assertEqual(first["message_type"], "ACTION_COMPLETED")
        self.assertEqual(second["message_type"], "ACTION_DENIED")
        self.assertEqual(
            second["body"]["reason_code"],
            "UNKNOWN_OR_NOT_STARTED_REQUEST",
        )
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_invalid_terminal_status_or_digest_never_completes_action(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        bad_status = self.complete("action-001", status="MAYBE")
        self.assertEqual(bad_status["message_type"], "ACTION_DENIED")
        self.assertEqual(bad_status["body"]["reason_code"], "INVALID_TERMINAL_STATUS")
        bad_digest = self.complete("action-001", output_sha256="A" * 64)
        self.assertEqual(bad_digest["message_type"], "ACTION_DENIED")
        self.assertEqual(bad_digest["body"]["reason_code"], "INVALID_COMPLETION_RECEIPT")
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset({"action-001"}))

    def test_concurrent_duplicate_completion_can_close_action_only_once(self):
        authorization = self.authorize()
        self.execute("action-001", authorization["body"]["capability"])
        barrier = threading.Barrier(3)
        responses = []
        response_lock = threading.Lock()

        def worker():
            barrier.wait()
            response = self.complete("action-001")
            with response_lock:
                responses.append(response)

        first = threading.Thread(target=worker)
        second = threading.Thread(target=worker)
        first.start()
        second.start()
        barrier.wait()
        first.join(timeout=3)
        second.join(timeout=3)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(
            sum(response["message_type"] == "ACTION_COMPLETED" for response in responses),
            1,
        )
        self.assertEqual(
            sum(response["message_type"] == "ACTION_DENIED" for response in responses),
            1,
        )
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_only_one_active_action_is_allowed_per_connection(self):
        first = self.authorize("first-001")
        self.assertEqual(first["message_type"], "ACTION_AUTHORIZED")
        second = self.authorize("second-002")
        self.assertEqual(second["message_type"], "ACTION_DENIED")
        self.assertEqual(second["body"]["reason_code"], "CONNECTION_ACTION_ALREADY_ACTIVE")


    def test_non_guardian_channel_is_rejected_before_capability_issue(self):
        response = self.gateway.handle_message(
            object(),
            request_message(
                "attack-no-channel",
                "ACTION_AUTHORIZE",
                {
                    "operation_id": "files.read",
                    "schema_version": 1,
                    "timeout_ms": 500,
                    "max_output_bytes": 512,
                    "parameters": {"path": r"C:\\safe\\readme.txt"},
                },
            ),
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "UNAUTHENTICATED_CHANNEL")
        self.assertEqual(self.gateway.pending_count, 0)
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_wrong_direction_channel_is_rejected(self):
        wrong_direction = GuardianExecutorChannel(
            pipe_handle=124,
            session=AuthenticatedSession(
                key=b"X" * 32,
                session_id=b"Y" * 16,
                local_id="executor",
                peer_id="guardian",
            ),
            peer_identity=PEER,
            executor_connection=self.connection,
        )
        response = self.gateway.handle_message(
            wrong_direction,
            request_message(
                "attack-wrong-direction",
                "ACTION_AUTHORIZE",
                {
                    "operation_id": "files.read",
                    "schema_version": 1,
                    "timeout_ms": 500,
                    "max_output_bytes": 512,
                    "parameters": {"path": r"C:\\safe\\readme.txt"},
                },
            ),
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "UNAUTHENTICATED_CHANNEL")
        self.assertEqual(self.gateway.pending_count, 0)

    def test_forged_peer_identity_object_is_rejected(self):
        forged = GuardianExecutorChannel(
            pipe_handle=125,
            session=AuthenticatedSession(
                key=b"X" * 32,
                session_id=b"Y" * 16,
                local_id="guardian",
                peer_id="executor",
            ),
            peer_identity=object(),
            executor_connection=self.connection,
        )
        response = self.gateway.handle_message(
            forged,
            request_message(
                "attack-forged-peer",
                "ACTION_AUTHORIZE",
                {
                    "operation_id": "files.read",
                    "schema_version": 1,
                    "timeout_ms": 500,
                    "max_output_bytes": 512,
                    "parameters": {"path": r"C:\\safe\\readme.txt"},
                },
            ),
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "UNAUTHENTICATED_CHANNEL")
        self.assertEqual(self.gateway.pending_count, 0)

    def test_malformed_envelope_matrix_never_creates_a_capability(self):
        valid = request_message(
            "attack-envelope",
            "ACTION_AUTHORIZE",
            {
                "operation_id": "files.read",
                "schema_version": 1,
                "timeout_ms": 500,
                "max_output_bytes": 512,
                "parameters": {"path": r"C:\\safe\\readme.txt"},
            },
        )
        attacks = []
        extra = dict(valid)
        extra["unexpected"] = True
        attacks.append(extra)
        wrong_version = dict(valid)
        wrong_version["schema_version"] = True
        attacks.append(wrong_version)
        wrong_type = dict(valid)
        wrong_type["message_type"] = "ACTION_ADMIN_OVERRIDE"
        attacks.append(wrong_type)
        invalid_id = dict(valid)
        invalid_id["request_id"] = "x" * 129
        attacks.append(invalid_id)
        missing_body = dict(valid)
        del missing_body["body"]
        attacks.append(missing_body)

        for index, attack in enumerate(attacks):
            with self.subTest(index=index):
                response = self.gateway.handle_message(self.channel, attack)
                self.assertEqual(response["message_type"], "ACTION_DENIED")
                self.assertEqual(self.gateway.pending_count, 0)
                self.assertEqual(
                    self.controller._action_registry.in_flight_action_ids(),
                    frozenset(),
                )

    def test_authorization_schema_and_type_confusion_matrix_is_fail_closed(self):
        base = {
            "operation_id": "files.read",
            "schema_version": 1,
            "timeout_ms": 500,
            "max_output_bytes": 512,
            "parameters": {"path": r"C:\\safe\\readme.txt"},
        }
        attacks = []
        extra = dict(base)
        extra["approved"] = True
        attacks.append(extra)
        bool_timeout = dict(base)
        bool_timeout["timeout_ms"] = True
        attacks.append(bool_timeout)
        bool_output = dict(base)
        bool_output["max_output_bytes"] = True
        attacks.append(bool_output)
        list_parameters = dict(base)
        list_parameters["parameters"] = [("path", r"C:\\safe\\readme.txt")]
        attacks.append(list_parameters)
        float_parameter = dict(base)
        float_parameter["parameters"] = {"path": 1.5}
        attacks.append(float_parameter)
        unknown_parameter = dict(base)
        unknown_parameter["parameters"] = {
            "path": r"C:\\safe\\readme.txt",
            "execute": "whoami",
        }
        attacks.append(unknown_parameter)

        for index, body in enumerate(attacks):
            with self.subTest(index=index):
                response = self.gateway.handle_message(
                    self.channel,
                    request_message(f"attack-body-{index:02d}", "ACTION_AUTHORIZE", body),
                )
                self.assertEqual(response["message_type"], "ACTION_DENIED")
                self.assertEqual(self.gateway.pending_count, 0)
                self.assertEqual(
                    self.controller._action_registry.in_flight_action_ids(),
                    frozenset(),
                )

    def test_capability_cannot_be_transferred_to_same_connection_id_with_different_principal(self):
        authorization = self.authorize("attack-principal-binding")
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        forged_connection = AuthenticatedExecutorConnection(
            principal_id="core",
            connection_id=self.connection.connection_id,
        )
        forged_channel = GuardianExecutorChannel(
            pipe_handle=126,
            session=AuthenticatedSession(
                key=b"Z" * 32,
                session_id=b"W" * 16,
                local_id="guardian",
                peer_id="executor",
            ),
            peer_identity=PEER,
            executor_connection=forged_connection,
        )
        response = self.gateway.handle_message(
            forged_channel,
            request_message(
                "attack-principal-binding",
                "ACTION_EXECUTE",
                {"capability": authorization["body"]["capability"]},
            ),
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "CAPABILITY_MISMATCH")
        self.assertEqual(
            self.gateway.in_flight_request_ids,
            frozenset(),
        )
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset(),
        )

    def test_expired_gateway_grant_cannot_cross_started_boundary(self):
        authorization = self.authorize("attack-expired-grant")
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        self.gateway._clock = lambda: float("inf")
        response = self.execute(
            "attack-expired-grant",
            authorization["body"]["capability"],
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "UNKNOWN_OR_REPLAYED_REQUEST")
        self.assertEqual(self.gateway.pending_count, 0)
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset(),
        )


if __name__ == "__main__":
    unittest.main()
