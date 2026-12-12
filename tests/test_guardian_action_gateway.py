from __future__ import annotations

import unittest
from unittest.mock import patch

from guardian.action_gateway import (
    GuardianActionExecutionResult,
    GuardianActionGateway,
)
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
from guardian.state import GuardianState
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
        self.calls = []
        def read_handler(context, parameters):
            context.checkpoint()
            self.calls.append(dict(parameters))
            return GuardianActionExecutionResult(
                output={"characters": len(parameters["path"])},
                terminal_confirmed=True,
                completion_proof="SYNCHRONOUS_TERMINAL_HANDLER",
            )
        self.handler = read_handler
        policy = GuardianActionPolicy(
            self.registry,
            allowed_executor_principals=frozenset({"executor"}),
        )
        self.repository = MemoryRepository()
        self.controller = GuardianController(
            repository=self.repository,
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
        self.gateway = GuardianActionGateway(
            controller=self.controller,
            operation_registry=self.registry,
            handlers={"files.read": self.handler},
        )

    def tearDown(self):
        # No native handle is created in this test; prevent channel destructor or
        # test cleanup from trying to close a fabricated handle.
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
            request_message(
                request_id, "ACTION_EXECUTE", {"capability": token}
            ),
        )

    def test_authorized_request_crosses_controller_before_guardian_handler(self):
        authorization = self.authorize()
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        self.assertEqual(self.calls, [])
        result = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(result["message_type"], "ACTION_RESULT")
        self.assertEqual(result["body"]["status"], "SUCCEEDED")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(), frozenset()
        )

    def test_unknown_operation_is_denied_with_zero_handler_calls(self):
        denied = self.authorize(operation_id="process.launch")
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "UNKNOWN_OPERATION")
        self.assertEqual(self.calls, [])

    def test_execute_without_authorization_is_denied(self):
        denied = self.execute("never-authorized", "x" * 48)
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.calls, [])

    def test_wrong_capability_does_not_consume_the_valid_one(self):
        authorization = self.authorize()
        wrong = self.execute("action-001", "x" * len(authorization["body"]["capability"]))
        self.assertEqual(wrong["message_type"], "ACTION_DENIED")
        self.assertEqual(wrong["body"]["reason_code"], "CAPABILITY_MISMATCH")
        self.assertEqual(self.calls, [])
        valid = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(valid["message_type"], "ACTION_RESULT")
        self.assertEqual(len(self.calls), 1)

    def test_freeze_after_authorize_blocks_handler_and_revokes_capability(self):
        authorization = self.authorize()
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        denied = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.calls, [])

    def test_replay_after_success_never_calls_handler_twice(self):
        authorization = self.authorize()
        token = authorization["body"]["capability"]
        first = self.execute("action-001", token)
        second = self.execute("action-001", token)
        self.assertEqual(first["message_type"], "ACTION_RESULT")
        self.assertEqual(second["message_type"], "ACTION_DENIED")
        self.assertEqual(len(self.calls), 1)

    def test_other_authenticated_connection_cannot_use_pending_capability(self):
        authorization = self.authorize()
        second_connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id="authenticated-pipe-002"
        )
        other_channel = GuardianExecutorChannel(
            pipe_handle=124,
            session=AuthenticatedSession(
                key=b"X" * 32, session_id=b"Y" * 16,
                local_id="guardian", peer_id="executor",
            ),
            peer_identity=PEER,
            executor_connection=second_connection,
        )
        denied = self.gateway.handle_message(
            other_channel,
            request_message(
                "action-001", "ACTION_EXECUTE",
                {"capability": authorization["body"]["capability"]},
            ),
        )
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.calls, [])
        other_channel._closed = True

    def test_disconnect_revokes_unconsumed_connection_capabilities(self):
        authorization = self.authorize()
        self.assertEqual(authorization["message_type"], "ACTION_AUTHORIZED")
        revoked = self.gateway.drop_connection(self.connection)
        self.assertEqual(revoked, 1)
        denied = self.execute("action-001", authorization["body"]["capability"])
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.calls, [])

    def test_gateway_rejects_policy_registry_identity_mismatch(self):
        other_registry = GuardianOperationRegistry((
            GuardianOperationSpec(
                operation_id="files.read",
                schema_version=1,
                risk="READ_ONLY",
                retry_policy="IDEMPOTENT",
                requires_human_approval=False,
                max_timeout_ms=1000,
                max_output_bytes=1024,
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
        with self.assertRaisesRegex(ValueError, "share the exact"):
            GuardianActionGateway(
                controller=self.controller,
                operation_registry=other_registry,
                handlers={"files.read": self.handler},
            )
        self.assertEqual(self.calls, [])

    def test_read_only_operation_requiring_human_approval_is_denied_without_verifier(self):
        approval_registry = GuardianOperationRegistry((
            GuardianOperationSpec(
                operation_id="files.read",
                schema_version=1,
                risk="READ_ONLY",
                retry_policy="IDEMPOTENT",
                requires_human_approval=True,
                max_timeout_ms=1000,
                max_output_bytes=1024,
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
        approval_policy = GuardianActionPolicy(
            approval_registry,
            allowed_executor_principals=frozenset({"executor"}),
            approval_verifier=None,
        )
        approval_controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=approval_policy,
        )
        self.assertTrue(approval_controller.resume().applied)
        gateway = GuardianActionGateway(
            controller=approval_controller,
            operation_registry=approval_registry,
            handlers={"files.read": self.handler},
        )
        denied = gateway.handle_message(
            self.channel,
            request_message(
                "approval-required",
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
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(self.calls, [])

    def test_mutating_operation_cannot_enter_initial_broker(self):
        mutating = GuardianOperationRegistry((
            GuardianOperationSpec(
                operation_id="files.write",
                schema_version=1,
                risk="MUTATING",
                retry_policy="NEVER",
                requires_human_approval=True,
                max_timeout_ms=1000,
                max_output_bytes=1024,
                parameters=(),
            ),
        ))
        mutating_policy = GuardianActionPolicy(
            mutating,
            allowed_executor_principals=frozenset({"executor"}),
        )
        mutating_controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=mutating_policy,
        )
        with self.assertRaisesRegex(ValueError, "READ_ONLY"):
            GuardianActionGateway(
                controller=mutating_controller,
                operation_registry=mutating,
                handlers={"files.write": lambda context, params: None},
            )

    def test_unverified_handler_terminal_state_keeps_action_in_flight(self):
        def unverified(context, parameters):
            self.calls.append(dict(parameters))
            return GuardianActionExecutionResult(
                output={},
                terminal_confirmed=False,
                completion_proof="SYNCHRONOUS_TERMINAL_HANDLER",
            )
        gateway = GuardianActionGateway(
            controller=self.controller,
            operation_registry=self.registry,
            handlers={"files.read": unverified},
        )
        authorized = gateway.handle_message(
            self.channel,
            request_message(
                "inflight-unknown", "ACTION_AUTHORIZE",
                {
                    "operation_id": "files.read",
                    "schema_version": 1,
                    "timeout_ms": 500,
                    "max_output_bytes": 512,
                    "parameters": {"path": "C:\\secret.txt"},
                },
            ),
        )
        result = gateway.handle_message(
            self.channel,
            request_message(
                "inflight-unknown", "ACTION_EXECUTE",
                {"capability": authorized["body"]["capability"]},
            ),
        )
        self.assertEqual(result["message_type"], "ACTION_DENIED")
        self.assertEqual(result["body"]["reason_code"], "ACTION_OUTCOME_UNKNOWN")
        self.assertEqual(len(self.controller._action_registry.in_flight_action_ids()), 1)
        self.assertEqual(len(self.calls), 1)


if __name__ == "__main__":
    unittest.main()
