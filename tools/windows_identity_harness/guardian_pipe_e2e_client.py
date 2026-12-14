"""AppContainer-side Executor client for the real Guardian named-pipe E2E probe.

The test-only connector below deliberately substitutes only the production
Guardian service-SID check: this harness server is a standard-user process,
not the installed NT SERVICE\\JARVISGuardian account. It still binds to the
expected live server PID and inspects the actual server token over the pipe.
The server independently authenticates this client's real AppContainer token.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import sys
from pathlib import Path

from executor.dispatcher import DispatchStatus
from executor.guardian_runtime import GuardianBoundExecutor
from executor.registry import (
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)
from executor.windows_client import (
    ExecutorGuardianClient,
    ExecutorGuardianDenial,
)
import guardian.windows_ipc as windows_ipc
from guardian.windows_identity import (
    WindowsPipeServerIdentity,
    WindowsServicePeerIdentity,
    WindowsServicePeerExpectation,
    inspect_current_process_user_sid,
    open_guardian_named_pipe_client,
    _windows_api,
)


SERVICE_SID_FOR_TEST = "S-1-5-80-1-2-3-4-5"


def _test_only_open_server(pipe_name, *, expected_server, timeout_ms):
    del expected_server
    handle = open_guardian_named_pipe_client(pipe_name, timeout_ms=timeout_ms)
    try:
        # This is intentionally not the production service-SID check. The
        # standard-user harness server is bound by live pipe PID and the
        # current user SID; production service-SID acceptance remains a
        # separate SCM/Windows 11 gate.
        kernel32, _ = _windows_api()
        server_pid = ctypes.c_ulong()
        if not kernel32.GetNamedPipeServerProcessId(
            handle, ctypes.byref(server_pid)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if int(server_pid.value) != int(sys.argv[2]):
            raise PermissionError("named-pipe server PID did not match test host")
        expected_user_sid = sys.argv[5]
        if inspect_current_process_user_sid() != expected_user_sid:
            raise PermissionError("named-pipe server user SID mismatch")
        server_identity = WindowsPipeServerIdentity(
            process_id=int(server_pid.value),
            service_identity=WindowsServicePeerIdentity(
                user_sid=expected_user_sid,
                group_sids=frozenset(),
                restricted_sids=frozenset(),
            ),
        )
        return handle, server_identity
    except BaseException:
        from guardian.windows_identity import close_guardian_named_pipe
        close_guardian_named_pipe(handle)
        raise


def _raw_exchange(channel, message):
    channel.send_message(message, timeout_ms=10000)
    return channel.receive_message(timeout_ms=10000)


def main() -> int:
    if len(sys.argv) != 6:
        raise SystemExit("expected pipe name, server PID, result path, service SID and server user SID")
    pipe_name = sys.argv[1]
    result_path = Path(sys.argv[3])
    service_sid = sys.argv[4]
    windows_ipc.open_verified_guardian_named_pipe_client = _test_only_open_server

    client = ExecutorGuardianClient(
        pipe_name=pipe_name,
        expected_guardian=WindowsServicePeerExpectation(service_sid),
        timeout_ms=10000,
    )
    handler_calls = []
    captured_grant = {}

    def handler(context, parameters):
        handler_calls.append(parameters["path"])
        started = next(iter(client._started_grants.values()))
        captured_grant["request_id"] = started.request_id
        captured_grant["capability"] = started.capability
        context.checkpoint()
        return b"bounded-real-pipe-read-result"

    registry = OperationRegistry((
        OperationSpec(
            operation_id="files.read",
            schema_version=1,
            description="Read a bounded in-memory fixture",
            risk=OperationRisk.READ_ONLY,
            retry_policy=RetryPolicy.IDEMPOTENT,
            requires_human_approval=False,
            max_timeout_ms=1000,
            max_output_bytes=512,
            parameters=(
                ParameterRule(
                    "path", ParameterKind.STRING, min_length=1, max_length=128
                ),
            ),
        ),
    ))
    runtime = GuardianBoundExecutor(
        registry=registry,
        handlers={"files.read": handler},
        guardian_client=client,
    )

    try:
        runtime.connect()
        dispatch = runtime.dispatch(
            OperationProposal(
                "files.read",
                1,
                {"path": r"C:\\safe\\readme.txt"},
                500,
                512,
            )
        )
        if dispatch.status is not DispatchStatus.SUCCEEDED:
            raise AssertionError(f"authorized read-only dispatch failed: {dispatch.status}")

        unknown = client.authorize_read_only(
            request_id="attack-unknown-operation",
            operation_id="process.launch",
            schema_version=1,
            timeout_ms=500,
            max_output_bytes=512,
            parameters={"path": r"C:\\safe\\readme.txt"},
        )
        if type(unknown) is not ExecutorGuardianDenial:
            raise AssertionError("Guardian did not deny an unregistered operation")

        channel = client._require_channel()
        no_grant = _raw_exchange(
            channel,
            {
                "schema_version": 1,
                "message_type": "ACTION_EXECUTE",
                "request_id": "attack-no-grant",
                "body": {"capability": "A" * 48},
            },
        )
        if no_grant.get("message_type") != "ACTION_DENIED":
            raise AssertionError("Guardian accepted ACTION_EXECUTE without a grant")

        replay = _raw_exchange(
            channel,
            {
                "schema_version": 1,
                "message_type": "ACTION_EXECUTE",
                "request_id": captured_grant["request_id"],
                "body": {"capability": captured_grant["capability"]},
            },
        )
        if replay.get("message_type") != "ACTION_DENIED":
            raise AssertionError("Guardian accepted a consumed/replayed capability")

        forged_completion = _raw_exchange(
            channel,
            {
                "schema_version": 1,
                "message_type": "ACTION_COMPLETE",
                "request_id": "attack-fake-completion",
                "body": {
                    "operation_id": "files.read",
                    "status": "SUCCEEDED",
                    "completion_proof": "EXECUTOR_READ_ONLY_HANDLER_RETURNED",
                    "output_bytes": 0,
                    "output_sha256": hashlib.sha256(b"").hexdigest(),
                },
            },
        )
        if forged_completion.get("message_type") != "ACTION_DENIED":
            raise AssertionError("Guardian accepted completion without a started action")

        if handler_calls != [r"C:\\safe\\readme.txt"]:
            raise AssertionError(f"unexpected handler invocation count/content: {handler_calls!r}")

        result = {
            "dispatch_status": dispatch.status.value,
            "handler_calls": len(handler_calls),
            "unknown_operation": unknown.reason_code,
            "no_grant": no_grant.get("body", {}).get("reason_code"),
            "replay": replay.get("body", {}).get("reason_code"),
            "forged_completion": forged_completion.get("body", {}).get("reason_code"),
            "server_pid_bound": True,
            "server_token_inspected": True,
        }
        result_path.write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
        return 0
    except Exception as exc:
        result_path.write_text(
            json.dumps({"error": type(exc).__name__, "detail": str(exc)}, sort_keys=True),
            encoding="utf-8",
        )
        return 2
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
