"""Real AppContainer -> Guardian named-pipe -> Executor runtime integration probe.

This probe runs under a standard-user token in CI. The Executor is a separate
AppContainer process. The Guardian pipe service, authenticated channel,
GuardianActionGateway, ExecutorGuardianClient and GuardianBoundExecutor are
real repository components.

Only the service-account identity gate is substituted: the server host is a
standard-user process, not an installed NT SERVICE\\JARVISGuardian process.
The client test connector binds the connected pipe to the expected server PID
and same user SID but does not verify the Guardian service SID. This probe
therefore does not replace SCM/service-SID acceptance on the owner's Windows
11 machine.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import uuid
import zipfile

from guardian.windows_ipc_service import GuardianExecutorPipeService
import guardian.windows_ipc_service as ipc_service_module
from guardian.windows_ipc import create_guardian_executor_pipe
from guardian.windows_job import WindowsJobSupervisor, get_appcontainer_local_data_path
from guardian.windows_identity import (
    close_guardian_named_pipe,
    inspect_current_process_user_sid,
)
from tests.test_guardian_action_gateway import GuardianActionGatewayTests
from tools.windows_identity_harness import appcontainer_probe as app_probe


SERVICE_SID_FOR_TEST = "S-1-5-80-1-2-3-4-5"


def _copy_python_runtime(destination: Path) -> Path:
    source = Path(sys.base_prefix)
    executable = source / "python.exe"
    if not executable.is_file():
        raise RuntimeError(f"base Python executable is missing: {executable}")
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(executable, destination / "python.exe")
    for pattern in ("python*.dll", "vcruntime*.dll"):
        for library in source.glob(pattern):
            shutil.copy2(library, destination / library.name)

    ignore = shutil.ignore_patterns(
        "__pycache__", "*.pyc", "site-packages", "test", "tests",
        "idlelib", "tkinter", "turtledemo", "ensurepip", "venv",
    )
    for folder in ("Lib", "DLLs"):
        source_folder = source / folder
        if not source_folder.is_dir():
            raise RuntimeError(f"Python runtime component is missing: {source_folder}")
        shutil.copytree(
            source_folder,
            destination / folder,
            dirs_exist_ok=True,
            ignore=ignore,
        )
    return destination / "python.exe"


def _build_module_zip(repo_root: Path, destination: Path) -> None:
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for package in ("guardian", "executor", "ipc", "tools"):
            package_root = repo_root / package
            for source in package_root.rglob("*.py"):
                if "__pycache__" in source.parts:
                    continue
                archive.write(source, source.relative_to(repo_root).as_posix())
        # tools/ is a source namespace package in the repository. zipimport
        # needs explicit package initializers for this AppContainer-only copy.
        if not (repo_root / "tools" / "__init__.py").exists():
            archive.writestr("tools/__init__.py", "")
        if not (repo_root / "tools" / "windows_identity_harness" / "__init__.py").exists():
            archive.writestr("tools/windows_identity_harness/__init__.py", "")


def _delete_profile(profile_name: str) -> None:
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    userenv.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    result = int(userenv.DeleteAppContainerProfile(profile_name))
    if result < 0:
        raise RuntimeError(
            f"DeleteAppContainerProfile failed for disposable profile "
            f"{profile_name}: HRESULT 0x{result & 0xFFFFFFFF:08X}"
        )


def main() -> int:
    if os.name != "nt":
        raise SystemExit("This probe requires Windows.")

    repo_root = Path(__file__).resolve().parents[2]
    profile_name = f"JARVIS.E2E.{uuid.uuid4().hex[:16]}"
    sid_pointer = app_probe._profile_sid(profile_name)
    try:
        package_sid = app_probe._sid_text(sid_pointer)
    finally:
        app_probe.advapi32.FreeSid(sid_pointer)

    local_data = Path(get_appcontainer_local_data_path(package_sid))
    temp_path = local_data / "Temp"
    temp_path.mkdir(parents=True, exist_ok=True)
    runtime_root = temp_path / "PythonRuntime"
    runtime_executable = _copy_python_runtime(runtime_root)
    module_zip = temp_path / "jarvis-e2e-modules.zip"
    result_path = temp_path / "guardian-e2e-result.json"
    attacker_result_path = temp_path / "guardian-e2e-attacker.json"
    _build_module_zip(repo_root, module_zip)

    fixture = GuardianActionGatewayTests()
    fixture.setUp()
    supervisor = WindowsJobSupervisor(max_processes=2, max_job_processes=4)
    executor_process = None
    attacker_process = None
    attacker_exit_code = None
    server_thread = None
    server_results = []
    original_service_identity_check = (
        ipc_service_module.verify_current_process_service_identity
    )
    try:
        pipe_name = rf"\\.\pipe\LOCAL\JARVIS.Guardian.E2E-{uuid.uuid4().hex}"

        # Create the real AppContainer Executor process first. Its exact PID,
        # creation FILETIME, session, user SID and package SID are inspected
        # through the retained supervisor handle by for_managed_executor().
        executor_process = supervisor.launch_appcontainer(
            str(runtime_executable),
            args=(
                "-S",
                "-m",
                "tools.windows_identity_harness.guardian_pipe_e2e_client",
                pipe_name,
                str(os.getpid()),
                str(result_path),
                SERVICE_SID_FOR_TEST,
                inspect_current_process_user_sid(),
            ),
            package_sid=package_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "PYTHONHOME": str(runtime_root),
                "PYTHONPATH": str(module_zip),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUTF8": "1",
            },
            working_directory=str(temp_path),
            resume_immediately=False,
        )

        # Simulate a same-user attacker claiming the exact pipe name first.
        # The Guardian server must fail closed rather than attach to that instance.
        expected_executor = supervisor.appcontainer_peer_expectation(
            executor_process,
            expected_appcontainer_sid=package_sid,
        )
        squat_pipe_name = (
            rf"\\.\pipe\LOCAL\JARVIS.Guardian.Squat-{uuid.uuid4().hex}"
        )
        attacker_pipe = create_guardian_executor_pipe(
            squat_pipe_name,
            guardian_service_sid=SERVICE_SID_FOR_TEST,
            executor_user_sid=expected_executor.user_sid,
            executor_appcontainer_sid=expected_executor.appcontainer_sid,
            client_session_id=expected_executor.session_id,
        )
        ipc_service_module.verify_current_process_service_identity = (
            lambda _expected: None
        )
        try:
            squat_service = GuardianExecutorPipeService(
                pipe_name=squat_pipe_name,
                guardian_service_sid=SERVICE_SID_FOR_TEST,
                expected_executor=expected_executor,
                gateway=fixture.gateway,
            )
        finally:
            ipc_service_module.verify_current_process_service_identity = (
                original_service_identity_check
            )
        try:
            squat_result = squat_service.serve_next_connection(
                timeout_ms=1000, max_messages=1
            )
        finally:
            close_guardian_named_pipe(attacker_pipe)
        if squat_result.accepted or squat_result.messages_processed != 0:
            raise AssertionError(
                "Guardian accepted a same-user endpoint-squatted pipe instance"
            )
        print(
            "[PASS] Same-user endpoint squatting rejected by first-instance "
            "Guardian pipe creation before any authenticated session."
        )

        ipc_service_module.verify_current_process_service_identity = lambda _expected: None
        try:
            service = GuardianExecutorPipeService.for_managed_executor(
                pipe_name=pipe_name,
                guardian_service_sid=SERVICE_SID_FOR_TEST,
                executor_supervisor=supervisor,
                executor_process=executor_process,
                expected_appcontainer_sid=package_sid,
                gateway=fixture.gateway,
            )
        finally:
            ipc_service_module.verify_current_process_service_identity = (
                original_service_identity_check
            )

        def serve() -> None:
            server_results.append(
                service.serve_next_connection(timeout_ms=15000, max_messages=16)
            )

        # A second process with the same user SID and AppContainer package SID
        # attempts to impersonate the provisioned Executor. The Guardian must
        # reject it because PID + creation FILETIME do not match the retained
        # expected process handle.
        attacker_process = supervisor.launch_appcontainer(
            str(runtime_executable),
            args=(
                "-S",
                "-m",
                "tools.windows_identity_harness.guardian_pipe_e2e_attacker",
                pipe_name,
                str(attacker_result_path),
            ),
            package_sid=package_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "PYTHONHOME": str(runtime_root),
                "PYTHONPATH": str(module_zip),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUTF8": "1",
            },
            working_directory=str(temp_path),
            resume_immediately=False,
        )
        attacker_expectation = supervisor.appcontainer_peer_expectation(
            attacker_process,
            expected_appcontainer_sid=package_sid,
        )
        if (
            attacker_expectation.user_sid != expected_executor.user_sid
            or attacker_expectation.appcontainer_sid != expected_executor.appcontainer_sid
            or attacker_expectation.session_id != expected_executor.session_id
            or attacker_expectation.process_id == expected_executor.process_id
            or attacker_expectation.process_creation_time_100ns
            == expected_executor.process_creation_time_100ns
        ):
            raise AssertionError(
                "peer impersonation fixture did not share user/package/session "
                "while using a distinct process instance"
            )

        server_thread = threading.Thread(
            target=serve, name="guardian-peer-impersonation-e2e", daemon=True
        )
        server_thread.start()
        supervisor.resume(attacker_process)
        attacker_exit_code = supervisor.wait(attacker_process, timeout_ms=15000)
        server_thread.join(timeout=20000)
        if server_thread.is_alive() or not server_results:
            raise TimeoutError("Guardian did not finish the same-package peer rejection")
        rejected_peer_result = server_results.pop(0)
        if (
            rejected_peer_result.accepted
            or rejected_peer_result.reason_code != "PEER_OR_HANDSHAKE_REJECTED"
            or rejected_peer_result.messages_processed != 0
        ):
            raise AssertionError(
                f"same-package wrong-process peer was not rejected: {rejected_peer_result}"
            )
        if not attacker_result_path.is_file():
            raise AssertionError("same-package attacker did not write its result")
        attacker_result = json.loads(
            attacker_result_path.read_text(encoding="utf-8")
        )
        if attacker_exit_code != 0 or attacker_result.get("server_rejected") is not True:
            raise AssertionError(
                f"same-package attacker was not rejected before bootstrap: {attacker_result}"
            )
        print(
            "[PASS] Same-user, same-package AppContainer impostor rejected by "
            "exact process-instance binding before session bootstrap."
        )

        # Now accept the exact provisioned Executor process on a fresh pipe
        # instance using the same Guardian service and expected process handle.
        server_thread = threading.Thread(
            target=serve, name="guardian-real-pipe-e2e", daemon=True
        )
        server_thread.start()
        supervisor.resume(executor_process)

        exit_code = supervisor.wait(executor_process, timeout_ms=25000)
        if exit_code != 0:
            detail = result_path.read_text(encoding="utf-8") if result_path.exists() else "no child result"
            raise AssertionError(f"AppContainer Executor client exited {exit_code}: {detail}")

        server_thread.join(timeout=20000)
        if server_thread.is_alive():
            raise TimeoutError("Guardian pipe service did not finish after client disconnect")
        if not server_results:
            raise AssertionError("Guardian pipe service returned no session result")

        service_result = server_results[0]
        if not service_result.accepted:
            raise AssertionError(f"Guardian rejected the real AppContainer peer: {service_result.reason_code}")
        if service_result.messages_processed != 8:
            raise AssertionError(
                f"expected 8 authenticated protocol messages, got {service_result.messages_processed}"
            )
        if not result_path.is_file():
            raise AssertionError("AppContainer Executor did not write its result record")
        child_result = json.loads(result_path.read_text(encoding="utf-8"))
        if child_result.get("dispatch_status") != "SUCCEEDED":
            raise AssertionError(f"read-only Guardian-authorized dispatch failed: {child_result}")
        if child_result.get("handler_calls") != 1:
            raise AssertionError(f"unauthorized action reached a handler: {child_result}")
        if child_result.get("server_pid_bound") is not True or child_result.get("server_user_sid_bound") is not True:
            raise AssertionError(f"client did not bind the test server PID/user SID: {child_result}")
        for key in ("unknown_operation", "no_grant", "inflight_replay", "replay", "forged_completion"):
            if not child_result.get(key):
                raise AssertionError(f"missing denial evidence for {key}: {child_result}")

        if fixture.gateway.pending_count != 0:
            raise AssertionError("Guardian retained pending grants after client disconnect")
        if fixture.gateway.in_flight_request_ids:
            raise AssertionError("Guardian retained in-flight actions after client disconnect")
        if fixture.controller._action_registry.in_flight_action_ids():
            raise AssertionError("Guardian runtime registry retained in-flight actions")

        if not supervisor.terminate_all(timeout_ms=10000):
            raise AssertionError("AppContainer Job Object did not drain to ActiveProcesses=0")
        if supervisor.wait(executor_process, timeout_ms=0) != exit_code:
            raise AssertionError("cached process exit code changed after handle release")
        if attacker_process is not None and supervisor.wait(attacker_process, timeout_ms=0) != attacker_exit_code:
            raise AssertionError("cached attacker process exit code changed after handle release")
        print(
            "[PASS] Real AppContainer Executor -> named pipe -> Guardian service "
            "adapter -> GuardianActionGateway -> Executor runtime flow."
        )
        print(
            "[PASS] 1 read-only handler invocation; unknown operation, no-grant "
            "execute, in-flight and post-completion capability replay, and "
            "forged completion all denied."
        )
        print(
            "[PASS] Exact AppContainer peer process instance authenticated; "
            "Guardian pending/in-flight state empty after disconnect."
        )
        print(f"[PASS] Standard-user test host PID bound: {os.getpid()}")
        return 0
    finally:
        ipc_service_module.verify_current_process_service_identity = (
            original_service_identity_check
        )
        try:
            if not supervisor.terminate_all(timeout_ms=10000):
                raise RuntimeError("Guardian E2E AppContainer Job Object did not drain")
            supervisor.close()
        finally:
            fixture.tearDown()
            _delete_profile(profile_name)


if __name__ == "__main__":
    raise SystemExit(main())
