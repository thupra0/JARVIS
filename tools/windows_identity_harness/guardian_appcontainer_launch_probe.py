"""Exercise the AppContainer launcher on real Windows.

Uses distinct disposable Core/Executor package SIDs, explicit worker DACLs,
creation-time Job Object assignment, and suspended-start token checks. It does
not install the Guardian service or prove the production service identity.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import threading
import uuid

if os.name != "nt":
    raise SystemExit("Windows only")

from guardian.windows_job import (
    WindowsJobSupervisor,
    get_appcontainer_local_data_path,
)
from guardian.windows_identity import (
    WindowsPeerIdentityError,
    WindowsPipePeerExpectation,
    PIPE_CLIENT_ACCESS,
    FILE_FLAG_OVERLAPPED,
    SECURITY_SQOS_PRESENT,
    SECURITY_IDENTIFICATION,
    OPEN_EXISTING,
    INVALID_HANDLE_VALUE,
    _qualify_appcontainer_local_pipe_name,
    close_guardian_named_pipe,
    connect_guardian_named_pipe,
    create_guardian_named_pipe,
    inspect_current_process_user_sid,
    receive_guardian_hello_and_verify,
    write_guardian_pipe_message,
)
from tools.windows_identity_harness import appcontainer_probe as base
from tools.windows_identity_harness.appcontainer_access_probe import (
    assert_denied,
    disable_se_debug_privilege,
)


def _describe_native_pipe_exit(exit_code: int | None) -> str:
    if exit_code is None:
        return "STILL_RUNNING_AFTER_3S"
    if exit_code == 0:
        return "EXITED_SUCCESSFULLY"
    stages = {
        1: "CREATEFILE_RETRY_EXHAUSTED",
        2: "CREATEFILE_FAILED",
        3: "WAITNAMEDPIPE_FAILED",
        4: "WRITEFILE_FAILED",
        5: "READFILE_FAILED",
    }
    if exit_code >= 0x10000:
        stage = (exit_code >> 16) & 0xFFFF
        win_error = exit_code & 0xFFFF
        return f"{stages.get(stage, 'UNKNOWN_NATIVE_STAGE')}:WIN32_{win_error}"
    return f"NATIVE_EXIT_{exit_code}"


def _probe_same_user_standard_token_pipe_access(
    *,
    package_sid: str,
    expected_peer: WindowsPipePeerExpectation,
) -> None:
    """Check whether an ordinary same-user process can reach the AppContainer pipe.

    If it can connect, Guardian must still reject it before establishing an
    authenticated session or releasing the ephemeral HMAC key. A connection
    here is an availability/DoS surface, not authorization evidence.
    """
    import ctypes
    import threading
    import uuid

    pipe_name = rf"\\.\pipe\LOCAL\JARVIS.Guardian.StandardTokenProbe-{uuid.uuid4().hex}"
    pipe_handle = create_guardian_named_pipe(
        pipe_name,
        service_sid="S-1-5-80-1-2-3-4-5",
        client_user_sid=expected_peer.user_sid,
        client_role_sid=package_sid,
        client_session_id=expected_peer.session_id,
    )
    native_name = _qualify_appcontainer_local_pipe_name(
        pipe_name,
        package_sid,
        session_id=expected_peer.session_id,
    )
    result: dict[str, object] = {}

    def accept_and_authenticate() -> None:
        try:
            connect_guardian_named_pipe(pipe_handle, timeout_ms=3000)
            receive_guardian_hello_and_verify(
                pipe_handle, expected_peer, timeout_ms=3000
            )
            result["accepted"] = True
        except WindowsPeerIdentityError as exc:
            result["rejected"] = exc.code
        except Exception as exc:
            result["error"] = repr(exc)

    worker = threading.Thread(target=accept_and_authenticate, daemon=True)
    worker.start()
    client_handle = None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong]
    kernel32.WaitNamedPipeW.restype = ctypes.c_int
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
        ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    try:
        if not kernel32.WaitNamedPipeW(native_name, 2500):
            error = ctypes.get_last_error()
            if error not in (2, 5, 121):
                raise ctypes.WinError(error, "WaitNamedPipeW(standard-token probe)")
            print(
                "[PASS] Same-user standard-token process could not resolve/open "
                f"the AppContainer Guardian pipe (Win32 {error})."
            )
        else:
            client_handle = kernel32.CreateFileW(
                native_name,
                PIPE_CLIENT_ACCESS,
                0,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
            if not client_handle or client_handle == INVALID_HANDLE_VALUE:
                error = ctypes.get_last_error()
                if error not in (2, 5, 121):
                    raise ctypes.WinError(error, "CreateFileW(standard-token probe)")
                print(
                    "[PASS] Same-user standard-token process was denied pipe open "
                    f"(Win32 {error})."
                )
            else:
                worker.join(timeout=2)
                if worker.is_alive():
                    raise AssertionError(
                        "Guardian waited for HELLO instead of rejecting the standard-token peer"
                    )
                if "accepted" in result or "error" in result:
                    raise AssertionError(f"unexpected standard-token pipe result: {result}")
                if "rejected" not in result:
                    raise AssertionError(f"no authentication rejection recorded: {result}")
                print(
                    "[PASS] Same-user standard-token pipe connection was rejected "
                    f"before HELLO/session establishment ({result['rejected']})."
                )
    finally:
        if client_handle and client_handle != INVALID_HANDLE_VALUE:
            kernel32.CloseHandle(client_handle)
        worker.join(timeout=4)
        if worker.is_alive():
            close_guardian_named_pipe(pipe_handle)
            worker.join(timeout=4)
            if worker.is_alive():
                raise AssertionError("standard-token pipe probe left Guardian accept thread alive")
        else:
            close_guardian_named_pipe(pipe_handle)


def main() -> int:
    disable_se_debug_privilege()
    executable = os.path.join(
        os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe"
    )
    supervisor = WindowsJobSupervisor(max_processes=6, max_job_processes=8)
    try:
        for role, profile in (
            ("Core", "JARVIS.Core.IdentityProbe"),
            ("Executor", "JARVIS.Executor.IdentityProbe"),
        ):
            sid = base._profile_sid(profile)
            try:
                package_sid = base._sid_text(sid)
            finally:
                base.advapi32.FreeSid(sid)

            process = supervisor.launch_appcontainer(
                executable,
                args=("/user",),
                package_sid=package_sid,
                environment={
                    "SystemRoot": os.environ["SystemRoot"],
                    "WINDIR": os.environ["SystemRoot"],
                    "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
                },
                resume_immediately=False,
            )
            if not supervisor.is_member(process):
                raise AssertionError(f"{role}: process was not assigned at creation time")
            if process.thread_id <= 0:
                raise AssertionError(f"{role}: primary thread identity was not captured")

            print(
                f"[PASS] {role}: suspended AppContainer launched with "
                "PROC_THREAD_ATTRIBUTE_JOB_LIST"
            )
            print(f"[PASS] {role}: Job Object membership verified before resume")
            assert_denied(role, process.process_id, process.thread_id)

            supervisor.resume(process)
            exit_code = supervisor.wait(process, timeout_ms=10000)
            if exit_code != 0:
                raise AssertionError(
                    f"{role}: harmless whoami process exited unexpectedly: {exit_code}"
                )
            print(f"[PASS] {role}: resumed only after identity, DACL and job checks")

        # A second process with the exact same Executor AppContainer SID
        # attacks a suspended peer. The package SID must not grant it powerful
        # process/thread rights merely because the role identity is shared.
        executor_sid_ptr = base._profile_sid("JARVIS.Executor.IdentityProbe")
        try:
            executor_sid = base._sid_text(executor_sid_ptr)
        finally:
            base.advapi32.FreeSid(executor_sid_ptr)

        native_probe = os.environ.get("JARVIS_APPCONTAINER_PIPE_PROBE")
        if native_probe and os.path.isfile(native_probe):
            # The native client uses only Kernel32, so it can run under the
            # LowBox token without depending on Python/.NET runtime DLLs.
            profile_local = get_appcontainer_local_data_path(executor_sid)
            profile_temp = os.path.join(profile_local, "Temp")
            os.makedirs(profile_temp, exist_ok=True)
            appcontainer_probe = os.path.join(
                profile_temp, "JarvisPipePeerProbe.exe"
            )
            shutil.copyfile(native_probe, appcontainer_probe)

            pipe_name = (
                rf"\\.\pipe\LOCAL\JARVIS.Guardian.Probe-{uuid.uuid4().hex}"
            )
            pipe_handle = create_guardian_named_pipe(
                pipe_name,
                service_sid="S-1-5-80-1-2-3-4-5",
                client_user_sid=inspect_current_process_user_sid(),
                client_role_sid=executor_sid,
            )
            try:
                pipe_peer = supervisor.launch_appcontainer(
                    appcontainer_probe,
                    args=(pipe_name,),
                    package_sid=executor_sid,
                    environment={
                        "SystemRoot": os.environ["SystemRoot"],
                        "WINDIR": os.environ["SystemRoot"],
                        "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
                    },
                    resume_immediately=False,
                )
                expected_peer = supervisor.appcontainer_peer_expectation(
                    pipe_peer,
                    expected_appcontainer_sid=executor_sid,
                )
                for attempt in range(3):
                    _probe_same_user_standard_token_pipe_access(
                        package_sid=executor_sid,
                        expected_peer=expected_peer,
                    )
                    print(f"[PASS] Same-user unauthenticated pipe attempt {attempt + 1}/3 rejected.")
                supervisor.resume(pipe_peer)
                try:
                    connect_guardian_named_pipe(pipe_handle, timeout_ms=5000)
                except Exception as pipe_error:
                    # The native client exits early with a distinct code for
                    # WaitNamedPipe, CreateFile, WriteFile or ReadFile failure.
                    peer_exit = supervisor.wait(pipe_peer, timeout_ms=3000)
                    raise AssertionError(
                        f"native AppContainer pipe client did not connect: "
                        f"server_error={pipe_error}, "
                        f"peer_exit={_describe_native_pipe_exit(peer_exit)}"
                    ) from pipe_error
                peer_identity = receive_guardian_hello_and_verify(
                    pipe_handle, expected_peer, timeout_ms=10000
                )
                if (
                    peer_identity.process_id != pipe_peer.process_id
                    or peer_identity.process_creation_time_100ns
                    != expected_peer.process_creation_time_100ns
                ):
                    raise AssertionError(
                        "named-pipe identity did not match retained process instance"
                    )
                write_guardian_pipe_message(
                    pipe_handle, b"OK", timeout_ms=10000
                )
                pipe_exit = supervisor.wait(pipe_peer, timeout_ms=10000)
                if pipe_exit != 0:
                    raise AssertionError(
                        f"native AppContainer named-pipe peer failed: {pipe_exit}"
                    )
                print(
                    "[PASS] Real AppContainer worker connected to LOCAL pipe, "
                    "sent HELLO, and matched exact PID + creation FILETIME"
                )
            finally:
                close_guardian_named_pipe(pipe_handle)
        else:
            print(
                "[SKIP] Native AppContainer pipe client was not compiled; "
                "token-based DACL access checks still run."
            )

        target = supervisor.launch_appcontainer(
            executable,
            args=("/user",),
            package_sid=executor_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "WINDIR": os.environ["SystemRoot"],
                "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
            },
            resume_immediately=False,
        )
        attacker = supervisor.launch_appcontainer(
            executable,
            args=("/user",),
            package_sid=executor_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "WINDIR": os.environ["SystemRoot"],
                "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
            },
            resume_immediately=False,
        )
        # Use the second worker's actual primary token as an impersonation
        # token. Windows object-manager access checks then evaluate the
        # same AppContainer user/package/restricted SIDs as code running in
        # that peer, without depending on a scripting runtime inside the
        # AppContainer (which can be unavailable under LowBox restrictions).
        peer_identity = __import__(
            "guardian.windows_identity",
            fromlist=["inspect_process_appcontainer_identity"],
        ).inspect_process_appcontainer_identity(attacker._handle)
        if (
            peer_identity.appcontainer_sid != executor_sid
            or not peer_identity.is_appcontainer
            or peer_identity.integrity_rid != 0x1000
        ):
            raise AssertionError("same-role attack token identity was not verified")

        TOKEN_QUERY = 0x0008
        TOKEN_DUPLICATE = 0x0002
        TOKEN_IMPERSONATE = 0x0004
        SecurityImpersonation = 2
        TokenImpersonation = 2
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [
            ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenThread.argtypes = [
            ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        kernel32.OpenThread.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        advapi32.OpenProcessToken.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p)
        ]
        advapi32.OpenProcessToken.restype = ctypes.c_int
        advapi32.DuplicateTokenEx.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
        ]
        advapi32.DuplicateTokenEx.restype = ctypes.c_int
        advapi32.ImpersonateLoggedOnUser.argtypes = [ctypes.c_void_p]
        advapi32.ImpersonateLoggedOnUser.restype = ctypes.c_int
        advapi32.RevertToSelf.argtypes = []
        advapi32.RevertToSelf.restype = ctypes.c_int

        primary_token = ctypes.c_void_p()
        impersonation_token = ctypes.c_void_p()
        impersonating = False
        try:
            if not advapi32.OpenProcessToken(
                attacker._handle, TOKEN_QUERY | TOKEN_DUPLICATE,
                ctypes.byref(primary_token),
            ):
                raise ctypes.WinError(ctypes.get_last_error(), "OpenProcessToken(attacker)")
            if not advapi32.DuplicateTokenEx(
                primary_token,
                TOKEN_QUERY | TOKEN_IMPERSONATE,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                ctypes.byref(impersonation_token),
            ):
                raise ctypes.WinError(ctypes.get_last_error(), "DuplicateTokenEx(attacker)")
            if not advapi32.ImpersonateLoggedOnUser(impersonation_token):
                raise ctypes.WinError(ctypes.get_last_error(), "ImpersonateLoggedOnUser(attacker)")
            impersonating = True

            process_rights = (
                0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
                0x0100, 0x0200, 0x0400, 0x0800, 0x00040000, 0x00080000,
            )
            thread_rights = (
                0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
                0x0100, 0x0200, 0x0400, 0x00040000, 0x00080000,
            )
            for rights in process_rights:
                handle = kernel32.OpenProcess(rights, False, target.process_id)
                if handle:
                    kernel32.CloseHandle(handle)
                    raise AssertionError(
                        f"same-package token opened target process rights 0x{rights:08X}"
                    )
                error = ctypes.get_last_error()
                if error != 5:
                    raise AssertionError(
                        f"same-package process OpenProcess inconclusive: "
                        f"rights=0x{rights:08X}, winerror={error}"
                    )
            for rights in thread_rights:
                handle = kernel32.OpenThread(rights, False, target.thread_id)
                if handle:
                    kernel32.CloseHandle(handle)
                    raise AssertionError(
                        f"same-package token opened target thread rights 0x{rights:08X}"
                    )
                error = ctypes.get_last_error()
                if error != 5:
                    raise AssertionError(
                        f"same-package thread OpenThread inconclusive: "
                        f"rights=0x{rights:08X}, winerror={error}"
                    )
        finally:
            if impersonating and not advapi32.RevertToSelf():
                # Continuing under a peer token would invalidate every later
                # test result; fail-stop rather than run subsequent CI steps.
                os._exit(-1073741823)
            if impersonation_token:
                kernel32.CloseHandle(impersonation_token)
            if primary_token:
                kernel32.CloseHandle(primary_token)

        print("[PASS] Same-package AppContainer token denied all sensitive process/thread rights")
        supervisor.resume(target)
        target_exit = supervisor.wait(target, timeout_ms=10000)
        if target_exit != 0:
            raise AssertionError(f"same-role target failed: {target_exit}")

        print("[PASS] Both worker roles passed the integrated AppContainer launch probe.")
        print(
            "LIMIT: real SCM service installation, execution under the restricted "
            "Guardian service SID, protected production provisioning, Session 0 "
            "to interactive-session service IPC, service-object DACLs, creator "
            "termination inside CreateProcessW, and production handle theft remain untested."
        )
    finally:
        supervisor.close()

    # Run the real cross-process Guardian pipe + Executor runtime probe only
    # after this first harness has closed its own Job Object and handles.
    if os.environ.get("JARVIS_REQUIRE_STANDARD_USER") == "1":
        from tools.windows_identity_harness.guardian_pipe_e2e_probe import main as guardian_pipe_e2e_main
        return guardian_pipe_e2e_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
