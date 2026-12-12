"""Exercise the AppContainer launcher on real Windows.

Uses distinct disposable Core/Executor package SIDs, explicit worker DACLs,
creation-time Job Object assignment, and suspended-start token checks. It does
not install the Guardian service or prove the production service identity.
"""
from __future__ import annotations

import os
import sys

if os.name != "nt":
    raise SystemExit("Windows only")

from guardian.windows_job import WindowsJobSupervisor
from tools.windows_identity_harness import appcontainer_probe as base
from tools.windows_identity_harness.appcontainer_access_probe import (
    assert_denied,
    disable_se_debug_privilege,
)


def main() -> int:
    disable_se_debug_privilege()
    executable = os.path.join(
        os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe"
    )
    supervisor = WindowsJobSupervisor(max_processes=4, max_job_processes=8)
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
        peer_attack = r"""
import ctypes
import sys

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.OpenThread.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
kernel32.OpenThread.restype = ctypes.c_void_p
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = ctypes.c_int

pid = int(sys.argv[1])
tid = int(sys.argv[2])
process_rights = (
    0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
    0x0100, 0x0200, 0x0400, 0x0800, 0x00040000, 0x00080000,
)
thread_rights = (
    0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
    0x0100, 0x0200, 0x0400, 0x00040000, 0x00080000,
)
for rights in process_rights:
    handle = kernel32.OpenProcess(rights, False, pid)
    if handle:
        kernel32.CloseHandle(handle)
        raise SystemExit(31)
    if ctypes.get_last_error() != 5:
        raise SystemExit(32)
for rights in thread_rights:
    handle = kernel32.OpenThread(rights, False, tid)
    if handle:
        kernel32.CloseHandle(handle)
        raise SystemExit(41)
    if ctypes.get_last_error() != 5:
        raise SystemExit(42)
raise SystemExit(0)
"""
        attacker = supervisor.launch_appcontainer(
            sys.executable,
            args=("-I", "-c", peer_attack, str(target.process_id), str(target.thread_id)),
            package_sid=executor_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "WINDIR": os.environ["SystemRoot"],
                "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
            },
            resume_immediately=False,
        )
        supervisor.resume(attacker)
        attack_exit = supervisor.wait(attacker, timeout_ms=15000)
        if attack_exit != 0:
            raise AssertionError(
                f"same-package AppContainer peer opened a sensitive process/thread right "
                f"or probe was inconclusive (exit={attack_exit})"
            )
        print("[PASS] Same-package AppContainer peer denied all sensitive process/thread rights")

        supervisor.resume(target)
        target_exit = supervisor.wait(target, timeout_ms=10000)
        if target_exit != 0:
            raise AssertionError(f"same-role target failed: {target_exit}")

        print("[PASS] Both worker roles passed the integrated AppContainer launch probe.")
        print(
            "LIMIT: service-account installation, Guardian service SID, protected "
            "provisioning, creator termination inside CreateProcessW, IPC, and "
            "production handle theft remain untested."
        )
        return 0
    finally:
        supervisor.close()


if __name__ == "__main__":
    raise SystemExit(main())
