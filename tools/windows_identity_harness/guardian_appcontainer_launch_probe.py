"""Exercise the AppContainer launcher on real Windows.

Uses distinct disposable Core/Executor package SIDs, explicit worker DACLs,
creation-time Job Object assignment, and suspended-start token checks. It does
not install the Guardian service or prove the production service identity.
"""
from __future__ import annotations

import os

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
        powershell = os.path.join(
            os.environ["SystemRoot"],
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe",
        )
        peer_attack = r"""
$ErrorActionPreference = 'Stop'
$source = @'
using System;
using System.Runtime.InteropServices;

public static class JarvisPeerAccessProbe
{
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr OpenThread(uint access, bool inherit, uint tid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public static int Run(uint pid, uint tid)
    {
        uint[] processRights = {
            0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
            0x0100, 0x0200, 0x0400, 0x0800, 0x00040000, 0x00080000
        };
        uint[] threadRights = {
            0x0001, 0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080,
            0x0100, 0x0200, 0x0400, 0x00040000, 0x00080000
        };
        foreach (uint access in processRights)
        {
            IntPtr handle = OpenProcess(access, false, pid);
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
                return 31;
            }
            if (Marshal.GetLastWin32Error() != 5)
                return 32;
        }
        foreach (uint access in threadRights)
        {
            IntPtr handle = OpenThread(access, false, tid);
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
                return 41;
            }
            if (Marshal.GetLastWin32Error() != 5)
                return 42;
        }
        return 0;
    }
}
'@
Add-Type -TypeDefinition $source -Language CSharp | Out-Null
$targetPid = [uint32]::Parse($env:JARVIS_TARGET_PID)
$targetTid = [uint32]::Parse($env:JARVIS_TARGET_TID)
exit [JarvisPeerAccessProbe]::Run($targetPid, $targetTid)
"""
        attacker = supervisor.launch_appcontainer(
            powershell,
            args=("-NoLogo", "-NoProfile", "-NonInteractive", "-Command", peer_attack),
            package_sid=executor_sid,
            environment={
                "SystemRoot": os.environ["SystemRoot"],
                "WINDIR": os.environ["SystemRoot"],
                "PATH": os.path.join(os.environ["SystemRoot"], "System32"),
                "JARVIS_TARGET_PID": str(target.process_id),
                "JARVIS_TARGET_TID": str(target.thread_id),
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
