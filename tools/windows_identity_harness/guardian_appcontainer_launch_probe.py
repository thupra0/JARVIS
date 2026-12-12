"""Exercise the AppContainer launcher on real Windows.

Uses distinct disposable Core/Executor package SIDs, explicit worker DACLs,
creation-time Job Object assignment, and suspended-start token checks. It does
not install the Guardian service or prove the production service identity.
"""
from __future__ import annotations

import os

if os.name != "nt":
    raise SystemExit("Windows only")

from guardian.windows_identity import inspect_current_process_user_sid
from guardian.windows_job import WindowsJobSupervisor
from tools.windows_identity_harness import appcontainer_probe as base
from tools.windows_identity_harness.appcontainer_access_probe import (
    assert_denied,
    disable_se_debug_privilege,
)


def main() -> int:
    disable_se_debug_privilege()
    owner_user_sid = inspect_current_process_user_sid()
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
                denied_user_sid=owner_user_sid,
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
