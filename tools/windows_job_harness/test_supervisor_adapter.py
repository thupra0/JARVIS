"""Run the production-shaped WindowsJobSupervisor adapter against harmless Python.

From the repository root:
    python tools/windows_job_harness/test_supervisor_adapter.py
"""
import os
import sys
import time

from guardian.windows_job import WindowsJobSupervisor


def main() -> int:
    supervisor = WindowsJobSupervisor()
    process = None
    sentinel = "JARVIS_PARENT_SECRET_SENTINEL"
    previous_sentinel = os.environ.get(sentinel)
    os.environ[sentinel] = "must-not-cross-process-boundary"
    try:
        process = supervisor.launch(
            sys.executable,
            [
                "-c",
                "import os,time; "
                "assert os.environ.get('JARVIS_ALLOWED') == 'yes'; "
                "assert 'JARVIS_PARENT_SECRET_SENTINEL' not in os.environ; "
                "time.sleep(300)",
            ],
            environment={
                "JARVIS_ALLOWED": "yes",
                "SystemRoot": os.environ["SystemRoot"],
            },
        )
        print(f"[PASS] Adapter launched suspended/assigned process PID={process.process_id}")
        if not supervisor.is_member(process):
            raise AssertionError("launched process is not in the owned Job Object")
        print("[PASS] Adapter verified Job Object membership")

        if supervisor.wait(process, timeout_ms=0) is not None:
            raise AssertionError("test process exited before termination request")
        print("[PASS] Process remains alive before termination")

        if not supervisor.terminate_all_and_verify(exit_code=0xBEEF, timeout_ms=10000):
            raise AssertionError("one or more owned processes did not terminate")
        print("[PASS] Job termination and Job Object descendant drain were verified")

        exit_code = supervisor.wait(process, timeout_ms=0)
        if exit_code != 0xBEEF:
            raise AssertionError(f"unexpected exit code: {exit_code!r}")
        print(f"[PASS] Exit code verified: 0x{exit_code:04X}")
        print(f"[PASS] Job Object ActiveProcesses={supervisor._query_active_process_count()}")
        print("WINDOWS SUPERVISOR ADAPTER TEST PASSED")
        return 0
    finally:
        try:
            supervisor.close()
        finally:
            if previous_sentinel is None:
                os.environ.pop(sentinel, None)
            else:
                os.environ[sentinel] = previous_sentinel


if __name__ == "__main__":
    raise SystemExit(main())
