# Supplemental Static Review — Windows Supervisor Reference Adapter

- Date: 2026-12-09
- Branch: `chatgpt-work`
- Reviewed source: `guardian/windows_job.py`
- Review type: static code review plus hosted Windows unit-test evidence
- This is not an independent audit, penetration test or local Windows 11 certification.

## Summary

The standalone adapter is useful as a narrow Job Object experiment. It is not suitable for operational process supervision. This review found two concrete handle-ownership defects, both corrected and covered by mocked Windows API tests. Several production blockers remain.

## Findings and disposition

### WJA-01 — PID-keyed registry could overwrite a still-retained process handle

- **Severity:** High reliability / evidence-integrity defect in the reference adapter.
- **Before:** `_processes` was keyed by PID. Windows may reuse a PID after a process exits even while the old process handle remains open. A later launch could overwrite the earlier registry entry and leak its handle.
- **Fix:** Registry is now keyed by the retained process HANDLE. Ownership checks compare the handle token, not a reusable PID.
- **Regression coverage:** `test_registry_uses_retained_handle_not_reusable_pid`.

### WJA-02 — Close discarded handles after timeout or CloseHandle failure

- **Severity:** High shutdown-evidence defect in the reference adapter.
- **Before:** `close()` cleared the process registry and closed process handles even when the wait timed out. A later retry could not verify the process. A failed Job Object handle close also prevented process-handle cleanup.
- **Fix:** `close()` now marks the supervisor closed to new launches, closes the Job Object once, retains unresolved process handles in the registry, and retries waits/handle closure on subsequent calls. It does not discard ownership until the process is signalled and its handle is successfully closed.
- **Regression coverage:** `test_close_retains_process_handle_after_wait_timeout_and_retries` and `test_close_does_not_forget_process_handle_when_close_handle_fails`.

### WJA-03 — Failed launch cleanup did not preserve unresolved suspended-process evidence

- **Severity:** High reliability / evidence-integrity defect in the reference adapter.
- **Before:** The launch exception path ignored termination/wait results and closed the process handle even if cleanup was unresolved.
- **Fix:** Failed launches are now registered in a separate pending-cleanup table before termination is attempted. If termination or waiting is inconclusive, the original process handle is retained and `close()` retries termination and verification. The failed launch reports an explicit unresolved-cleanup error rather than silently dropping the process.
- **Regression coverage:** `test_failed_launch_retains_unresolved_suspended_process_for_close_retry`.
- **Disposition:** Fixed in the reference adapter; still requires target-machine validation before any production use.

### WJA-04 — Executable and working-directory validation is not handle-pinned

- **Severity:** Critical production boundary gap.
- **Current behaviour:** `Path.resolve()` and `is_file()/is_dir()` validate path strings, then `CreateProcessW` reopens by name. Reparse-point changes and path replacement between validation and use are not excluded. No owner-approved executable allowlist or trusted root exists.
- **Required fix:** Use a reviewed Windows handle-based identity strategy and explicit owner-configured executable/working-directory policy. A string path check is not sufficient.
- **Disposition:** Open; requires the Executor input-boundary design and owner policy.

### WJA-05 — Process environment is inherited wholesale

- **Severity:** High production boundary gap.
- **Current behaviour:** `CreateProcessW` receives a null environment pointer, inheriting the caller environment. This can carry secrets and influence PATH, DLL and runtime loading.
- **Required fix:** Construct a bounded, explicit environment allowlist with a controlled DLL/PATH policy.
- **Disposition:** Open; do not use for production workers.

### WJA-06 — Launch resource and argument bounds are incomplete

- **Severity:** Medium/high availability and input-validation gap.
- **Current behaviour:** The adapter does not impose an explicit maximum number of managed processes, argument count, aggregate command-line length, or a per-operation execution timeout. It accepts a generic sequence of strings.
- **Required fix:** Add owner-approved resource limits and a typed per-operation launch schema before exposing the adapter to IPC.
- **Disposition:** Open; the adapter remains disconnected.

### WJA-07 — Creator-death and descendant-completeness guarantees are not established

- **Severity:** Critical production blocker.
- **Current behaviour:** The process is created suspended and assigned after CreateProcessW returns. Guardian can die in the create-to-assignment window. Job membership inheritance does not prove that every process-creation route is covered or that no descendant escaped through an alternate broker.
- **Required fix:** Resolve the creator-death protocol and complete process-creation accounting under the process-supervision contract. A finite harness pass is not proof of an API guarantee.
- **Disposition:** Open; owner approval and independent review remain required.

## Hosted verification

GitHub Actions run [48341681856](https://github.com/thupra0/JARVIS/actions/runs/48341681856) passed the Windows unit-test suite on Python 3.11, 3.12 and 3.13 with 147 tests. After the failed-launch cleanup fix, run [48342178739](https://github.com/thupra0/JARVIS/actions/runs/48342178739) passed all three versions with **148 tests per version**. The new ownership/cleanup tests use mocked Win32 APIs and create no OS processes.

The separate real-process harnesses under `tools/windows_job_harness/` are not run by this workflow. The owner's previously reported local harness results remain owner-reported evidence.

## Verdict

The three handle-ownership/cleanup defects WJA-01 through WJA-03 are fixed and regression-tested. WJA-04 through WJA-07 remain open. The adapter is a standalone reference spike only and must not be wired into operational Guardian or used for real user actions.
