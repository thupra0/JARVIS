# Claude AppContainer feasibility review — reconciliation

**Date:** 2026-12-12  
**Reviewed report:** `docs/reviews/CLAUDE_APPCONTAINER_FEASIBILITY_REVIEW.md`  
**Report branch:** `claude/appcontainer-feasibility-review`  
**Report baseline stated by reviewer:** `chatgpt-work` at `c25fa6b`  
**This follow-up implementation branch:** `chatgpt/guardian-session-boundary-hardening`  
**Purpose:** record which findings were independently checked, what was corrected, and what remains blocked. This is not an owner decision and changes no production deployment approval.

## 1. Findings independently confirmed from the source

### K1 — CreateProcessW does not switch a service child into the interactive session

Confirmed in `guardian/windows_job.py`: `WindowsJobSupervisor.launch_appcontainer()` uses `CreateProcessW`. The code checks that the child TokenUser matches the creator's TokenUser and checks AppContainer SID and Low integrity, but before this change it did not reject a Session 0 creator or explicitly compare the child's session to the creator's session.

A service running in Session 0 cannot use this CreateProcessW path to create an interactive desktop Executor in the logged-on user's session. This is a real architecture boundary, not a test-count problem.

**Implemented correction in this branch:**
- Added `guardian/session_policy.py` with pure, fail-closed session validation.
- Added `inspect_current_process_session_id()` to `guardian/windows_identity.py`.
- `launch_appcontainer()` now rejects Session 0 before creating worker-side resources or a process.
- It binds the expected peer identity to the creator's nonzero session and verifies the retained child process handle reports the same session before resuming the primary thread.
- Added seven platform-independent tests in `tests/test_guardian_session_policy.py`.

This intentionally does **not** implement a Session 0-to-user-session launcher. It prevents the existing CreateProcessW path from being mistaken for one. A separately designed and owner-reviewed interactive-session launch mechanism remains required.

## 2. Corrections to the review's status/evidence

### F2 status

The report says OWNER_REVIEW §F2 remains open. That status is stale against the inspected `chatgpt-work` baseline: `DECISIONS.md` §11 explicitly records the owner-approved Guardian service identity/deployment model (`NT SERVICE\\JARVISGuardian`, restricted service SID, one-time install approval, FROZEN restart, separate owner-authorized maintenance). This approval is limited to Guardian. It does not select Core/Executor identities, authorize a three-service topology, or authorize installation in this task.

### K2 — client authentication of Guardian

The review's predicted access-denied failure is an inference, not an observed failure. The inspected `guardian/windows_identity.py` contains client-side server-token inspection and a helper that opens the pipe then verifies the server against an expected restricted service identity (`inspect_named_pipe_service_server`, `verify_named_pipe_service_server`, `open_verified_guardian_named_pipe_client`). The inspected `guardian/windows_ipc.py` handshake path calls `open_verified_guardian_named_pipe_client()` before exchanging HELLO/bootstrap messages, so client-side server-token verification is wired into this reference handshake path. That does not establish that the expected service SID is correctly provisioned, that all future clients use this path, or that a real Session 0 service is queryable from the interactive AppContainer. Actual cross-session access remains unverified.

### K3 — cross-session named-pipe access

Still open. The hosted tests exercise prototype paths in a hosted Windows environment; they do not prove a real restricted Session 0 service can create the endpoint and communicate with an Executor in the owner's interactive session.

### K4 — identity architecture consistency

The inspected `DECISIONS.md` §10 says the earlier three-service proposal is superseded and Core/Executor identity is not selected. §11 approves the Guardian service model only. The ADR's current correction section states the same. AppContainer remains a prototype/defense-in-depth candidate, not an owner-selected production role identity. Documentation that describes AppContainer as an approved Core/Executor identity must be read as prototype-only and corrected where it implies production selection.

## 3. Remaining blockers

- Real Guardian SCM service installation/configuration and service-object/process DACL verification.
- A safe, narrow, separately reviewed way for Guardian to start or supervise an interactive-session component without pretending CreateProcessW changes sessions.
- Real Session 0-to-interactive-session pipe creation, DACL access, client/server mutual authentication and identity binding.
- Production Core/Executor role identity and broker decisions under the same-user attacker threat model.
- Protected key provisioning, custody, rotation and revocation.
- Authenticated, anti-rollback authoritative persistence and recovery.
- Authenticated cross-process FREEZE/RESUME.
- Creator-death and complete descendant accounting; handle inheritance/duplication/theft.
- Operation-specific cancellation and independent terminal evidence.
- Sustained connection-flood/endpoint-squatting/availability tests.
- Actual Windows 11 acceptance and an independent security review.

## 4. Validation status

The session-policy helper has seven unit cases. Hosted run [48983106463](https://github.com/thupra0/JARVIS/actions/runs/48983106463) passed 12/12 Windows matrix jobs; the full suite reported 695 tests per job, including the session-policy tests. The dedicated standard-user AppContainer/process-object/pipe job passed in run [48983440385](https://github.com/thupra0/JARVIS/actions/runs/48983440385), and the final integrated run [48984011146](https://github.com/thupra0/JARVIS/actions/runs/48984011146) passed 13/13 jobs: 12 Python matrix jobs with 707 full-suite tests each plus the standard-user job. The explicit IPC rate-limit step passed 10 tests. The Windows-specific AppContainer launcher path was exercised on hosted Windows Server 2025, including standard-user process-object and pipe probes. It was not exercised from Session 0 because no real Guardian service was installed. No local Windows 11 experiment, service installation, elevation, owner-laptop process experiment, or production action was performed.

## 5. Readiness conclusion

The Session 0 CreateProcessW misuse path is now guarded fail-closed in source, pending hosted test validation. This is a targeted hardening change, not production readiness. Guardian remains **NOT PRODUCTION-READY** and protected operations must remain disabled until all production trust-boundary and acceptance requirements pass.
