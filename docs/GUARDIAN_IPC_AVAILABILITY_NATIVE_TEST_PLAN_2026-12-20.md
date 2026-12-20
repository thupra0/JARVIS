# Guardian IPC native availability test plan — 2026-12-20

## Status and authority

**Status: PROPOSED PLAN ONLY. Not approved for execution.**

This plan follows the RT-50/RT-51/RT-52 review and the remaining O1–O7 items in `docs/GUARDIAN_RED_TEAM_2026-12-11.md`. It is intended to prepare owner decisions and a safe test sequence. It does not authorize local execution, service installation, elevation, changes to system security settings, protected actions, or production deployment.

Each native test stage, optional race test, and any stage requiring process creation or termination must receive the owner's explicit approval before execution. Use a disposable test identity and pipe name. Never point the harness at a real ERP, browser profile, user documents, credentials, or production operation registry.

## Goals

1. Determine whether the current close-and-recreate server lifecycle creates a real endpoint-disappearance and first-instance squatting window.
2. Measure whether same-user connection pressure can starve the legitimate Executor or delay Guardian emergency FREEZE.
3. Validate that the 16-attempt per-process and 64-attempt aggregate pre-auth budgets behave as designed under real process churn.
4. Verify that unauthenticated clients are rejected before HELLO and never receive HMAC session bootstrap or an action capability.
5. Characterize stop, disconnect, handle cleanup and recovery behaviour using native Windows named pipes.
6. Evaluate, without silently adopting, a persistent first-instance handle using `DisconnectNamedPipe` followed by `ConnectNamedPipe`.

## Explicit non-goals

- No real protected operation or external side effect.
- No desktop, browser, school-ERP or credential access.
- No production SCM service installation or administrator elevation.
- No change to Windows firewall, account policy, service configuration, Defender, UAC, or machine-wide security settings.
- No claim that a mocked transport test proves OS-level isolation.
- No implementation of the persistent-handle candidate until its design and owner approval are complete.

## Preconditions and test environment

Before any execution, record:

- Owner-approved test stage and date.
- Windows edition, build, architecture and patch level.
- Python version and exact repository commit.
- Whether the stage uses a disposable AppContainer, a test-only restricted service identity, or an installed Guardian service. These are different trust-boundary levels and must not be conflated.
- Pipe name, session ID, expected service SID, expected Executor AppContainer SID, and the source of each value. Do not put secret key material in logs.
- Test timeout values, message budget, process count, flood duration, and stop conditions.
- Baseline CPU, memory, process/thread count, handle count and successful Executor handshake latency.

The current `GuardianExecutorPipeService` constructor verifies the live restricted Guardian service identity. A direct pipe-primitive harness does not prove that the real service host is correctly installed or running under that identity. Report the exact test boundary.

## Staged test matrix

| Stage | Scenario | Procedure (proposal) | Required observations | Gate |
|---|---|---|---|---|
| A0 | Baseline legitimate handshake | Start one disposable expected Executor and the approved test Guardian endpoint; complete OS identity preflight, HELLO, HMAC bootstrap and READY. | Exact PID + creation FILETIME + session + AppContainer SID match; server identity verified by client; no action gate opens before current-peer RESUME acknowledgement. | Owner approval for native process/pipe test. |
| A1 | Slow / malformed HELLO | Connect a non-Executor standard-token process and send no HELLO; separately send malformed or oversized HELLO from a test peer. Test a delayed HELLO from the exact expected peer only in the disposable harness. | Non-AppContainer peer is rejected by preflight before HELLO read; malformed/oversized frames close the pipe; no HMAC bootstrap, connection grant or action authorization is issued. Measure elapsed time against configured timeout. | Owner approval for client process creation and adversarial input. |
| A2 | Per-process and aggregate flood | From one standard-token process, attempt more than 16 sequential connections in a 60-second window. Then use bounded disposable process churn to reach the 64-attempt aggregate budget. Include peers whose PID or creation-time query fails. Attempt a legitimate exact Executor connection during the same window. | Attempts over the configured budget, including unidentified/partial-identity query failures, are rejected before token inspection/HELLO; the exact supervised Executor exemption remains effective only for a complete PID + creation-time + session match; no unbounded key tracking, thread growth or queue growth. Record the precise accepted/rejected counts and PIDs. | Separate owner approval for process churn and repetition count. |
| A3 | Simultaneous opens / starvation | Have a bounded set of disposable same-user clients attempt concurrent opens while the service is accepting. Include one legitimate Executor attempt. | One active service session at a time; no second authenticated session; no deadlock; bounded resource use; legitimate Executor success/latency recorded. Identify whether the loser clients wait, fail immediately, or retry. | Separate owner approval for concurrent process creation. |
| A4 | Endpoint squatting | In a disposable test namespace, have a test process create the exact candidate endpoint first with first-instance semantics, then start the test Guardian endpoint. Remove the squat and retry. Repeat for the close/recreate interval only if approved. | Guardian reports endpoint creation failure and remains fail-closed; it never authenticates the squatter or issues a capability; after the squatter exits, a fresh legitimate endpoint can be created. Capture whether the AppContainer object directory permits the same-user squat. | Explicit owner approval; never squat the production endpoint. |
| A5 | Persistent first-instance candidate | In a separate harness branch, create one first-instance pipe handle, accept a client, authenticate/reject it, call `DisconnectNamedPipe`, then call `ConnectNamedPipe` on the same handle. While the handle is retained, attempt a second first-instance creation from a separate process. | Same named object remains present across sessions; second first-instance creation fails; old client is disconnected; new expected Executor can authenticate; all buffers, OVERLAPPED structures and events are reset/owned safely. Compare against close-and-recreate behaviour. | Owner approval and separate design review before any production change. |
| A6 | FREEZE under connection pressure | Keep the bounded flood active while invoking only the synthetic Guardian FREEZE path. Do not authorize an Executor action. | Guardian closes its own action gate immediately; FREEZE does not wait for pipe handshake or service accept lock; record latency distribution and confirm no protected handler ran. | Owner approval for the test process set and timing. |
| A7 | Disconnect / abandoned session / stop | Disconnect clients before HELLO, during handshake, after READY, and during idle duplex operation. Request service stop before entry and during each native wait. | Every failed session is closed once; no stale grants/capabilities remain; no leaked handles/threads; stop-before-entry creates no endpoint. Reference code now polls pending connect/read/write waits in at-most-50-ms slices when stop is supplied, then uses CancelIoEx and bounded completion drain before releasing operation state. The authenticated server channel carries the service stop event into active-session reads/writes, and close waits for both I/O locks before releasing the pipe handle. Native stop latency, completion races and handle cleanup remain unverified. | Separate owner approval for forced client termination and stop-race tests. |
| A8 | Recovery and repeatability | After each approved stage, stop all disposable processes and verify endpoint, handles and resource counts return to baseline. Repeat only the owner-approved number of times. | No stale pipe instance, stale authenticated session, residual worker, or resource growth across repetitions. | Owner approval for repetition count. |

## Metrics and evidence

Capture machine-readable, timestamped results for:

- Attempt count by process instance and aggregate window.
- Number of accepted, rejected, timed-out and endpoint-create-failed connections.
- Legitimate Executor handshake success rate and latency (p50/p95/p99/max).
- FREEZE request-to-action-gate-closed latency (p50/p95/p99/max).
- Time from stop request to service exit, separated into pre-entry, connect, HELLO, bootstrap and active-session cases.
- CPU, memory, thread count, process handles, pipe handles, queue depth and pending request count before/during/after.
- Exact Guardian state, epoch and action-gate state at every checkpoint.
- Proof that no HMAC session bootstrap, capability, STARTED message or handler invocation was produced for an unauthorized peer.
- Exact command lines, exit codes, test output and commit SHA. Redact secrets and user-specific data.

Do not invent numeric acceptance thresholds. The owner must approve the maximum acceptable FREEZE latency, legitimate Executor reconnect latency, stop latency and resource ceiling before running the relevant stage.

## Pass / fail conditions

A stage fails if any of the following occurs:

- An unauthorized peer completes authentication, receives a session key/bootstrap, receives an action grant, or causes a handler invocation.
- A new Executor session inherits readiness or opens the action gate without a current authenticated peer and Guardian-approved RESUME acknowledgement.
- FREEZE waits for the IPC peer or leaves the action gate open.
- A stale handle, capability, session, or unresolved action is treated as valid after disconnect/restart.
- An attacker can keep the endpoint unavailable beyond the owner-approved availability budget while the exact Executor is unable to connect.
- Resource use grows without a bounded ceiling or fails to return to baseline after the test.
- A stop request is reported successful while the server still owns pending native I/O or the pipe handle.

An endpoint squat that causes Guardian to fail closed is not an authentication bypass, but it is an availability failure. Record it distinctly.

## Candidate design: retain the first pipe instance

Microsoft documents that the server must call `DisconnectNamedPipe` before reconnecting a previously used instance, and that `ConnectNamedPipe` can accept a new client on that same instance. This supports evaluating a persistent server handle as a way to remove the pipe-name disappearance window. It does not prove that the candidate is safe in this JARVIS AppContainer namespace.

Relevant API references:

- [DisconnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-disconnectnamedpipe)
- [ConnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-connectnamedpipe)
- [Named Pipe Operations](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-operations)

Before implementation, review handle ownership, overlapped-operation cancellation/draining, message-mode state, buffer reset, client disconnect semantics, stop cancellation, duplicate server prevention, and the first-instance flag's lifetime. Keep the existing fail-closed behavior if any reuse step fails.

## Current blockers

- No production accept loop calls `serve_next_connection()`.
- `ExecutorGuardianClient.connect()` is single-shot and permanently closes after a connection failure.
- Mid-handshake connect/read/write waits now accept `stop_event` and cancel/drain pending operations in the reference adapter; native cancellation races and handle cleanup remain unverified.
- The current service closes and recreates the first-instance pipe after every session.
- The DACL includes the Executor user SID, so same-user non-AppContainer clients can reach the connection path and are rejected by preflight.
- Logon-SID scoping, installed-service endpoint ownership, Session 0 to interactive-session acceptance, protected key provisioning/rotation, independent review and owner Windows 11 acceptance remain open.
- RT-51 session lifetime and key-rotation policy requires owner review (see `OWNER_REVIEW.md` §F8).

## Code-only implementation status (not native acceptance)

- O4 reference implementation and mocked regressions are present on `chatgpt-work`: stop-event propagation through connect, HELLO and SESSION_READY reads, plus SESSION_BOOTSTRAP and SESSION_ACCEPTED writes; at-most-50-ms wait slices; exact-operation cancellation and bounded completion drain. The owner-approved native A7 stop-race test remains open.
- RT-58 reference hardening charges PID-query failures to an aggregate anonymous-peer budget and process creation-time failures to the partial-identity budget. Native same-user connection churn/flood testing remains open.
- Latest hosted Windows safety-core run [50610524394](https://github.com/thupra0/JARVIS/actions/runs/50610524394) passed 12/12 jobs, Python 3.11–3.14 × 3, with 874 full-suite tests per job, including stop-aware handshake writes and active-channel close-after-I/O-drain regressions. Full-history secret scan [50610524372](https://github.com/thupra0/JARVIS/actions/runs/50610524372) passed. This is hosted CI evidence, not owner-machine acceptance.

**Operational verdict: NOT PRODUCTION-READY. This document is a proposal, not test evidence or execution approval.**


## RT-63 hosted verification checkpoint

- Hosted Windows safety-core run [50612623223](https://github.com/thupra0/JARVIS/actions/runs/50612623223) passed 12/12 jobs, Python 3.11–3.14 × 3, with 882 full-suite tests per job. Full-history secret scan [50612623210](https://github.com/thupra0/JARVIS/actions/runs/50612623210) passed.
- This is hosted CI evidence, not owner-machine acceptance. Native A7 must still measure client/server stop latency, normal-completion/cancel races, and handle cleanup on the owner's Windows 11 machine.
