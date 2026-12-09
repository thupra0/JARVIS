# JARVIS Guardian Controller Core — Implementation Record

- Branch: `chatgpt-work`
- Date: 2026-12-08
- Status: **in-process control core implemented; production adapters and operational use remain blocked**
- Code: `guardian/controller.py`, `guardian/contracts.py`
- Tests: `tests/test_guardian_controller.py`, `tests/test_guardian_transitions.py`

## What is implemented

### Serialized state owner

`GuardianController` owns the in-memory Guardian state and serializes every transition with one re-entrant lock. State changes advance a monotonically increasing epoch. State and audit events are committed through a repository compare-and-swap interface.

The controller never accepts `human_authorized=True`, `disengage_confirmed=True` or `shutdown_verified=True` from a caller. Human authorization is delegated to a Guardian-owned verifier port that returns a typed decision. The controller checks that the challenged snapshot is still current after the verifier returns, preventing a delayed approval from overwriting a concurrent emergency transition.

### Startup fail-closed behaviour

- Missing or unreadable persisted state leaves the controller FROZEN with the action gate closed.
- A persisted RUNNING or FROZEN record is converted to FROZEN with a new state epoch before a resume can be considered.
- Resume after such a restart is marked as recovery-sensitive and must pass the configured Guardian authorization verifier.
- A persisted DISENGAGING record remains DISENGAGING. This implementation refuses to finalize it after restart because the original process handles/launch registry and the human-led recovery procedure are not implemented.
- A persisted DISENGAGED record remains terminal.

No first-install initialization or new-runtime restart flow is enabled yet. The persistence and startup-recovery owner decisions remain open.

### FREEZE

- The in-memory action gate closes before persistence is attempted.
- Queued requests are cancelled synchronously.
- Repeated FREEZE is idempotent.
- If the repository fails while FREEZE is being persisted, the live process remains FROZEN and marks storage unhealthy. It never reopens the action gate.
- In-flight actions are not falsely claimed to have been cancelled. Their operation-specific cancellation behaviour remains blocked by OWNER_REVIEW.md §F6.

### Resume and DISENGAGE

- Resume requires a Guardian-owned authorization-verifier result and an unchanged challenged snapshot. Before human verification, Guardian establishes that the peer FREEZE gate was acknowledged. After persisting RUNNING, Guardian keeps its local action gate closed until a `ResumeCoordinator` acknowledges the resume handoff. Failed handoff leaves RUNNING with the action gate closed; `retry_resume_notification()` may retry the same runtime/epoch.
- DISENGAGE requires a Guardian-owned confirmation-verifier result and an unchanged challenged snapshot.
- DISENGAGING is irreversible in the live runtime.
- The action gate closes before attempting the DISENGAGING persistence commit.
- A persistence failure during DISENGAGE leaves the live controller DISENGAGING and unavailable, never RUNNING.

### Bounded request intake

The controller accepts metadata-only `ActionRequest` records into a bounded in-memory queue when RUNNING. Requests carry a canonical action digest and stable identifiers, not raw commands or arbitrary payloads. Every accepted queue event is committed with the state/audit repository before the request is retained.

This queue is **not an Executor interface**. There is intentionally no dequeue, dispatch, command execution, or protected-action grant API until authenticated IPC, canonical action normalization and one-use authorization are implemented.

### Typed shutdown evidence

The controller can enter DISENGAGED only when a configured trusted verifier returns a typed `ShutdownEvidence` record that proves, for the current state epoch:

- the launch gate is closed;
- all accepted launches are reconciled;
- process-creation coverage is complete;
- every expected retained-handle process identity is verified terminated;
- no unresolved process, launch or action remains;
- every required resource has a matching release acknowledgement.

The controller checks the action registry both before and immediately before final state commit. Missing, stale, partial, malformed or unavailable evidence leaves the state DISENGAGING. The controller does not itself terminate processes.

## Test coverage

The test suite now includes controller lifecycle, startup recovery, immediate/idempotent FREEZE, queue bounds, authorization denial, concurrent resume/DISENGAGE races, persistence failure, interrupted shutdown, evidence completeness, stale evidence and finalization races. Tests use in-memory fakes defined in the test module; those fakes are not production adapters.

Hosted Windows CI run 48125217096 passed 81 tests on each of Python 3.11, 3.12 and 3.13 (243 executions) on Windows Server 2025. A hosted CI pass verifies Python behaviour on that runner, not the user's Windows 11 process APIs, Job Objects, DACLs, IPC or desktop integration.

## Explicitly not implemented

| Component | Current state |
|---|---|
| Durable repository | `SQLiteGuardianRepository` candidate provides transactional state+audit commits and revision CAS. It is not approved or wired into the default assembly; authenticated integrity, anti-rollback and hardened Windows ACLs are missing |
| First-install initialization | Not implemented; absent state fails closed |
| Human authentication / confirmation UI | Typed verifier interface only; no PIN, Windows Hello or UI policy selected |
| IPC server/client | Not implemented; no transport or Core/Executor role identity selected |
| Executor authorization capabilities | In-memory, epoch-bound one-use grant ledger and bounded in-flight action registry implemented as reference primitives; not an authenticated IPC or production execution boundary |
| Action canonicalizer | Security requirements documented, but OS path/argument normalization not implemented |
| Action dispatcher | Not implemented; queued requests cannot execute |
| In-flight cancellation | Not implemented; owner policy remains open |
| Windows process launcher / Job Objects | Standalone `guardian/windows_job.py` reference adapter and separate Windows harnesses exist; not integrated into GuardianController and not a complete containment/evidence implementation |
| Shutdown coordinator | Typed idempotent graceful-stop notification port and retry gate implemented; no real cross-process component coordinator, timeout/escalation or termination implementation |
| FREEZE coordinator | Typed idempotent gate-closure notification port and retry gate implemented; no real Core/Executor IPC delivery implementation |
| Resume coordinator | Typed idempotent resume handoff port and retry gate implemented; Guardian keeps its local action gate closed until peer acknowledgement; no real IPC delivery implementation |
| Shutdown evidence provider | Protocol only; no Windows handle-backed verifier |
| Voice/microphone/UI lifecycle integration | Not implemented |
| Browser or ERP adapter | Not implemented; real ERP access remains prohibited |

## Security posture

This code is an in-process reference controller, not a complete Guardian security boundary. The repository, authentication verifier, action registry, shutdown coordinator and shutdown evidence provider must be trusted Guardian-owned implementations. The SQLite repository is a reference candidate, not an authenticated production store. Python module boundaries do not isolate malicious same-user processes. No production action can be executed through this implementation.

The correct current verdict remains:

**Guardian policy/controller core: implemented and unit-tested. Operational Guardian: not ready. Desktop automation, process supervision and real ERP access: prohibited pending the documented owner/design/test gates.**


## Graceful shutdown coordinator and transactional storage candidate — 2026-12-08

### Graceful shutdown notification

- Added `ShutdownCoordinator` and `ShutdownStartDecision` contracts.
- After Guardian-confirmed DISENGAGE, the controller closes the action gate and commits DISENGAGING before requesting a nonblocking graceful-stop notification.
- The notification is idempotency-bound by the runtime ID/state epoch/request ID contract. A failed or unavailable coordinator leaves the controller DISENGAGING; `retry_shutdown_notification()` can retry the same request.
- Shutdown verification refuses to finalize until the coordinator has accepted the graceful-stop request. Acceptance is not termination proof; typed process/resource evidence is still required.
- The coordinator contract does not choose timeouts/escalation, force-terminate processes or invent cancellation/rollback semantics for in-flight user actions.
- The default disabled assembly has an unavailable coordinator and cannot progress into an operational shutdown.

### SQLite repository candidate

- Added `guardian/sqlite_repository.py` with versioned schema, explicit FROZEN first-install initialization, `BEGIN IMMEDIATE`, revision CAS, state+audit atomic commits, epoch fencing, schema/application identity checks and integrity quick-check.
- Added `tests/test_guardian_sqlite_repository.py` and `tests/test_guardian_sqlite_controller.py` for repository semantics and real controller/repository integration.
- The adapter is not wired into the default assembly and has no cryptographic database authentication, anti-rollback, DPAPI key custody or hardened Windows DACLs. It remains a candidate pending owner/security approval.

### Verification

- Hosted Windows Server 2025 run 48125217096 passed 81 tests on Python 3.11, 3.12 and 3.13 (243 executions total).
- Tests include fake coordinator/authentication/evidence adapters. They do not verify real Windows IPC, ACLs, DPAPI, local power-loss behaviour or Job Object process control.

## Immediate FREEZE component notification

- Added `FreezeCoordinator` and `FreezeNotificationDecision` contracts.
- The controller closes its in-process action gate and clears its local queue before persistence or external notification.
- It then sends an idempotent, nonblocking FREEZE notification bound to the runtime ID and current state epoch. A failed notification leaves Guardian FROZEN and can be retried.
- The notification contract requires Core/Executor to close their own action-acceptance gates, discard queued work and revoke unused approvals while preserving conversation and microphone availability.
- The notification does not cancel, roll back or terminate an already-started user action. In-flight semantics remain OWNER_REVIEW.md §F6.
- The disabled default assembly has no authenticated notification channel and reports the notifier unavailable; it remains non-operational.

Latest hosted run [48126744008](https://github.com/thupra0/JARVIS/actions/runs/48126744008) passed 92 tests on each of Python 3.11, 3.12 and 3.13 (276 executions total) on Windows Server 2025. The tests exercise fake coordinators, not real IPC or process delivery.

## Immediate FREEZE notification handoff — 2026-12-08

- Added `FreezeCoordinator` / `FreezeNotificationDecision` contracts.
- `freeze()` closes the local gate and clears the controller's queue before persistence or notification, then sends a nonblocking, epoch-bound notification to the configured coordinator.
- The coordinator must close Core/Executor action-acceptance gates and discard their queued work while preserving conversational Core and microphone availability.
- If notification fails, Guardian remains FROZEN and the same epoch can be retried with `retry_freeze_notification()`.
- Notification delivery does not claim that an in-flight user side effect was cancelled, rolled back or terminated. OWNER_REVIEW.md §F6 still gates operation-specific cancellation behaviour.
- The disabled assembly has no authenticated cross-process notifier and deliberately reports notification unavailable.
- Hosted run 48126744008 passed 92 tests on each Python version 3.11, 3.12 and 3.13 (276 executions total).


## In-flight action reservation and one-use capability integration — 2026-12-08

- Added `guardian/runtime.py` with a bounded action lifecycle registry. An action reservation is visible to shutdown verification until the trusted adapter completes it.
- Added `guardian/capabilities.py` with short-lived opaque bearer grants. A grant is bound to the Executor principal/connection assertion, request ID, operation ID, canonical action digest, runtime/state epoch and expiry; it is consumed once.
- Capability consumption reserves the action in the runtime registry before the caller may begin the protected side effect. Replays, altered parameters, wrong connection identity, stale epoch, expired grants and capacity exhaustion are denied.
- The ledger uses the controller's `run_if_current` synchronization boundary so FREEZE/DISENGAGE cannot win between state validation and one-use grant consumption/reservation.
- The controller exposes issue, consume and completion methods. Completion is only accepted for the exact reservation identity/request/epoch; shutdown stays incomplete while reservations remain.
- The trusted IPC adapter and OS-backed identity proof are **not implemented**. `AuthenticatedExecutorConnection` is a data contract and is not self-authenticating. The canonical action digest is supplied by a future validated canonicalizer; this ledger does not validate paths/commands itself.
- Hosted run 48132271749 passed 134 tests per Python 3.11, 3.12 and 3.13 (402 executions) on Windows Server 2025. Authentication, IPC, process and OS evidence are fake/test adapters.


## One-use action capability and in-flight lifecycle — 2026-12-08

- Added `guardian/capabilities.py` as a bounded in-memory, one-use, epoch/runtime-bound Executor grant ledger. It stores only SHA-256 token hashes, uses short expiries, binds grants to the exact Executor connection, request ID, operation and canonical action digest, and rejects replay, mismatch, stale state and capacity exhaustion.
- Added `guardian/runtime.py` as a bounded Guardian-owned in-flight action registry. Consuming a grant reserves the action inside the same controller state-lock linearization boundary before the caller receives `CONSUMED`. A FREEZE/DISENGAGE therefore either wins first and rejects the action, or sees the reservation before shutdown verification.
- Added controller-owned request/consume/completion wrappers with audit events. Completion requires the trusted adapter to supply the exact Executor connection, request, original state epoch and original Guardian runtime ID. A stale runtime completion cannot clear a current reservation.
- A reservation remains in-flight until the trusted local Executor adapter reports that the operation has actually stopped. FREEZE does not erase it or pretend cancellation succeeded. DISENGAGED finalization remains blocked while any reservation is present.
- These are in-memory reference primitives only. The canonicalizer, authenticated Windows IPC/role identity, Executor dispatcher, OS-backed process evidence and action-specific cancellation contracts are not implemented. The controller does not execute the operation.
- Hosted Windows Server 2025 run [48132813311](https://github.com/thupra0/JARVIS/actions/runs/48132813311) passed 134 tests on Python 3.11, 3.12 and 3.13 (402 executions total).

## Two-phase FREEZE/resume peer-gate handoff — 2026-12-08

- Added `ResumeCoordinator` and `ResumeNotificationDecision` contracts alongside `FreezeCoordinator`.
- A resume request first ensures peer components acknowledged FREEZE. Guardian then verifies human authorization and commits RUNNING while the local action gate remains closed.
- Guardian notifies peers of the authenticated resume. Only after a current, non-stale acknowledgement and successful audit persistence does the local action gate open.
- A failed resume handoff leaves state RUNNING but action intake/capability issuance closed; `retry_resume_notification()` retries the same runtime/epoch. A concurrent FREEZE invalidates a delayed resume acknowledgement.
- The default disabled assembly contains an unavailable resume notifier and cannot become operational.
- The notifier contract is not an IPC implementation. A real authenticated peer channel remains blocked on owner-selected transport and Core/Executor role identity.


## Queue bound and stale-runtime completion fence — 2026-12-08

- Guardian metadata-only queue capacity is now hard-limited to 4,096 entries. Negative values, booleans and values above the limit are rejected before controller construction.
- In-flight completion requires the runtime ID returned with the consumed capability. The controller checks that this ID matches its current runtime, and the registry checks the reservation runtime as well as Executor connection, request, canonical digest and original epoch.
- Added regression coverage proving a completion tagged with an earlier Guardian runtime is rejected and the current reservation remains in-flight.
- Hosted Windows Server 2025 run [48133926962](https://github.com/thupra0/JARVIS/actions/runs/48133926962) passed 136 tests on each of Python 3.11, 3.12 and 3.13 (408 executions total).
