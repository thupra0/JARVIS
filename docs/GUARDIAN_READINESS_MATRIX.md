## 2026-12-31 — Native SCM shell prototype reconciliation

- Added `tools/windows_service_host/guardian_scm_host.c`, an isolated native SCM shell with `StartServiceCtrlDispatcherW`, `ServiceMain`, `RegisterServiceCtrlHandlerExW`, `HandlerEx`, and `SetServiceStatus` calls.
- The callback uses native interlocked latches and a worker event; no Python callback or Python lock is involved. Accepted STOP/SHUTDOWN returns NO_ERROR and reports STOP_PENDING; worker-wait failure remains STOP_PENDING rather than reporting STOPPED. Hosted safety-core run [53013965898](https://github.com/thupra0/JARVIS/actions/runs/53013965898) passed 12/12 Windows jobs on code commit `fd51a597`, including both native MSVC builds and the native callback self-test. The inspected job passed 37 native assertions and 971 full-suite tests.
- This is not the Guardian production host: it has no Guardian composition, persistence, authenticated IPC, process supervision, action registry or independent shutdown evidence. Its STOPPED status proves only that the probe's no-op worker exited.
- No service was installed or registered with the local SCM; no DACL, service account, machine configuration, elevation or protected operation was changed.
- Live SCM registration, service identity/DACL acceptance, Session 0 IPC, owner Windows 11 acceptance and independent review remain open. Guardian remains NOT PRODUCTION-READY.

---

## 2026-12-12 — Current implementation snapshot: AppContainer, authenticated IPC and split Guardian/Executor action lifecycle

- Latest branch head: `chatgpt-work` commit `c40a91ef183301edd5709bc06b0bc87a5b67006489e174e1f51d05111299b0bc`. The implementation baseline is `82932c445cc4b3c81a0dcfd1de431b38efb13f05dba0d0e69c952b3926f89dd`; later changes include a static-boundary test adjustment.
- Hosted Windows Actions run [48960057844](https://github.com/thupra0/JARVIS/actions/runs/48960057844) passed **12/12 jobs**: Python 3.11–3.14, three repetitions each. Each job passed the **662-test full suite**, focused Guardian/IPC/Executor lifecycle tests, Windows Job Object harnesses and native AppContainer probes.
- `guardian/windows_job.py` has a bounded AppContainer launch prototype: explicit process/thread DACLs, AppContainer security capabilities, creation-time Job Object assignment via `PROC_THREAD_ATTRIBUTE_JOB_LIST`, suspended initial thread, retained handles, profile-local TEMP paths, and token/job checks before resume.
- Hosted process-object probes denied each tested sensitive process/thread right to both a same-user standard-token attacker and a second same-package AppContainer attacker. `SeDebugPrivilege` is disabled for the relevant checks. This is a finite rights/access-check result, not proof against every same-user malware path, inherited/duplicated-handle theft, kernel/admin actors, or compromised Guardian code.
- Native pipe probe successfully connected an actual AppContainer worker to the AppContainer-specific local named-object path, exchanged HELLO/ack bytes, and verified the exact client PID plus process-creation FILETIME. Client/server token checks and per-session HMAC sequence/replay/tamper tests are green.
- `guardian/action_gateway.py` is now handler-free. It reconstructs canonical actions from Guardian policy, issues/consumes one-use connection/epoch/runtime-bound capabilities, serializes the STARTED transition, supports abort-before-start, and retains started work until completion is acknowledged.
- `executor/windows_client.py` and `executor/guardian_runtime.py` implement authorize -> STARTED acknowledgement -> local read-only handler -> one-time completion receipt. The handler is never called unless Guardian returns a valid authenticated STARTED response. Ambiguous start/completion responses are not retried and are reported as unresolved.
- The Executor completion receipt is an authenticated Executor attestation, **not independent evidence** that compromised Executor code or child processes have ceased all effects. Therefore the allowlist remains limited to READ_ONLY/IDEMPOTENT operations; both default operation registries remain empty.
- `guardian/windows_ipc_service.py` is a bounded service-host adapter which checks its own restricted virtual service SID and derives the expected Executor process identity from a retained supervisor handle. It is not yet installed/launched by SCM.
- Remaining blockers: real SCM service deployment and owner-approved maintenance/service DACL; protected production identity/key provisioning and rotation; actual Core/Executor application binaries and message loops; cross-process FREEZE/RESUME; complete consumed/started action recovery across crashes; independent operation-specific completion evidence; handle inheritance/duplication/theft red team; creator-death during `CreateProcessW`; local Windows 11 verification; and compatibility of AppContainer with required desktop automation.
- **Session boundary blocker:** hosted pipe tests run service and Executor in one Windows logon session. The real restricted service will normally run in Session 0 while Executor is interactive. Session-qualified AppContainer private namespace resolution across those sessions has not been proved.
- The primary Guardian acceptance items remain **OPEN**: validate rules against real running production components, and prove no unauthorized action can bypass Guardian with zero side effects. Green hosted CI does not close either item.
- Operational verdict: **NOT READY** for desktop automation or ERP access. No production service or mutating operation is enabled.

---


## 2026-12-12 — IPC preflight and same-user connection test update

This update supersedes earlier statements that the named-pipe implementation had no cross-session-aware path or no same-user connection test. It does **not** close production readiness.

### New implementation evidence

- The Guardian service adapter now requires an expected Executor session ID derived from the supervisor's retained process handle.
- AppContainer pipe namespace construction is rebound to the target Executor session instead of assuming the Guardian process's current session.
- The server obtains the actual connected pipe client's session ID and checks it against the expected Executor session.
- Before waiting for HELLO, Guardian obtains the client PID from the connected pipe handle, opens a query-limited process handle, inspects the process token and creation FILETIME, checks the pipe-reported session, and rechecks the pipe PID. It then reads HELLO and performs message-bound token impersonation as a second check.
- A native same-user full-trust process can open the pipe path because the DACL includes the user's SID. The server rejects it as non-AppContainer (TOKEN_SID_MISSING) **before HELLO and before issuing the HMAC session bootstrap**. This is not a pipe-open ACL boundary; repeated connection flood and availability/rate-limit behaviour remain open.
- The legitimate disposable AppContainer worker still connects, sends HELLO, and matches the expected PID, process creation FILETIME and session.
- A FREEZE racing the consumed-capability/STARTED boundary now has an end-to-end regression test proving Guardian denies the start and the synthetic Executor handler is not called.

### Hosted verification

GitHub Actions run [48964478504](https://github.com/thupra0/JARVIS/actions/runs/48964478504) completed **12/12 jobs successfully** across Python 3.11, 3.12, 3.13 and 3.14, three repetitions per version. Each job passed the **688-test full suite**, plus focused Windows identity, named-pipe, authenticated IPC, Guardian/Executor lifecycle, Job Object and AppContainer probes.

This is hosted Windows Server 2025 evidence for the tested prototype paths. It is not owner-laptop Windows 11 acceptance and does not prove a real Session 0 Guardian service can create, reach and authenticate an interactive-session Executor.

### Still open

- Install and run the actual Guardian Windows service under the restricted virtual service identity.
- Prove Session 0 service-to-interactive-session AppContainer pipe creation and client binding on the owner's Windows 11 laptop.
- Verify service-object DACLs, SCM configuration restrictions, maintenance principal and update/uninstall procedures.
- Provision production service/role identities and protected key material; the current HMAC key is ephemeral per connection.
- Add bounded connection-flood/rate-limit and service availability tests; the user-SID ACE permits same-user full-trust connection attempts.
- Implement authenticated cross-process FREEZE/RESUME and complete disconnect/restart recovery.
- Complete authenticated/anti-rollback storage, process creator-death and descendant accounting, handle theft/inheritance review, independent red-team review and local Windows acceptance.
- Keep both default operation registries empty and all real desktop/ERP actions disabled.

**Readiness remains NOT PRODUCTION-READY.** The current evidence validates a prototype path, not a complete production Guardian-to-Core/Executor trust boundary or the required zero-side-effect acceptance proof.



### Repeat verification of the same-user pre-HELLO rejection

A follow-up hosted Windows run [48964626110](https://github.com/thupra0/JARVIS/actions/runs/48964626110) completed **12/12 jobs successfully** with 688 full-suite tests per job. It re-ran the native same-user full-trust pipe-open attempt, pre-HELLO process-token rejection, legitimate AppContainer pipe connection and process-object DACL probes. The production Session 0 service boundary and owner-laptop acceptance remain open.


### Repeated same-user connection attempts

Hosted run [48964900906](https://github.com/thupra0/JARVIS/actions/runs/48964900906) repeated the same-user full-trust pipe-open probe three times sequentially. All three connections were rejected before HELLO/session establishment; the legitimate AppContainer client then connected successfully. This does not constitute a sustained/concurrent flood test or a rate-limit/availability proof. Those remain open.


## 2026-12-19 — Master recovery verifier coverage and production-gap reconciliation

- Latest cleaned source/test commit: `652ec39618d07cfe81e2d5e0e19c4af2ee6bc9b48b09816b76e692506f9f8855` on `chatgpt-work`.
- Confirmed existing `tests/test_recovery_password.py` (12 direct tests) and `tests/test_disengaged_recovery.py` (12 controller-recovery tests) already cover these paths. A temporary duplicate test module was removed; no duplicate is retained.
- Hosted Windows Actions run [50515330254](https://github.com/thupra0/JARVIS/actions/runs/50515330254) completed successfully on the cleaned tree: **12/12 jobs**, Python 3.11–3.14, three repetitions each, **688 full-suite tests per job**. Focused Guardian/IPC/Executor lifecycle tests, compileall, Job Object harnesses, AppContainer identity/process-object probes, native named-pipe peer probe and AppContainer launch probe all passed.
- Static production-gap review: `docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md`.
- No new recovery tests are retained in this checkpoint; the existing direct coverage was verified and the duplicate was removed. This does not implement a protected credential store, durable cross-process attempt guard, production human-authentication UI, installed Guardian service, production key custody, Session 0 IPC, cross-process FREEZE/RESUME, authenticated anti-rollback storage, or integrated process containment.
- **Readiness remains NOT PRODUCTION-READY.** No local Windows 11 acceptance or independent integrated red-team review was performed in this checkpoint. The default operation registries remain empty and protected actions remain disabled.


## 2026-12-20 — RT-62 DISENGAGED recovery registry guard

- Added pre-evidence and pre-commit checks of the live Guardian action registry to the DISENGAGED → FROZEN master recovery path. Live in-flight entries or registry errors block recovery even if unresolved-action markers appear empty.
- Added three regression cases. Exact code/test commit `4dcba94ec3baddba498ec49525ba016f6933f12c47b029d0e63e57070a8f8840` passed hosted Windows safety-core run [50611157485](https://github.com/thupra0/JARVIS/actions/runs/50611157485): 12/12 jobs, 877 full-suite tests per job. Full-history secret scan [50611157544](https://github.com/thupra0/JARVIS/actions/runs/50611157544) passed.
- This is a reference controller hardening only. Production credential custody, durable attempt limiting, trusted recovery evidence, anti-rollback and owner Windows 11 acceptance remain open. Guardian remains NOT PRODUCTION-READY.


## 2026-12-20 — RT-64 bounded multiplexer worker drain

- Multiplexer exposes bounded reader/worker join; Guardian service host refuses all further accepts on the service instance if the previous session cannot drain within five seconds.
- Hosted Windows safety-core run [50613696605](https://github.com/thupra0/JARVIS/actions/runs/50613696605) passed 12/12 jobs, 884 full-suite tests per job; full-history secret scan [50613696730](https://github.com/thupra0/JARVIS/actions/runs/50613696730) passed.
- Native service lifecycle, a genuinely uncooperative handler, process-level fail-stop and owner Windows 11 acceptance remain open. Guardian remains NOT PRODUCTION-READY.


## 2026-12-20 — RT-65 revocation-first cleanup

- The old Executor connection is revoked before multiplexer teardown; cleanup failures latch fatal service shutdown and new-session setup requires confirmed FROZEN transition.
- Hosted Windows run [50614415251](https://github.com/thupra0/JARVIS/actions/runs/50614415251) passed 12/12 jobs with 887 full-suite tests per job; full-history scan [50614415240](https://github.com/thupra0/JARVIS/actions/runs/50614415240) passed.
- Native SCM/Windows 11 acceptance remains open.

## 2026-12-20 — RT-66 partial thread-start cleanup

- Multiplexer constructor now closes and joins partially started threads if a later thread start fails. Hosted Windows run [50614581141](https://github.com/thupra0/JARVIS/actions/runs/50614581141) passed 12/12 jobs, 888 full-suite tests per job; full-history scan [50614581070](https://github.com/thupra0/JARVIS/actions/runs/50614581070) passed.


## 2026-12-20 — RT-67 post-sync state revalidation

- Service now verifies the authoritative state, epoch and runtime ID again after initial peer synchronization; stale or changed state aborts session setup.
- Regression added for a freeze coordinator reporting success without a corresponding FROZEN state. Hosted Windows run [50614930437](https://github.com/thupra0/JARVIS/actions/runs/50614930437) passed 12/12 jobs, 889 full-suite tests per job; full-history scan [50614930428](https://github.com/thupra0/JARVIS/actions/runs/50614930428) passed.


## 2026-12-31 — Latest source and hosted evidence reconciliation

- Audited source/test HEAD: `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f` on `work`.
- Safety-core run [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765): **12/12 jobs passed**, Python 3.11–3.14 × 3, **940 full-suite tests per job**. Compileall, focused IPC/Guardian/Executor tests, Windows Job Object harnesses, AppContainer identity/process-object probes and native AppContainer pipe peer probe steps passed.
- Full-history secret scan [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722) passed.
- The fake SCM lifecycle/status model and its regression tests now exist. It requires a current durable closed Guardian state and a fake cleanup-success input before SCM STOPPED. It does not call native SCM APIs, install a service, or prove real process cleanup.
- The latest model review fixed a false STOPPED report after persistence failure, prevented a prior FREEZE from satisfying a later STOP, and covered STOP while already DISENGAGED.
- **Still NOT PRODUCTION-READY:** no installed or production Guardian SCM service (the isolated native shell prototype is not integrated); no production key custody/anti-rollback; no production human-control endpoint or trusted credential UI; no complete durable action reconciliation; no installed Session 0 ↔ interactive-session acceptance; no supervisor integration/creator-death proof; no independent human review or owner Windows 11 acceptance.
