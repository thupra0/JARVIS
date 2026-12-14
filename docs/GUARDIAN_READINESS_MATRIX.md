## 2026-12-12 — Current implementation snapshot: AppContainer, authenticated IPC and split Guardian/Executor action lifecycle

- Latest code-validated snapshot: `a5b343f1f47136cf945b6e1d79c15774a709ffa20598d16c80afa2c9782ab6bf` on `chatgpt/guardian-production-hardening` (draft PR #11, base `chatgpt-work`); subsequent commits are documentation/continuity updates.
- Latest hosted Windows Actions run [49246407277](https://github.com/thupra0/JARVIS/actions/runs/49246407277) passed **14/14 jobs**: Python 3.11–3.14, three repetitions each, **724 full-suite tests per job**, plus the standard-user AppContainer/process-object/pipe probe and bounded credential scanner with synthetic current/history redaction tests.
- `guardian/windows_job.py` has a bounded AppContainer launch prototype: explicit process/thread DACLs, AppContainer security capabilities, creation-time Job Object assignment via `PROC_THREAD_ATTRIBUTE_JOB_LIST`, suspended initial thread, retained handles, profile-local TEMP paths, and token/job checks before resume.
- Hosted process-object probes denied each tested sensitive process/thread right to both a same-user standard-token attacker and a second same-package AppContainer attacker. `SeDebugPrivilege` is disabled for the relevant checks. This is a finite rights/access-check result, not proof against every same-user malware path, inherited/duplicated-handle theft, kernel/admin actors, or compromised Guardian code.
- Native pipe probe successfully connected an actual AppContainer worker to the AppContainer-specific local named-object path, exchanged HELLO/ack bytes, and verified the exact client PID plus process-creation FILETIME. Client/server token checks and per-session HMAC sequence/replay/tamper tests are green.
- `guardian/action_gateway.py` is now handler-free. It reconstructs canonical actions from Guardian policy, issues/consumes one-use connection/epoch/runtime-bound capabilities, serializes the STARTED transition, supports abort-before-start, and retains started work until completion is acknowledged.
- `executor/windows_client.py` and `executor/guardian_runtime.py` implement authorize -> STARTED acknowledgement -> local read-only handler -> one-time completion receipt. The handler is never called unless Guardian returns a valid authenticated STARTED response. Ambiguous start/completion responses are not retried and are reported as unresolved.
- The Executor completion receipt is an authenticated Executor attestation, **not independent evidence** that compromised Executor code or child processes have ceased all effects. Therefore the allowlist remains limited to READ_ONLY/IDEMPOTENT operations; both default operation registries remain empty.
- `guardian/windows_ipc_service.py` is a bounded service-host adapter which checks its own restricted virtual service SID and derives the expected Executor process identity from a retained supervisor handle. It is not yet installed/launched by SCM.
- Remaining blockers: real SCM service deployment and owner-approved maintenance/service DACL; protected production identity/key provisioning and rotation; actual Core/Executor application binaries and message loops; cross-process FREEZE/RESUME; complete consumed/started action recovery across crashes; independent operation-specific completion evidence; handle inheritance/duplication/theft red team; creator-death during `CreateProcessW`; local Windows 11 verification; and compatibility of AppContainer with required desktop automation.
- **Session boundary blocker:** hosted pipe tests run service and Executor in one Windows logon session. The real restricted service will normally run in Session 0 while Executor is interactive. Session-qualified AppContainer private namespace resolution across those sessions has not been proved. The AppContainer launch path now fails closed when its creator is in Session 0 and verifies the child remains in the creator's nonzero session before resume; this is not a cross-session launcher.
- **Standard-user evidence:** hosted run [48984011146](https://github.com/thupra0/JARVIS/actions/runs/48984011146) passed the dedicated integrated AppContainer/process-object/pipe probe under a temporary non-administrator local account. The job asserts that the probe token is not an administrator and exercises the standard-token and same-package process/thread access-denial paths. This is hosted Windows Server evidence, not owner Windows 11 acceptance.
- **Connection admission:** `GuardianExecutorPipeService` now rejects repeated session attempts with a nonblocking token bucket (five-token burst, one token refilled per second); failed authentication consumes a token, and limiter failure releases the service lock and fails closed. Deterministic token-bucket and service integration tests are included. Sustained/concurrent flood, endpoint squatting and service-responsiveness acceptance remain open.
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


## 2026-12-14 — Session 0 / interactive-session launch feasibility correction

- A regression test exposed that the prior resolver preserved the Session 0 caller's namespace path when `GetAppContainerNamedObjectPath` returned an existing `Sessions\\N` prefix. Fixed it to always rewrite the returned path to the expected Executor session. The test mocks an API result in Session 1 and requests Session 9. The server separately verifies `GetNamedPipeClientSessionId`. This is mocked/source-level evidence; hosted native runs have not demonstrated a real Session 0 service connecting to a different interactive session.
- The remaining gap is not merely the pipe path. `GuardianExecutorPipeService.for_managed_executor()` requires the exact worker process instance from a retained supervisor handle. A user-session bootstrap cannot replace this with a caller-supplied PID, image path, parent PID, role label, package SID or session ID.
- Direct Guardian launch is incompatible with the current F2 privilege model: `CreateProcessW` remains in Session 0; `WTSQueryUserToken` requires LocalSystem plus `SeTcbPrivilege`; `CreateProcessAsUser` requires additional privileges. No such privilege expansion is approved.
- F8 was decided under owner delegation on 2026-12-14: prototype only a Guardian-owned fixed-operation `CreateProcessAsUserW` path for provisioned AppContainer binaries using privileges already present. Do not grant `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege`, `SeAssignPrimaryTokenPrivilege` or `SeTcbPrivilege`; missing privileges/API preconditions mean fail closed. LocalSystem, `WTSQueryUserToken`, Task Scheduler, a privileged broker and a user-session bootstrap as an authority source are not permitted fallbacks.
- F8 closes policy selection only. The CreateProcessAsUserW + SECURITY_CAPABILITIES + Job Object combination, desktop/window-station ACLs, exact process-instance binding and real Windows 11 multi-session acceptance remain unimplemented/unproven.
- Twelve synthetic/static/session-zero rejection tests passed in hosted run [49186748208](https://github.com/thupra0/JARVIS/actions/runs/49186748208). The run passed 13/13 jobs, with 719 full-suite tests per Python matrix job and the standard-user AppContainer probe passing. This is Windows Server 2025 hosted evidence only. Local Windows 11 multi-session service acceptance remains unrun. Protected operations remain disabled.

## 2026-12-14 — Delegated decisions and new IPC teardown regression

- Policy decisions F3/F4/F5/F6/F8 and B1–B4 are now selected under the owner's explicit delegation; see DECISIONS.md §12. This closes policy-choice questions only. No implementation acceptance gate is closed by the decision record.
- GuardianExecutorChannel now prevents close while send/receive operations are active and closes only after the active-I/O reference count reaches zero. A concurrent send/receive/close regression was added to tests/test_guardian_windows_ipc.py.
- PR #11 is draft/open; code-validation run 49225223855 passed 13/13 hosted Windows jobs (12 Python matrix jobs plus the standard-user AppContainer job). This validates code commit 1d6ae32581ea340ca1212ef7bbfe7b9d733909635c666180a5e9734b3cde747d. Latest docs-only head run 49225582868 was pending at last check.
- Service installation, cross-session process binding, production key custody, authenticated anti-rollback storage, WebAuthn, process containment and local Windows 11 acceptance remain incomplete. Protected actions remain disabled.


## 2026-12-14 — Human authorization and durable-state design

- Added WebAuthn design contract in docs/GUARDIAN_WEBAUTHN_DESIGN.md. The Windows native API and user-verification option are researched; no credential enrollment, assertion verifier, trusted display or Guardian adapter exists.
- Added authenticated persistence design in docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md. ECDSA P-256/SHA-256 through CNG/KSP, a signed audit chain and protected HKLM monotonic anchor are selected; no CNG/registry adapter or authenticated SQLite schema exists.
- These documents close design ambiguity only. They do not change the NOT PRODUCTION-READY verdict.


## 2026-12-14 — FREEZE policy classification gate

- Guardian operation specs now include freeze_policy. Missing classification is OUTCOME_UNKNOWN and cannot be authorized.
- Current gateway accepts only CANCEL_BEFORE_SIDE_EFFECT. TERMINATE_AND_VERIFY and FINISH_TO_SAFE_POINT are denied until the exact process supervisor and terminal-evidence providers exist.
- Tests cover invalid, absent and unsupported classifications. This does not implement in-flight cancellation; all protected operation registries remain empty.


## 2026-12-14 — Latest hosted validation checkpoint

Run [49246407277](https://github.com/thupra0/JARVIS/actions/runs/49246407277) passed 14/14 hosted Windows jobs. The 12 Python matrix jobs each passed 724 full-suite tests; the standard-user AppContainer probe passed; and the bounded credential sweep plus isolated synthetic current/history detection and value-redaction tests passed. This does not close real Windows 11 service, cross-session, production key custody, human authorization, complete process containment or integrated same-user red-team gates.
