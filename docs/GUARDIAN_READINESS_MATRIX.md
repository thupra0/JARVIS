## 2026-12-12 — Hosted verification passed: IPC lifecycle and target-session binding

Static review of the current development base found two prototype defects and adds regressions for both:

- `guardian/windows_identity.py` now rebinds a `GetAppContainerNamedObjectPath` result to the target Executor session even if the returned path already contains the Guardian's current session prefix. This closes a path-construction omission in code; it does not establish real service-to-interactive-session reachability.
- `guardian/windows_ipc.py` now prevents `GuardianExecutorChannel.close()` from releasing its shared native handle while simultaneous read/write helpers still own overlapped state. A mocked deterministic regression exercises close during full-duplex I/O.
- `tools/Scan-JARVIS-Secrets.ps1 -ScanReachableHistory` found no matches for six selected common credential formats in tracked text files or reachable Git history. It does not replace a maintained scanner or manual review. No Python dependency manifest or third-party runtime package was found; workflow Actions are SHA-pinned.

Hosted Windows CI [48984620327](https://github.com/thupra0/JARVIS/actions/runs/48984620327) passed 12/12 jobs across Python 3.11–3.14 (three repetitions each), including 689 full-suite tests per job and both new regressions. No Python runtime is accessible in the checkout. Keep real Session 0 integration and native cancellation/handle-lifetime validation open; all production blockers and the **NOT READY** verdict below remain.

## 2026-12-12 — Previously verified implementation snapshot: AppContainer, authenticated IPC and split Guardian/Executor action lifecycle

The snapshots and run links in this historical section describe earlier evidence. GitHub currently reports `chatgpt-work` at `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`; run 48964900906 belongs to prior commit `56f740a...` and is not verification of the live branch tip.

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
