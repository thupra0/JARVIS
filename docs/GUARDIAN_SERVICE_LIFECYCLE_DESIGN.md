# Guardian Windows Service Lifecycle Design

**Status:** Engineering design draft; not an owner-approved production implementation  
**Repository snapshot reviewed:** `thupra0/JARVIS`, first drafted against commit `6ef48946b16e0b650bc4bb5a7cc5bf070b7fb90aaa3a51463ff14c686438644f` (branch then named `chatgpt-work`). Claude's review changes of 2026-12-31 were checked against commit `b700398` (branch since renamed `work`).
**Scope:** SCM hosting and lifecycle only. No installer, service registration, service/process DACL changes, elevation, production secret provisioning, or protected-action enablement is implemented here.

## 1. Purpose and non-goals

The repository contains a bounded Guardian named-pipe host in `guardian/windows_ipc_service.py`. Its constructor verifies that the current process has the configured restricted Guardian service identity, and its accept loop supports bounded, stop-aware sessions. It does not register a Windows service, provide an SCM `ServiceMain` entry point, report SCM status, or define the elevated maintenance boundary.

This document proposes the lifecycle contract needed to host that adapter as the owner-approved `NT SERVICE\JARVISGuardian` service.

This is not approval to:
- install or start a service on the owner's machine;
- elevate, modify service configuration, or change service/process/file DACLs;
- provision production keys or select an anti-rollback implementation;
- create an interactive broker or a three-service topology;
- enable Executor operations, desktop automation, or ERP access.

The SCM service's `SERVICE_RUNNING` state must never be interpreted as Guardian's internal `RUNNING` state. The former means the service process is available to the SCM; the latter requires Guardian's own verified recovery/authentication and peer-readiness conditions.

## 2. Controlling decisions and constraints

The design must preserve:

1. Guardian runs as `NT SERVICE\JARVISGuardian` with `SERVICE_SID_TYPE_RESTRICTED`; it must not run as LocalSystem or a broad administrator token during normal operation.
2. One-time administrator approval may be used for initial installation/configuration only.
3. Updates and uninstall are owner-authorized maintenance operations. Elevated work belongs in a separate, narrowly scoped maintenance process with an audit trail; uninstall requires explicit owner approval.
4. The approved threat model includes malicious software running as the same standard Windows user. Local-administrator compromise, kernel compromise, and arbitrary code execution inside Guardian remain explicit exclusions.
5. Guardian starts after crash/reboot in FROZEN or recovery-only/action-disabled mode. No SCM start or restart may automatically authorize automation.
6. Windows named pipes are the selected IPC transport, but actual Session 0-to-interactive-session operation and installed-service endpoint ownership remain unaccepted.
7. Guardian fails closed on missing/corrupt/ambiguous state, unavailable key custody, invalid anti-rollback evidence, identity mismatch, or unverified process termination.
8. The default Guardian/Executor operation registries remain empty until all production acceptance gates pass.

Controlling records: `DECISIONS.md` §11–§13; `OWNER_REVIEW.md` §F1–§F7; `PROJECT_RULES.md`.

## 3. Proposed process entry and startup sequence

### 3.1 SCM-only production entry

- The production executable's main thread calls `StartServiceCtrlDispatcherW` with the configured service table.
- A production service process must not silently fall back to an interactive/console Guardian if dispatcher connection fails. A separate explicit developer/test entry point may exist, but it must not instantiate production authorization or listen on the production pipe name.
- The service's `ServiceMain` immediately registers `RegisterServiceCtrlHandlerExW` before reporting status.
- The service reports `SERVICE_START_PENDING` with controls disabled while it initializes. Checkpoints and wait hints advance only when real startup work progresses.
- The handler is registered before any control is advertised to SCM.
- No network, AI provider, Core, or Executor response is allowed to decide Guardian's startup trust state.

### 3.2 Ordered startup gates

The intended startup order is:

1. **Establish service identity.** Verify the actual process token contains the expected restricted service SID and required token restrictions. A configured SID string alone is not evidence.
2. **Establish single-instance ownership.** Ensure only the SCM-owned service instance can own the production Guardian endpoint and authoritative state writer. A manually launched second process must fail closed.
3. **Load protected configuration.** Read only from an installation/configuration location not writable by the standard interactive user. Reject unknown schema, unsafe paths, unexpected reparse points, and untrusted configuration.
4. **Open authoritative state.** Verify the SQLite state and audit MACs using a service-scoped key provider and verify the external anti-rollback checkpoint. These providers are not yet production implementations. If either is unavailable or mismatched, Guardian remains unavailable/action-disabled.
5. **Recover conservatively.** Ordinary RUNNING/FROZEN prior state must not restore an open action gate. Persisted DISENGAGING remains recovery-only. DISENGAGED remains terminal for that runtime. Recovery to a new FROZEN runtime requires the separate, complete recovery evidence and human authorization path.
6. **Initialize supervision.** Construct the approved worker supervisor with launch admission closed. Do not launch an Executor until the launcher (§3.3), process-object permissions, containment and session boundary have passed their separate gates.
7. **Initialize IPC per Executor, only when its trust prerequisites exist.** The pipe service binds the exact Executor PID and creation time (`GuardianExecutorPipeService.for_managed_executor`) and the pipe path depends on the Executor's session. The order is therefore: launch in the owner's session, supervisor identity and containment check, pipe creation, authenticated handshake. A restarted Executor or a new user session needs a new binding. The production endpoint must not be created using test keys, caller-supplied role claims, an unverified Executor PID, or a same-user shared secret. A fresh peer session starts not-ready and must synchronize FROZEN/terminal state before action admission.
8. **Report SCM `SERVICE_RUNNING`.** This reports only that the service's control loop is operational. Guardian's internal action gate remains closed until a distinct, Guardian-verified human authorization and current peer-readiness handshake succeeds. `SERVICE_RUNNING` must not wait for a user to sign in or for an Executor to exist.

If a startup gate fails, do not open the action gate. The service may remain alive in a clearly reported unavailable/recovery-only state if its control loop is healthy; otherwise it must report a failed start/stop with a nonzero service-specific error. The exact SCM status mapping is an implementation decision and must not blur the internal Guardian state.

### 3.3 Executor launch (open design gate)

The reference `WindowsJobSupervisor` launches with `CreateProcessW`, which creates the child in the caller's session. Run inside the service, it would start the Executor in Session 0, where it cannot automate the owner's desktop. The usual way into an interactive session (`WTSQueryUserToken`) requires LocalSystem with `SE_TCB_NAME`, which decision §11 rules out for Guardian.

Before production, select and review who launches the Executor in the owner's session, how Guardian verifies and contains a process it may not have created (all processes in one job must share a session), and whether the shutdown contract's forced termination still applies. A launcher in the user session is untrusted and narrowly typed. No option is selected here.

### 3.4 Human control channel (open design gate)

Today the service calls `freeze()` only from its own Executor session handling. Nothing outside the controller calls `resume()`, `request_disengage()`, `recover_disengaged()` or `recover_interrupted_shutdown()`, and Session 0 has no user interface. A service built from this document alone could not be frozen on demand, resumed or recovered by the owner.

Required before any installation:

- An authenticated local channel, separate from the Executor channel, for FREEZE, RESUME, DISENGAGE, both recovery operations and action reconciliation.
- Any interactive helper is untrusted. Guardian verifies the authentication assertion itself and binds it to runtime and epoch.
- FREEZE is one step and does not depend on Windows Hello. RESUME and DISENGAGE keep the selected authentication requirements.
- The threat model must cover a same-user process that floods the channel or captures the master recovery password typed into the helper.

SCM controls are not a substitute for this channel.

### 3.5 Start type, restart and DISENGAGED (delegated defaults selected 2026-12-31)

The owner delegated lifecycle design choices in the 2026-12-31 autonomy instruction. The selected defaults are recorded in `DECISIONS.md` §14:

- **Manual (demand) start.** A human explicitly starts Guardian after boot or a normal DISENGAGED stop. This prevents unattended creation of a new JARVIS runtime. No SCM configuration has been changed.
- **Unexpected failure:** bounded SCM recovery restarts after 5, 30 and 120 seconds, then no further restart until the 24-hour failure counter reset. Each process restart loads persisted state and starts FROZEN/recovery-only or remains unavailable. Restart never authorizes RUNNING.
- **Normal DISENGAGED:** report `SERVICE_STOPPED` with success; SCM failure actions do not restart it. A later manual start still sees the terminal persisted state and requires the separately designed authenticated new-runtime/recovery path.
- **No automatic recovery from DISENGAGED or interrupted DISENGAGING.** The former remains terminal; the latter remains recovery-only until evidence and human authorization permit a new FROZEN runtime.
- The service object's DACL must permit only the approved owner/maintenance principal to start or control the service. The exact installer and maintenance security design remain open; no ACL is inferred or modified by this decision.
## 4. SCM control handling

The SCM callback must be short and non-blocking. It must not perform SQLite work, wait for a pipe, terminate a Job Object, join worker threads, or run a human-authentication flow.

### SERVICE_CONTROL_STOP

On receipt:

1. The native HandlerEx must close the action-admission gate using a lock-free atomic signal (for example, an interlocked latch) and wake the coordinator with a nonblocking event signal. It must not call the Python `GuardianController.signal_emergency_freeze()` method directly: that reference method uses a Python lock, as does the bridge bookkeeping, and is not proven safe for a native callback. The exact native atomic-to-admission-gate integration remains unimplemented. `freeze()` must not be called in the handler: it takes the controller state lock and writes to storage. The service shutdown coordinator must invoke the normal `freeze()` path on its worker thread to persist FROZEN and notify peers.
2. For an accepted STOP or SHUTDOWN, report `SERVICE_STOP_PENDING` through `SetServiceStatus` before returning from the handler. Keep this status call short; do not perform persistence, peer notification, process cleanup or joins in the callback. Microsoft requires a service to report a state change caused by a control request, and specifically describes reporting STOP_PENDING before the handler returns.
3. Set a one-way process-lifetime service-stop latch before returning. The current Guardian controller must reject subsequent RESUME attempts and keep the action gate closed even after durable FREEZE completes; do not rely only on the transient emergency-FREEZE latch, which normal FREEZE/RESUME semantics may clear. A new process after a manual service start begins from persisted FROZEN/recovery-only state.
4. The shutdown coordinator, on its own thread, invokes Guardian's FREEZE path before waiting for any peer. It must not call the normal DISENGAGE transition, forge the typed phrase, or fabricate a Windows Hello assertion. The exact interaction between a service stop and the existing FREEZE notification coordinator must be tested.
5. Revoke unused grants and stop new/queued Executor work. Already-STARTED work remains in-flight/outcome-unknown until trusted operation-specific evidence resolves it (see "Reconciliation of unresolved actions"). The Executor must also signal cancellation to in-flight dispatches when it loses the Guardian connection; the reference runtime does this cooperatively since `6e29841`, and native acceptance remains open.
6. **Open design gate:** the exact policy for stopping Core/Executor and Guardian-owned workers in response to SCM STOP is not yet selected or production-wired. The 15-second cooperative drain and five-second terminal-evidence window were selected for the Guardian DISENGAGE shutdown contract; do not silently assume they fully specify SCM maintenance-stop, OS-shutdown, or forced-service-termination behavior.
7. Do not close or release an authoritative Job Object handle while required descendants remain unverified. The reference `WindowsJobSupervisor` may be wired only after production ownership, creator-death, handle-inheritance/theft, alternate process-creation routes, and evidence semantics are accepted.
8. If termination/resource release cannot be verified, never record DISENGAGED and never report a clean Guardian shutdown. The SCM service may ultimately be stopped by an authorized maintenance/OS action, but any unresolved action or worker state must remain durably represented for startup recovery. The current state model's interrupted-DISENGAGING recovery path applies only to a genuine DISENGAGING record; an additional service-stop interruption marker or equivalent reconciliation contract must be designed before claiming complete stop/restart recovery.
9. Release IPC, process, database and other owned resources only after their respective users have stopped. Report `SERVICE_STOPPED` once, from the final service thread, only after the service process has completed its own cleanup and no required FREEZE/peer-gate notification remains pending. A stopped SCM process is not proof that all workers or side effects stopped. Use a nonzero exit code when cleanup or required evidence failed.

An SCM STOP is an operating-system service-control request, not the user's typed DISENGAGE confirmation. It must not be used as a shortcut to authorize a normal DISENGAGE transition or to claim successful DISENGAGED completion. The current controller's one-way service-stop latch prevents RESUME for the remainder of that process; a new process after manual start converts a persisted RUNNING/FROZEN record to FROZEN on restart and retains durable unresolved action-start records, but the repository does not yet define a dedicated SCM-stop interruption record or prove that every supervised worker is reconciled after a service process exits. This is a production blocker, not a detail to infer from SCM status.

### SERVICE_CONTROL_INTERROGATE

Return the current SCM status without changing Guardian state.

### SERVICE_CONTROL_SHUTDOWN

If accepted, the short handler sets the emergency signal and reports `SERVICE_STOP_PENDING` before returning. The worker persists FROZEN, revokes grants and coordinates exit. Do not run the 15-second cooperative drain here: Microsoft documents about 20 seconds by default for service cleanup at shutdown, which the 15-second drain plus 5-second evidence window would use in full. Do not assume there is time to prove worker termination or external resource release. Startup after interruption remains FROZEN/recovery-only.

### SERVICE_CONTROL_PRESHUTDOWN

Do not advertise `SERVICE_ACCEPT_PRESHUTDOWN` in the first implementation by default. Microsoft documents that this notification blocks system shutdown until the service stops or its configured timeout expires. Enable it only after a separate owner decision sets and tests the machine-shutdown delay budget. Do not attempt to extend the timeout dynamically.

### Controls not accepted

Do not map SCM PAUSE/CONTINUE to Guardian FREEZE/RESUME. Guardian FREEZE/RESUME have separate protocol and human-authorization semantics. SCM user-defined controls must not provide an alternate path to open the action gate.

### Power and session events

Accept `SERVICE_ACCEPT_POWEREVENT` and `SERVICE_ACCEPT_SESSIONCHANGE`. Signal FREEZE on suspend/hibernate, session lock, logoff or session disconnect; reassert FREEZE on resume. Unlock, logon or reconnect never automatically resumes automation. The native handler only sets a lock-free emergency signal and wakes the coordinator; it does not acquire Python/application locks. Persistence and peer notification run on the worker thread. The current Python prototype uses locks and is not a native HandlerEx implementation. These are selected design defaults, not tested native event subscriptions.

With Fast Startup, which Windows enables by default, shutting down logs off users but saves Session 0 to disk. A later power-on may therefore restore the same Guardian process instead of starting a new one, so "FROZEN after restart" cannot rest on process start alone. A new Executor session already forces FREEZE, but the design must not rely only on that.

### Reconciliation of unresolved actions (production prerequisite)

An action with a durable start record and no completion blocks `resume()`, `recover_disengaged()` and `recover_interrupted_shutdown()`. No code path was found that can clear it after a restart, because the in-memory reservation is gone. One stop or crash during an action can therefore block RESUME permanently.

Design a Guardian-owned reconciliation step that requires human authorization, records the observed or still-unknown outcome in the audit log, never retries the action and never deletes history.

## 5. SCM status reporting

- Register the control handler before the first status report.
- During lengthy startup, report `SERVICE_START_PENDING`; set a realistic wait hint and increment checkpoints only when the startup thread makes actual progress.
- Keep controls disabled for the whole of `SERVICE_START_PENDING`, so SCM does not deliver STOP during startup. Startup must therefore be bounded; if a gate fails or times out, report `SERVICE_STOPPED` with a service-specific error.
- After an accepted STOP/SHUTDOWN control, the short HandlerEx callback reports `SERVICE_STOP_PENDING` through `SetServiceStatus` before returning. The shutdown coordinator worker performs durable FREEZE, peer notification and cleanup; it must not report STOPPED until cleanup is verified.
- Do not use a separate heartbeat thread to conceal a hung initialization or shutdown worker.
- Report `SERVICE_STOPPED` exactly once after cleanup. Do no further service work after that report.
- A service can be SCM-running while Guardian is FROZEN or unavailable. Diagnostics must expose both states separately and must never label this as automation-ready.

## 6. Security boundary and maintenance separation

### Service configuration and executable

The future installer must establish and verify, rather than assume:

- The service account is exactly the approved virtual service account and its service SID type is restricted.
- The service object DACL does not grant an untrusted standard-user principal `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER`, `DELETE`, or unauthorized `SERVICE_STOP` / `SERVICE_START` rights.
- The installed executable, Python runtime (if retained), imported modules, configuration, working directory, and parent directories cannot be replaced or modified by the interactive standard user.
- The service image path is absolute, unambiguous, and not subject to unquoted-path or user-controlled argument substitution.
- Service-only state, audit, key and IPC resources have explicit least-privilege ACLs. The interactive user must not be able to replace the authoritative database, key provider, anchor provider, service binary, or endpoint configuration.
- Set an explicit required-privilege list (`SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`); do not keep the account's default privileges.
- The restricted SID type gives a write-restricted token. List every location Guardian writes (state, audit, logs, pipe) and grant the service SID write access to those only.
- Child processes receive no unnecessary inherited handles. The authoritative Job Object handle is not inherited or duplicated into Core/Executor.
- Service configuration and installed files are re-verified during startup or maintenance; a failed integrity check leaves Guardian unavailable.

A service SID is not a complete service security design. The service object DACL, process token, executable ACLs, data ACLs, pipe ACLs, process-object DACLs and maintenance path are separate controls and require separate acceptance evidence.

### Maintenance process

- The normal Guardian service never self-elevates and never runs with an administrator token.
- A separate maintenance executable is invoked only by an explicit owner-authorized installation/update/uninstall workflow.
- The maintenance executable accepts a narrow, typed operation set. It is not a generic command runner and does not accept arbitrary paths, scripts, service names, SDDL, or command-line fragments from Core/Executor.
- It verifies package provenance/integrity, stages updates in a protected location, applies a defined rollback procedure, and records a redacted audit trail.
- It cannot silently change the Guardian service identity, service DACL, pipe DACL, service binary, key ACLs or anti-rollback policy.
- Uninstall requires a separate explicit owner confirmation and preserves or securely retires security records according to an approved retention policy.
- The installer/update/uninstall design, signer/update trust and rollback semantics are still open. Do not implement an elevated maintenance path until separately reviewed.

## 7. Failure and restart semantics

| Failure | Required behavior |
|---|---|
| Wrong service SID/token restrictions | Do not create the production pipe or open the action gate; fail startup. |
| Second/manual production instance | Reject; do not create a second endpoint or open another state writer. |
| Missing/corrupt state or invalid MAC | Action-disabled; preserve evidence; require recovery. |
| Key provider unavailable or key invalid | Action-disabled; never generate an unreviewed replacement key automatically. |
| Anti-rollback anchor unavailable, behind, ahead, or mismatched | Action-disabled; do not reset/reinitialize the anchor automatically. |
| Executor identity/provisioning unavailable | Keep peer not-ready; no action authorization. |
| IPC setup, endpoint ownership, or handshake fails | Revoke session authority, keep gate closed, and retry only under bounded service policy. |
| Worker shutdown times out or Job Object evidence fails | Remain unresolved/DISENGAGING; do not claim DISENGAGED. |
| Startup hangs, fails, or is interrupted | Bounded startup; report `SERVICE_STOPPED` with a service-specific error. Never continue into an open action gate. A killed process or machine shutdown is handled as a crash on the next start. |
| Service process crashes or is killed | On next start, ordinary persisted RUNNING/FROZEN state is converted to FROZEN with startup recovery required; durable unresolved action-start records remain visible. Persisted DISENGAGING uses the dedicated interrupted-shutdown recovery path. A service-stop-specific worker reconciliation marker/contract is still required before production deployment. |
| Update interrupted | Start unavailable/recovery-only if integrity or version state is ambiguous; never fall back to an older trusted state without an external anchor. |

SCM automatic restart/recovery settings may restart the service process, but must never authorize Guardian RUNNING. A restart is not a recovery authorization.

## 8. Required acceptance tests before production service installation

All tests below require a separately approved owner Windows 11 test stage. Hosted CI and mocked SCM callbacks are supplemental only.

### Entry and identity
- Production executable connects to SCM dispatcher and rejects interactive fallback.
- ServiceMain registers its handler before status reporting.
- Actual service process token has the expected restricted service SID and least-privilege token.
- A same-user standard-token process cannot change service configuration, replace files/configuration, write state/key material, or impersonate the service.
- A second service instance cannot own the state or endpoint.

### Startup and recovery
- Clean first install starts with the action gate closed.
- Prior RUNNING/FROZEN starts FROZEN; DISENGAGING starts recovery-only; DISENGAGED remains terminal.
- Missing/corrupt database, invalid MAC, missing key, anchor mismatch and backup rollback all fail closed.
- A failed or hung startup phase ends in `SERVICE_STOPPED` with the action gate never opened.
- SCM reports accurate start-pending progress and does not hide a hung initializer.

### Stop and process lifecycle
- STOP callback returns promptly and does not block on I/O or worker cleanup.
- FREEZE/STOP races close the action gate before any later authorization.
- Queued and unstarted actions are cancelled; STARTED actions remain unresolved until trusted evidence is available.
- Graceful drain, bounded contained-worker termination, process handles, Job Object active-process count and resource-release evidence are reconciled.
- A stuck handler, lost peer, failed storage write, Job Object query failure, worker-drain timeout and native cancellation failure never produce a false DISENGAGED status.
- SERVICE_STOPPED is reported once, after cleanup; service-specific failure codes are retained.
- Machine shutdown interruption and forced service termination recover into FROZEN/recovery-only.
- Sleep, lock, logoff, and shutdown with Fast Startup each leave the action gate closed afterwards.
- Loss of the Guardian process cancels in-flight Executor work.
- The owner can FREEZE, RESUME, DISENGAGE, recover and reconcile through the human control channel.
- A stop during a STARTED action can be reconciled without retrying it.
- The Executor starts in the owner's session, not Session 0.

### Session 0 and availability
- Actual Session 0 Guardian service creates and owns the endpoint.
- The intended interactive-session AppContainer Executor connects through the approved named-pipe boundary.
- Logon-SID scoping, endpoint squatting, process churn, slow clients, concurrent opens, flood resistance and emergency FREEZE responsiveness are tested.
- Handle inheritance/duplication, creator-death, breakaway and alternate process-creation paths are tested or explicitly remain release blockers.

### Maintenance and release
- Standard user cannot invoke privileged maintenance operations.
- Each permitted maintenance operation has explicit owner consent, narrow input validation and auditable outcome.
- Interrupted update/rollback cannot restore an older accepted security state.
- Service-object, executable, data, key, pipe and process DACLs are inspected on the target machine.
- Independent human security review and owner acceptance are complete before protected operations are considered.

## 9. Implementation sequence

1. **Design review:** the owner-delegated start/restart and power/session defaults are recorded in `DECISIONS.md` §14. Remaining review gates include SCM STOP versus human DISENGAGE semantics, service status mapping, the Executor launcher (§3.3), the trusted human control/display/input path (§3.4), durable action reconciliation and independent security review.
2. **Non-privileged harness:** implement a fake SCM/status/control adapter and deterministic lifecycle tests. No Windows service registration or DACL changes.
3. **Service entry-point prototype:** implement the SCM dispatcher and status/control bridge behind an explicit Windows-only module, with no installer and no protected operation registry. Run unit tests and compile checks.
4. **Composition root:** assemble controller, authenticated persistence, key/anchor providers, process supervisor, IPC host and recovery coordinator only after each production provider and lifecycle contract is independently reviewed.
5. **Native acceptance:** owner approves each Windows 11 test stage. Verify service identity, ACLs, Session 0 IPC, stop/restart, failure injection, recovery and availability.
6. **Independent review:** appoint the human reviewer and complete the zero-unauthorized-side-effect matrix.
7. **Release review:** only after all evidence is accepted may the owner separately approve installation, protected-operation enablement, and any merge to `main`.

No step implies automatic approval for the next. The current prototype remains non-production and all operation registries stay empty.

## 10. Current inspected implementation and exact gap

Inspected on the drafting snapshot, with review updates:

- `guardian/windows_ipc_service.py`: bounded named-pipe service adapter, verifies the current Guardian service identity, serializes sessions, performs authenticated duplex control/action protocol handling, and fails closed on session/cleanup failures. It explicitly does not install/register an SCM service.
- `guardian/windows_identity.py`: Windows token and pipe identity verification primitives, including service identity checks.
- `guardian/windows_job.py`: reference Job Object/AppContainer launcher and shutdown supervisor; not wired into a production service coordinator.
- `guardian/authenticated_sqlite.py`: keyed integrity and external-anchor protocols with fail-closed verification; production key and anchor providers are not supplied.
- `guardian/controller.py`: state-owning controller and injected coordination/recovery ports; no production composition root or SCM host was identified in the repository tree. Commit `a556440` stops a FREEZE in DISENGAGING/DISENGAGED from leaving the emergency latch set.
- `executor/guardian_runtime.py`: since `6e29841`, watches the Guardian connection and cancels active dispatches cooperatively when it closes.
- `docs/GUARDIAN_READINESS_MATRIX.md`: records missing SCM deployment, service-object DACL, production key custody, Session 0 acceptance, and owner Windows 11 acceptance.

No code or machine state was changed as part of this design draft. No tests were run for this document.

## 11. References

Microsoft documentation:

- [Service ServiceMain Function](https://learn.microsoft.com/en-us/windows/win32/services/service-servicemain-function)
- [Writing a ServiceMain Function](https://learn.microsoft.com/en-us/windows/desktop/services/writing-a-servicemain-function)
- [Service Control Handler Function](https://learn.microsoft.com/en-us/windows/win32/services/service-control-handler-function)
- [RegisterServiceCtrlHandlerExW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-registerservicectrlhandlerexw)
- [SetServiceStatus](https://learn.microsoft.com/en-us/windows/desktop/api/Winsvc/nf-winsvc-setservicestatus)
- [Service State Transitions](https://learn.microsoft.com/en-us/windows/win32/services/service-status-transitions)
- [SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)
- [Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/desktop/services/service-security-and-access-rights)
- [WTSQueryUserToken](https://learn.microsoft.com/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken)
- [System power states](https://learn.microsoft.com/en-us/windows/win32/Power/system-power-states)
- [CreateJobObject](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createjobobjecta)

These sources describe SCM mechanics and Windows security primitives. They do not establish that JARVIS's proposed service configuration is secure; that requires implementation and target-machine acceptance evidence.


Microsoft references:
- [Service Control Handler Function](https://learn.microsoft.com/en-us/windows/win32/services/service-control-handler-function) — a handler that accepts STOP must move to STOP_PENDING or STOPPED; for lengthy work, report STOP_PENDING and return.
- [SetServiceStatus](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/nf-winsvc-setservicestatus) — call when the service state changes, including in response to stop/shutdown controls.
- [LPHANDLER_FUNCTION_EX](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nc-winsvc-lphandler_function_ex) — the handler is a notification callback intended to return immediately; avoid blocking operations.
