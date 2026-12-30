# Guardian Windows Service Lifecycle Design

**Status:** Engineering design draft; not an owner-approved production implementation  
**Repository snapshot reviewed:** `thupra0/JARVIS`, branch `chatgpt-work`, commit `6ef48946b16e0b650bc4bb5a7cc5bf070b7fb90aaa3a51463ff14c686438644f`  
**Scope:** SCM hosting and lifecycle only. No installer, service registration, service/process DACL changes, elevation, production secret provisioning, or protected-action enablement is implemented here.

## 1. Purpose and non-goals

The repository contains a bounded Guardian named-pipe host in `guardian/windows_ipc_service.py`. Its constructor verifies that the current process has the configured restricted Guardian service identity, and its accept loop supports bounded, stop-aware sessions. It does not register a Windows service, provide an SCM `ServiceMain` entry point, report SCM status, or define the elevated maintenance boundary.

This document proposes the lifecycle contract needed to host that adapter as the owner-approved `NT SERVICE\\JARVISGuardian` service.

This is not approval to:
- install or start a service on the owner's machine;
- elevate, modify service configuration, or change service/process/file DACLs;
- provision production keys or select an anti-rollback implementation;
- create an interactive broker or a three-service topology;
- enable Executor operations, desktop automation, or ERP access.

The SCM service's `SERVICE_RUNNING` state must never be interpreted as Guardian's internal `RUNNING` state. The former means the service process is available to the SCM; the latter requires Guardian's own verified recovery/authentication and peer-readiness conditions.

## 2. Controlling decisions and constraints

The design must preserve:

1. Guardian runs as `NT SERVICE\\JARVISGuardian` with `SERVICE_SID_TYPE_RESTRICTED`; it must not run as LocalSystem or a broad administrator token during normal operation.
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
6. **Initialize supervision.** Construct the approved worker supervisor with launch admission closed. Do not launch an Executor or accept a peer until its identity, process-object permissions, containment and session boundary have passed their separate gates.
7. **Initialize IPC only when its trust prerequisites exist.** The production endpoint must not be created using test keys, caller-supplied role claims, an unverified Executor PID, or a same-user shared secret. A fresh peer session starts not-ready and must synchronize FROZEN/terminal state before action admission.
8. **Report SCM `SERVICE_RUNNING`.** This reports only that the service's control loop is operational. Guardian's internal action gate remains closed until a distinct, Guardian-verified human authorization and current peer-readiness handshake succeeds.

If a startup gate fails, do not open the action gate. The service may remain alive in a clearly reported unavailable/recovery-only state if its control loop is healthy; otherwise it must report a failed start/stop with a nonzero service-specific error. The exact SCM status mapping is an implementation decision and must not blur the internal Guardian state.

## 4. SCM control handling

The SCM callback must be short and non-blocking. It must not perform SQLite work, wait for a pipe, terminate a Job Object, join worker threads, or run a human-authentication flow.

### SERVICE_CONTROL_STOP

On receipt:

1. Atomically close Guardian's local action gate before waiting for any peer.
2. Set a dedicated service-stop signal and return promptly from the control callback.
3. The shutdown coordinator invokes Guardian's immediate FREEZE path (or an equivalent service-stop gate-close operation) before waiting for any peer. It must not call the normal DISENGAGE transition, forge the typed phrase, or fabricate a Windows Hello assertion. The exact interaction between a service stop and the existing FREEZE notification coordinator must be tested.
4. Revoke unused grants and stop new/queued Executor work. Already-STARTED work remains in-flight/outcome-unknown until trusted operation-specific evidence resolves it. The current controller persists unresolved action-start records, and startup recovery must inspect them rather than treating a fresh process as an empty action registry.
5. **Open design gate:** the exact policy for stopping Core/Executor and Guardian-owned workers in response to SCM STOP is not yet selected or production-wired. The 15-second cooperative drain and five-second terminal-evidence window were selected for the Guardian DISENGAGE shutdown contract; do not silently assume they fully specify SCM maintenance-stop, OS-shutdown, or forced-service-termination behavior.
6. Do not close or release an authoritative Job Object handle while required descendants remain unverified. The reference `WindowsJobSupervisor` may be wired only after production ownership, creator-death, handle-inheritance/theft, alternate process-creation routes, and evidence semantics are accepted.
7. If termination/resource release cannot be verified, never record DISENGAGED and never report a clean Guardian shutdown. The SCM service may ultimately be stopped by an authorized maintenance/OS action, but any unresolved action or worker state must remain durably represented for startup recovery. The current state model's interrupted-DISENGAGING recovery path applies only to a genuine DISENGAGING record; an additional service-stop interruption marker or equivalent reconciliation contract must be designed before claiming complete stop/restart recovery.
8. Release IPC, process, database and other owned resources only after their respective users have stopped. Report `SERVICE_STOPPED` once, from the final service thread, only after the service process has completed its own cleanup. A stopped SCM process is not proof that all workers or side effects stopped. Use a nonzero exit code when cleanup or required evidence failed.

An SCM STOP is an operating-system service-control request, not the user's typed DISENGAGE confirmation. It must not be used as a shortcut to authorize a normal DISENGAGE transition or to claim successful DISENGAGED completion. The existing controller converts a persisted RUNNING/FROZEN record to FROZEN on restart and retains durable unresolved action-start records, but the repository does not yet define a dedicated SCM-stop interruption record or prove that every supervised worker is reconciled after a service process exits. This is a production blocker, not a detail to infer from SCM status.

### SERVICE_CONTROL_INTERROGATE

Return the current SCM status without changing Guardian state.

### SERVICE_CONTROL_SHUTDOWN

If accepted, close the local action gate immediately and start the same bounded, best-effort shutdown path. Do not assume the OS shutdown notification gives enough time to prove all worker termination or external resource release. Startup after interruption remains FROZEN/recovery-only.

### SERVICE_CONTROL_PRESHUTDOWN

Do not advertise `SERVICE_ACCEPT_PRESHUTDOWN` in the first implementation by default. Microsoft documents that this notification blocks system shutdown until the service stops or its configured timeout expires. Enable it only after a separate owner decision sets and tests the machine-shutdown delay budget. Do not attempt to extend the timeout dynamically.

### Controls not accepted

Do not map SCM PAUSE/CONTINUE to Guardian FREEZE/RESUME. Guardian FREEZE/RESUME have separate protocol and human-authorization semantics. SCM user-defined controls must not provide an alternate path to open the action gate.

## 5. SCM status reporting

- Register the control handler before the first status report.
- During lengthy startup, report `SERVICE_START_PENDING`; set a realistic wait hint and increment checkpoints only when the startup thread makes actual progress.
- Do not accept STOP/SHUTDOWN while startup is in an unsafe partially initialized state unless the implementation has a tested cancellation path. The status/control policy must be explicit.
- During stop, report `SERVICE_STOP_PENDING` from the shutdown coordinator, not from a long-running SCM callback.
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
| Stop arrives during startup | Cancel initialization through an explicit stop signal; never continue startup into an open action gate. |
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
- STOP during each startup phase prevents later phases from opening the action gate.
- SCM reports accurate start-pending progress and does not hide a hung initializer.

### Stop and process lifecycle
- STOP callback returns promptly and does not block on I/O or worker cleanup.
- FREEZE/STOP races close the action gate before any later authorization.
- Queued and unstarted actions are cancelled; STARTED actions remain unresolved until trusted evidence is available.
- Graceful drain, bounded contained-worker termination, process handles, Job Object active-process count and resource-release evidence are reconciled.
- A stuck handler, lost peer, failed storage write, Job Object query failure, worker-drain timeout and native cancellation failure never produce a false DISENGAGED status.
- SERVICE_STOPPED is reported once, after cleanup; service-specific failure codes are retained.
- Machine shutdown interruption and forced service termination recover into FROZEN/recovery-only.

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

1. **Design review:** owner and independent security reviewer review this draft; resolve SCM STOP versus human DISENGAGE semantics and service status mapping.
2. **Non-privileged harness:** implement a fake SCM/status/control adapter and deterministic lifecycle tests. No Windows service registration or DACL changes.
3. **Service entry-point prototype:** implement the SCM dispatcher and status/control bridge behind an explicit Windows-only module, with no installer and no protected operation registry. Run unit tests and compile checks.
4. **Composition root:** assemble controller, authenticated persistence, key/anchor providers, process supervisor, IPC host and recovery coordinator only after each production provider and lifecycle contract is independently reviewed.
5. **Native acceptance:** owner approves each Windows 11 test stage. Verify service identity, ACLs, Session 0 IPC, stop/restart, failure injection, recovery and availability.
6. **Independent review:** appoint the human reviewer and complete the zero-unauthorized-side-effect matrix.
7. **Release review:** only after all evidence is accepted may the owner separately approve installation, protected-operation enablement, and any merge to `main`.

No step implies automatic approval for the next. The current prototype remains non-production and all operation registries stay empty.

## 10. Current inspected implementation and exact gap

Inspected on the stated `chatgpt-work` snapshot:

- `guardian/windows_ipc_service.py`: bounded named-pipe service adapter, verifies the current Guardian service identity, serializes sessions, performs authenticated duplex control/action protocol handling, and fails closed on session/cleanup failures. It explicitly does not install/register an SCM service.
- `guardian/windows_identity.py`: Windows token and pipe identity verification primitives, including service identity checks.
- `guardian/windows_job.py`: reference Job Object/AppContainer launcher and shutdown supervisor; not wired into a production service coordinator.
- `guardian/authenticated_sqlite.py`: keyed integrity and external-anchor protocols with fail-closed verification; production key and anchor providers are not supplied.
- `guardian/controller.py`: state-owning controller and injected coordination/recovery ports; no production composition root or SCM host was identified in the repository tree.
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

These sources describe SCM mechanics and Windows security primitives. They do not establish that JARVIS's proposed service configuration is secure; that requires implementation and target-machine acceptance evidence.
