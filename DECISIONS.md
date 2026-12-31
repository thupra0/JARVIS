# JARVIS — Project Decisions

This document records owner-approved project decisions. Unresolved implementation details are listed separately and must not be treated as approved.

## 1. Authority and precedence

- The human project owner makes all final project decisions.
- Guardian independently enforces emergency controls, authentication and state transitions.
- Core, Executor and external AI models cannot bypass or override Guardian decisions.
- AI contributors may recommend changes, but cannot silently change owner-approved decisions.

## 2. Emergency controls

JARVIS has two separate emergency controls: FREEZE and DISENGAGE. Neither can be overridden by an AI model.

### 2.1 FREEZE

When FREEZE is activated:

- Stop automation immediately.
- Cancel queued actions.
- Block new computer actions.
- Keep conversation available.
- Keep the microphone available.
- Preserve logs and configuration.

FREEZE is an immediate, one-step emergency brake. It does not require a separate confirmation before activation.

Resuming from FROZEN requires explicit human authorization. AI/Core/Executor requests alone cannot authorize resumption.

### 2.2 DISENGAGE

DISENGAGE performs a complete JARVIS shutdown. It requires deliberate human confirmation before Guardian begins shutdown.

When confirmed:

- Guardian atomically blocks new computer actions and automation.
- Cancel queued tasks.
- Stop background workers.
- Disconnect AI sessions.
- Stop microphone and voice activation.
- Terminate tracked worker processes and their tracked child processes.
- Release resources.
- Preserve logs and configuration.

The confirmation must be handled through a Guardian-controlled path that does not rely on Core or an external AI model to authorize it.

### 2.3 DISENGAGING

DISENGAGING is the shutdown-in-progress state.

- Entering DISENGAGING is irreversible for the current runtime.
- No transition from DISENGAGING back to RUNNING or FROZEN is permitted.
- There is no PIN/password recovery or cancellation path after DISENGAGING begins.
- Guardian must keep automation and computer actions blocked throughout shutdown.
- Guardian must verify that all required tracked workers and child processes have terminated and required resources have been released before declaring DISENGAGED.
- A shutdown timeout or unresponsive worker must not be treated as successful shutdown.
- If shutdown cannot be verified, Guardian remains in DISENGAGING (which may be reported as stalled), records the failure locally, and does not claim that JARVIS is DISENGAGED.

### 2.4 DISENGAGED

DISENGAGED is terminal for the current runtime.

- No ordinary runtime transition out of DISENGAGED is permitted.
- Restart requires manual JARVIS launch and successful authentication.
- Guardian must not automatically resume RUNNING after a restart from a persisted DISENGAGED state.

## 3. Crash and incomplete-shutdown safety

- State changes and shutdown progress must be persisted safely.
- If Guardian crashes or the machine restarts while the last persisted state is DISENGAGING, the next startup must not automatically enter RUNNING.
- An interrupted shutdown must be detected and treated as incomplete; normal automation remains blocked.
- Any future human-led startup/recovery procedure must first establish a safe condition and must be explicitly designed. It does not authorize a transition from DISENGAGING back to RUNNING or FROZEN in the original runtime, and it must never assume that shutdown completed when it was not verified.
- Missing, corrupt or ambiguous persisted state must fail closed rather than defaulting to RUNNING.

## 4. Guardian, Core and Executor authority

- Guardian owns emergency state and policy decisions.
- Core handles voice, conversation and AI-provider communication.
- Executor performs computer actions.
- Executor must obtain authorization directly from Guardian before performing each protected action; it must fail closed if Guardian is unavailable, denies the action, or the authorization is stale.
- Core cannot manufacture or relay an approval that substitutes for Guardian authorization.
- Emergency activation must not depend on Core being healthy or responsive.

## 5. Logging and privacy

- Emergency events, rejected transitions, shutdown progress and shutdown failures are recorded locally.
- Logs must not contain PINs, passwords, authentication tokens or raw confirmation secrets.
- Logs and configuration are preserved during FREEZE and DISENGAGE.
- Logs must distinguish a DISENGAGE request, shutdown in progress, shutdown failure/stall, and verified DISENGAGED completion.

## 6. AI collaboration and review

- ChatGPT coordinates architecture, reasoning and review.
- Claude is a planned implementation contributor when available.
- No independent reviewer has been selected. The human owner will decide whether to assign an independent reviewer and which tool or person to use.
- Mentioning or considering Google AI Studio/Gemini does not constitute a decision to assign it.
- Each AI works only on its assigned branch or explicitly assigned read-only review task and must inspect project rules, architecture and existing code before editing.
- Reviews must identify the exact branch/commit or uploaded snapshot inspected and distinguish owner-approved requirements, recommendations and unresolved questions.
- No AI may merge directly into main. The human owner approves all merges.

## 7. Previously unresolved implementation decisions — status updated 2026-12-20

The six product-policy questions previously listed here (DISENGAGE confirmation, shutdown timeout/escalation, interrupted-shutdown recovery, persistence, RESUME authentication and reviewer policy) have selected design defaults under the owner's explicit 2026-12-20 delegation. The detailed decisions and implementation gates are recorded in §13 and OWNER_REVIEW.md §G.

Selection of a design default does not mean the implementation exists or that production acceptance has passed. Independent reviewer appointment, native test-stage approvals, service installation/elevation, owner Windows 11 acceptance, ERP permission, branch protection and production protected-action enablement remain separately gated.

## 8. Windows Job Object harness setup decisions

The owner approved the following harness setup defaults on 2026-12-08:

- The experimental harness belongs in `spikes/windows_job_object/`, outside production Guardian code and ordinary test discovery.
- Raw machine-specific runtime results stay outside Git under `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\`. Only a reviewed summary may be committed when useful.
- The base Python interpreter is the default for dummy workers. The planned venv comparison remains a separate characterization test.
- Windows 11 is the initial target. No broader Windows support claim may be made without evidence on each claimed version; the actual build and SDK must be recorded before experiments.

These approvals select setup defaults only. They do **not** approve harness implementation, local-machine execution, process creation, Job Object creation/assignment, failure injection, process termination, optional/race tests, or any test stage. Each stage and each optional/race test remains separately gated by explicit owner approval.

The owner has not appointed an ongoing independent reviewer. A prior one-off Gemini document review does not constitute such an appointment.


## 9. Same-user attacker threat model — owner-approved 2026-12-11

- **Owner decision:** JARVIS must defend against malicious software already running under the same standard Windows user account.
- A shared user SID, logon SID, session ID, process ID, executable path, command line, protocol role label, or shared secret known to Core is not sufficient to distinguish trusted Core, Guardian and Executor roles.
- The architecture must use demonstrated OS-enforced identity/isolation boundaries and least privilege. Candidate directions include distinct AppContainer identities or a separate restricted account/service identity with a narrowly scoped interactive broker. The final mechanism is not yet selected.
- Role-specific inherited handles may be used as an additional capability channel, but are not sufficient alone against same-user malware if that malware can open, debug, inject into, or duplicate handles from the target process.
- Guardian must not receive broad administrator privileges by default. Any elevated broker, if proven necessary, must be narrow, separately authenticated, and incapable of becoming a general-purpose command proxy.
- Same-user malware operating with an ordinary standard-user token is in scope. Local administrator compromise, kernel compromise, and arbitrary code execution inside Guardian itself remain outside this initial user-mode threat model and must be stated as limitations.
- No protected desktop action, file access, credential access, or ERP operation may be enabled until the chosen boundary passes adversarial tests demonstrating that an unapproved same-user process cannot impersonate Core/Executor, obtain protected capabilities, inspect or alter Guardian, or bypass the action gate.
- This decision raises the security bar; it does not mean the current implementation already meets it.


## 10. Windows role identity architecture — superseded engineering proposal

The 2026-12-11 AppContainer / multi-service direction was an engineering proposal, not an owner decision. It is superseded by the narrower owner decision in §11:

- Guardian's dedicated restricted service identity and deployment model are approved.
- The Core/Executor identity mechanism is **not selected**. AppContainer identities, separate virtual service accounts, and role-specific inherited handles remain candidates, not approved architecture.
- A three-service topology for Guardian, Core and Executor is **not approved**.
- No proposed mechanism may be described as implemented or as satisfying the same-user attacker requirement until the required Windows negative tests pass.

Cross-reference (added 2026-12-31, no decision change): `OWNER_REVIEW.md` §F7 records a 2026-12-12 approval of distinct AppContainer identities for Core and Executor **for prototyping only**. It is not a production selection; the statements above still apply.

## 11. Guardian service privilege and deployment model — owner-approved 2026-12-12

1. **Runtime identity:** Guardian runs as a Windows service under `NT SERVICE\\JARVISGuardian` with `SERVICE_SID_TYPE_RESTRICTED`. Normal runtime must not use LocalSystem or a broad administrator token.
2. **Installation:** one-time administrator approval is permitted for installing and initially configuring the Guardian service and its required security descriptors. This does not authorize continuous elevation.
3. **Crash recovery:** after a Guardian crash or machine restart, the new runtime starts in `FROZEN`. No automation or protected action is permitted until the owner explicitly authorizes recovery through Guardian.
4. **Updates and uninstall:** changes and removal require owner-authorized maintenance. Elevated work must run in a separate, narrowly scoped maintenance process, produce an audit trail, and require explicit owner approval for uninstall.
5. **Separation of decisions:** this approval applies to Guardian only. Core/Executor OS identities, their process topology, interactive broker design, IPC authorization bootstrap, and production installation details beyond the Guardian model remain unresolved.
6. **Security acceptance:** approval of the deployment model is not evidence that it is implemented or secure. Service/process DACLs, service token restrictions, same-user access denial, pipe authentication, recovery behaviour and maintenance boundaries must be tested before protected actions are enabled.


## 12. Guardian IPC transport — owner-approved 2026-12-19

- **Owner decision:** Windows named pipes are the selected Guardian ↔ Executor IPC transport for JARVIS.
- The selection is subject to the constraints and acceptance criteria in `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`: first-instance local endpoint creation, remote-client rejection, explicit least-privilege DACLs, logon-SID scoping, OS-derived mutual process identity, protected role/key provisioning, bounded protocol handling, replay protection, one-use action authorization and fail-closed disconnect handling.
- This selects the transport only. It does not approve production service installation, elevation, production key provisioning, enabling protected actions, or claiming the current prototype is production-ready.
- As of 2026-12-20, the duplex FREEZE/RESUME/DISENGAGE and action-lifecycle prototype is integrated and hosted-tested. Those end-to-end tests use fake/in-memory channel callbacks; actual separate-process named-pipe acceptance, availability/flood and endpoint-squatting tests, logon-SID scoping, real Session 0 ↔ interactive-session validation, protected identity/key provisioning, independent security review and owner-laptop acceptance remain mandatory before production use.


## 13. Technical design defaults selected under owner delegation — 2026-12-20

On 2026-12-20 the owner explicitly authorized ChatGPT to choose the best technical design defaults for unresolved JARVIS decisions. The following defaults are selected for design and implementation planning. They do not supersede earlier owner-approved invariants and do not authorize production operations or gated machine actions.

1. **IPC session lifetime:** maximum one-hour absolute lifetime in addition to the existing idle deadline and bounded message count. Expiry closes the session and requires fresh OS-authenticated reconnect and HMAC handshake. No in-session rekey in v1. Revoke unused grants; cancel unstarted work; retain started/ambiguous work as unresolved; never auto-retry.
2. **One-use authorization:** bind to exact authenticated Executor process/role and connection, request/action ID, operation/schema, canonical target and parameters, Guardian runtime ID, state epoch, expiry and unique capability. Consume atomically before STARTED/side effect. A lost or ambiguous response is never automatically retried.
3. **FREEZE in-flight policy:** per-operation cancellation contract. Gate closes immediately, unused grants are revoked, queued work is cancelled and cooperative cancellation is requested. Force termination only for independently verified Guardian-owned contained workers. Unknown outcomes remain in-flight/outcome-unknown.
4. **Normal human authentication:** Windows Hello via a fresh nonce-bound assertion verified by Guardian for FROZEN-to-RUNNING. If unavailable, remain FROZEN; do not fall back to the DISENGAGED master recovery password. Use durable bounded rate limiting.
5. **DISENGAGE confirmation:** exact typed phrase "DISENGAGE JARVIS" plus a fresh Guardian-verifiable Windows Hello assertion bound to runtime and epoch. The confirmation expires after 60 seconds and may be cancelled only before DISENGAGING.
6. **Graceful shutdown:** 15-second cooperative period; bounded termination only for workers proven to belong to Guardian's containment job; a further five-second terminal-evidence window. If ownership, containment or termination cannot be verified, remain DISENGAGING.
7. **Interrupted DISENGAGING:** restart recovery-only and action-disabled, preserving DISENGAGING. Only after integrity/anti-rollback, process, action-outcome, identity and human-authentication evidence passes may a new runtime enter FROZEN. Never automatically enter RUNNING.
8. **Persistence:** SQLite with atomic state/audit transactions, keyed integrity and tamper-evident audit, OS-protected keys, restrictive service ACLs, an external anti-rollback anchor, authenticated backups and a restore drill. If a trustworthy anti-rollback anchor cannot be established, production actions remain disabled.
9. **Independent review:** independent human security review is mandatory before production protected actions; AI review is supplemental only. The actual human reviewer must still be appointed by the owner.
10. **Core planning:** bounded DAG task proposals, not unrestricted autonomous loops. Guardian authorizes each side-effecting node independently. No arbitrary scripts, hidden substeps or self-expanding permissions.
11. **AI providers/resources:** provider-neutral and local/free-first; no paid API or mandatory external provider. External providers are optional and data-flow constrained. Guardian and emergency controls remain independent of AI availability.
12. **Executor:** empty-by-default typed operation registry. No generic shell, arbitrary script or unrestricted process launch. Each operation requires its own canonical target, approval, cancellation, retry and terminal-evidence contract.
13. **Browser/ERP:** Playwright with a dedicated JARVIS profile is the selected future prototype direction. No personal-profile attachment or remote-debugging port. Any first pilot is user-present, read-only, one HTTPS origin and one task at a time; it requires separate school-policy and owner approval.
14. **School-data privacy:** raw ERP pages, school documents, student records, credentials and session data are not sent to remote AI by default. Use local/minimal extraction and per-task temporary storage with cleanup after verified output.
15. **Voice:** push-to-talk first; separate immediate FREEZE control; local/offline speech preferred; wake-word/background listening deferred until safety/resource testing.
16. **Memory:** local, minimal and task-scoped. Persistent facts require explicit user-visible save. Never retain credentials or sensitive school records as conversational memory.
17. **HUD:** future HUD and Guardian scan remain deferred until real Core/Executor components, integrity baselines, scanner trust boundaries and human-approved remediation semantics exist.
18. **Release governance:** PR-based integration, relevant required CI, no force-push/deletion, full-history secret scanning, requirements traceability, rollback and verified backups are required before production. No branch protection or main integration was changed by this decision.
19. **Native tests:** this design delegation approves no new native Windows test stage. A0-A8, Job Object experiments, process termination, service installation, elevation and machine security changes remain individually gated.

These are design defaults, not implementation claims. See docs/JARVIS_COMPLETE_OWNER_DECISION_CATALOGUE_2026-12-20.md for rationale, trade-offs, current implementation status and sequencing.

### Existing owner-approved decisions preserved

The same-user standard-user malware threat model, its explicit exclusions, restricted Guardian service identity, Windows named-pipe transport, AppContainer prototype-only direction, immediate FREEZE, irreversible DISENGAGING, terminal DISENGAGED, fail-closed persistence, dedicated DISENGAGED master recovery password, empty default operation registries and deferred HUD remain unchanged.

### Gates not resolved by the design delegation

The actual independent human reviewer appointment; exact ERP origin and school permission; individual native test-stage approvals; owner Windows 11 acceptance; production service installation/elevation; protected-action enablement; branch protection/main integration; hardware verification for anti-rollback; and any real browser-profile/login/ERP access remain open and require their specific approval/evidence.


## 14. Guardian service lifecycle defaults selected under owner autonomy delegation — 2026-12-31

The owner explicitly delegated technical and architectural decisions in the 2026-12-31 autonomy instruction. These lifecycle defaults are selected for the non-installing prototype and future review. They do not authorize service installation, SCM configuration changes, elevation, DACL changes, native owner-machine tests, or protected-action enablement.

1. **Start type: Manual (demand start).** A human must explicitly start Guardian after boot or after a normal DISENGAGED stop. This preserves the existing manual-launch requirement and avoids starting a new JARVIS runtime unattended. A manually started service may still use the bounded crash-recovery actions below.
2. **Unexpected service failure: bounded SCM restart.** For a nonzero/unexpected service termination while active, request restarts after 5 seconds, 30 seconds and 120 seconds, then take no further recovery action until the 24-hour failure counter reset. Every new process must load durable state and start FROZEN/recovery-only or remain unavailable. A restart is not a human authorization and never opens the action gate.
3. **Normal DISENGAGED stop: no restart.** A verified DISENGAGED service exit reports normal success. SCM failure actions must not restart it. A later manual service start must still respect the persisted terminal state and require the separately designed, authenticated new-runtime/recovery path. No automatic transition to RUNNING is permitted.
4. **Suspend/hibernate and resume: FREEZE.** Signal emergency FREEZE on suspend/hibernate and reassert it on resume. Resume from sleep never automatically resumes automation.
5. **Session lock/logoff/disconnect and unlock/logon: FREEZE, no auto-resume.** Signal FREEZE on session lock, logoff or disconnect. Unlock, logon or reconnect does not authorize RESUME; Guardian remains FROZEN until its separate human-authentication path succeeds.
6. **SCM STOP and system SHUTDOWN are not DISENGAGE.** They set a one-way, process-lifetime service-stop latch, close the action gate, and use a bounded worker-thread cleanup path. The current controller instance must reject any later RESUME; a fresh manually started process must load durable state and remain FROZEN/recovery-only until the separately authorized recovery path. They must not fabricate the typed DISENGAGE phrase or authentication assertion. The initial prototype does not advertise PRESHUTDOWN; unresolved STARTED actions remain durable and block recovery until separately reconciled.
7. **Failure to persist/notify/verify:** keep the action gate closed, report a nonzero service exit where the SCM lifecycle permits, preserve unresolved state, and require recovery. Never convert an SCM status into proof of worker termination or action rollback.

The initial non-installing service-host prototype may model these choices with fake SCM callbacks only. Native SCM configuration, service registration, power/session event acceptance, service DACLs and owner-machine acceptance remain gated.
