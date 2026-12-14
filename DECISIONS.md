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

## 7. Unresolved implementation and acceptance decisions

The owner delegated the product/security policy choices for DISENGAGE confirmation, shutdown timing, interrupted recovery, persistence/key custody, resume authentication, IPC transport, authorization semantics, FREEZE cancellation classes and the Session 0 launch prototype direction on 2026-12-14. Those selections are recorded in §12.

The following engineering and acceptance work remains open:
1. Implement and verify the selected Windows WebAuthn credential enrollment, assertion verification, trusted confirmation display, lockout and recovery flow.
2. Implement the selected five-second cooperative shutdown and ten-second initial verification policy through a production supervisor; prove the required stopped/resource predicate.
3. Implement the interrupted-shutdown maintenance recovery workflow without restoring the prior runtime.
4. Complete Job Object creator-death, descendant-accounting, handle-inheritance/duplication/theft and independent termination-evidence work.
5. Implement authenticated state/audit records, CNG key custody, the protected HKLM monotonic anchor and crash-ordering/recovery tests.
6. Prototype the Guardian-owned client-token launch only with privileges already present; prove the CreateProcessAsUserW + AppContainer + Job Object combination on Windows 11.
7. Complete production SCM/service DACLs, mutual IPC authentication, cross-session process binding, integrated same-user red-team, independent review and owner Windows 11 acceptance.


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
- The architecture must use demonstrated OS-enforced identity/isolation boundaries and least privilege. F7 selects distinct stable AppContainer identities for Core and Executor as the first prototype direction, with zero optional capabilities by default. This is a prototype selection, not proof of isolation; see §11.7 and the Windows 11 acceptance gate.
- Role-specific inherited handles may be used as an additional capability channel, but are not sufficient alone against same-user malware if that malware can open, debug, inject into, or duplicate handles from the target process.
- Guardian must not receive broad administrator privileges by default. Any elevated broker, if proven necessary, must be narrow, separately authenticated, and incapable of becoming a general-purpose command proxy.
- Same-user malware operating with an ordinary standard-user token is in scope. Local administrator compromise, kernel compromise, and arbitrary code execution inside Guardian itself remain outside this initial user-mode threat model and must be stated as limitations.
- No protected desktop action, file access, credential access, or ERP operation may be enabled until the chosen boundary passes adversarial tests demonstrating that an unapproved same-user process cannot impersonate Core/Executor, obtain protected capabilities, inspect or alter Guardian, or bypass the action gate.
- This decision raises the security bar; it does not mean the current implementation already meets it.


## 10. Windows role identity architecture — superseded engineering proposal

The 2026-12-11 AppContainer / multi-service direction was an engineering proposal, not an owner decision. It is superseded by the narrower owner decision in §11:

- Guardian's dedicated restricted service identity and deployment model are approved.
- The first Core/Executor identity prototype direction is selected under F7: distinct stable AppContainer identities with zero optional capabilities by default. This does not approve production deployment, three services, a broker, or broad capabilities.
- A three-service topology for Guardian, Core and Executor is **not approved**.
- No proposed mechanism may be described as implemented or as satisfying the same-user attacker requirement until the required Windows negative tests pass.

## 11. Guardian service privilege and deployment model — owner-approved 2026-12-12

1. **Runtime identity:** Guardian runs as a Windows service under `NT SERVICE\\JARVISGuardian` with `SERVICE_SID_TYPE_RESTRICTED`. Normal runtime must not use LocalSystem or a broad administrator token.
2. **Installation:** one-time administrator approval is permitted for installing and initially configuring the Guardian service and its required security descriptors. This does not authorize continuous elevation.
3. **Crash recovery:** after a Guardian crash or machine restart, the new runtime starts in `FROZEN`. No automation or protected action is permitted until the owner explicitly authorizes recovery through Guardian.
4. **Updates and uninstall:** changes and removal require owner-authorized maintenance. Elevated work must run in a separate, narrowly scoped maintenance process, produce an audit trail, and require explicit owner approval for uninstall.
5. **Separation of decisions:** this approval applies to Guardian's service identity only. F7 separately selects distinct Core/Executor AppContainer identities for offline prototyping; process topology, interactive broker design, IPC authorization bootstrap and production installation remain unaccepted.
6. **Security acceptance:** approval of the deployment model is not evidence that it is implemented or secure. Service/process DACLs, service token restrictions, same-user access denial, pipe authentication, recovery behaviour and maintenance boundaries must be tested before protected actions are enabled.
7. **Core/Executor identity prototype — owner decision F7 (2026-12-12):** use distinct, stable AppContainer profiles/package SIDs for Core and Executor, with zero optional capabilities by default. Guardian authenticates the actual OS token and binds each role to its provisioned package SID. This authorizes offline design, harmless disposable probes and synthetic tests only. It does not approve production deployment, service installation, elevation, real automation or ERP access. Same-user adversarial tests and owner Windows 11 evidence remain mandatory.



## 12. Delegated Guardian security decisions — owner-authorized 2026-12-14

The owner explicitly delegated selection of the safest engineering decisions for JARVIS to the assistant on 2026-12-14, with the instruction to use that trust conservatively. The following decisions are recorded as delegated choices, not as evidence that implementation or acceptance gates have passed. They preserve the same-user standard-user attacker model in §9 and the restricted Guardian service model in §11.

### 12.1 IPC transport and server identity

- Select Windows local named pipes for Guardian-to-Executor IPC on the initial Windows 11 target. Do not add loopback TCP, AF_UNIX or RPC as alternate production transports in v1.
- Guardian creates the pipe with first-instance semantics, an explicit DACL, local-only/remote-client rejection and a bounded message protocol. The client must authenticate the real Guardian service identity before sending sensitive messages. Guardian must authenticate the actual Executor OS token, AppContainer role SID, session and exact process instance before releasing any session key.
- Per-session HMAC framing is defense in depth for message integrity, sequence and replay detection. It is not a substitute for OS peer authentication or protected key provisioning.
- Endpoint creation, client authentication, server authentication, role binding, endpoint squatting, duplicate service instances and cross-session operation all remain acceptance requirements. The existing pipe adapter is still a prototype.

### 12.2 Authorization capability and retry semantics

- Select one-use, short-lived, per-action Guardian capabilities. Bind each grant to the authenticated Executor connection/process instance, unique request ID, exact operation ID, canonical target/parameter digest, schema version, Guardian runtime ID, state epoch and expiry.
- Guardian consumes the grant and registers the action as in-flight atomically before returning ACTION_STARTED. No handler may run before that authenticated response.
- FREEZE closes the gate first, revokes every unused grant, cancels queued work and prevents new grants. Disconnect revokes unused grants. Started work remains unresolved until operation-specific terminal evidence is accepted.
- Never retry a request after an ambiguous authorization, STARTED or completion acknowledgement. The caller must surface outcome-unknown and require reconciliation; a new request ID is not a retry of the old side effect.
- Keep the production operation registry empty. The reference protocol's READ_ONLY/IDEMPOTENT restriction does not itself make an operation safe or authorize enabling it.

### 12.3 Human authentication and emergency confirmation

- Select the Windows WebAuthn API with Windows Hello or an external FIDO2 authenticator as the required cryptographic human-presence mechanism for FROZEN-to-RUNNING recovery and pre-DISENGAGE confirmation.
- Guardian issues a fresh, random, one-use challenge bound to the exact transition, runtime ID, state epoch, expiry and confirmation digest. Guardian verifies the returned credential assertion and user-verification requirement against a provisioned public credential. A UI-supplied Boolean, voice command, model output, password typed into an untrusted broker, or cached approval is never proof.
- No password/voice/AI fallback is permitted. If WebAuthn is unavailable, no credential is enrolled, the assertion is invalid, or the trusted confirmation/display path cannot be established, the operation is denied and Guardian remains in its current safe state. FREEZE remains immediate and requires no authentication.
- Credential enrollment, public-key storage, recovery/replacement and trusted display of the exact operation are not implemented. Do not enable resume or DISENGAGE until those paths are independently reviewed and tested on Windows 11. The native WebAuthn API is a selected design direction, not a claim that a native application can safely display every transaction detail by itself.

### 12.4 In-flight FREEZE policy

Every operation must declare one of four explicit policies before it can enter the operation registry:

1. CANCEL_BEFORE_SIDE_EFFECT: cancellation is acknowledged before any externally visible effect can begin.
2. TERMINATE_AND_VERIFY: Guardian terminates the exact supervised process/job and independently verifies the required stopped predicate.
3. FINISH_TO_SAFE_POINT: the operation reaches a narrowly defined, bounded safe point; no new side effects are allowed after FREEZE.
4. OUTCOME_UNKNOWN: the effect cannot be proven cancelled, terminated or safely completed. Such operations are denied/disabled in v1 and must never be treated as successful cancellation.

FREEZE always closes Guardian's authorization gate immediately, revokes unused capabilities, cancels queued work and blocks new actions without waiting for Executor acknowledgement. It does not roll back an already committed external effect. The current Guardian operation policy now requires an explicit freeze_policy field and the action gateway accepts only CANCEL_BEFORE_SIDE_EFFECT. TERMINATE_AND_VERIFY and FINISH_TO_SAFE_POINT remain reserved until their supervisor/evidence providers are implemented and accepted; OUTCOME_UNKNOWN and unclassified operations are denied. Until a particular operation has a tested policy and trustworthy evidence provider, it remains disabled.

### 12.5 Process shutdown and interrupted recovery defaults

- A worker receives a five-second cooperative shutdown window. After that, Guardian may request termination only through the exact retained Job Object/process handles after the production containment contract has been proven. It must wait for bounded termination evidence; a timeout, API success code, worker marker or empty process snapshot alone is not proof.
- Use a ten-second initial verification window after a permitted termination request. If the required process/resource predicate is not proven, remain DISENGAGING, surface a stalled/incomplete result and preserve evidence. Do not retry by PID or declare DISENGAGED on timeout.
- On restart after persisted RUNNING/FROZEN, initialize FROZEN with a new runtime/epoch. On persisted DISENGAGING, remain blocked; never restore the prior runtime. A separate owner-authorized maintenance recovery may create a new FROZEN runtime only after independent evidence establishes that all required prior processes and resources are safe. Missing, corrupt, rolled-back or ambiguous state blocks recovery.

### 12.6 Authoritative persistence and key custody design

- Retain SQLite for transactional state-plus-audit compare-and-swap, but do not treat SQLite alone as authoritative or tamper-resistant.
- The production design must authenticate each state/audit record with ECDSA P-256/SHA-256 signatures through Windows CNG/KSP, using a versioned canonical record encoding and an append-only audit hash chain. The private signing key must be non-exportable where supported and accessible only to Guardian plus the owner-authorized maintenance identity. Prefer the TPM-backed Microsoft Platform Crypto Provider; a Microsoft Software KSP fallback is acceptable only after its key-container ACL and export policy are verified. Never store raw key material beside the database.
- Maintain a separate machine-local monotonic revision, state digest and audit-chain-head anchor under an HKLM key whose DACL permits only Guardian's service SID and the narrowly scoped maintenance identity to update it. A mismatch between SQLite and the anchor, a stale revision, a failed record signature, a missing key or a failed anchor update is fail-closed. Local administrator/kernel rollback is outside the initial threat model and must remain an explicit limitation.
- Database/anchor updates are not a distributed transaction. Any crash between the two writes may produce a detectable mismatch; do not auto-repair or restore from backup. Require owner-authorized maintenance recovery and a new FROZEN runtime after independent reconciliation.
- This is the selected design, not an implemented Windows key/registry adapter. Windows ACL, CNG provider, TPM availability, crash ordering and backup/restore acceptance remain open engineering work.

### 12.7 Session 0 launch and privilege boundary

- Approve offline prototyping of a Guardian-owned, narrowly typed client-token launch path using CreateProcessAsUserW only for fixed, provisioned AppContainer binaries. The service must derive the client token from a Guardian-owned launch pipe, validate owner SID, active nonzero session, logon SID, integrity/elevation state and expected token restrictions, immediately revert impersonation, and never accept caller-supplied executable paths, commands, environment, arbitrary arguments or handles.
- Do not grant SeImpersonatePrivilege, SeIncreaseQuotaPrivilege or SeAssignPrimaryTokenPrivilege to the Guardian service as part of this decision. The prototype may use only privileges already present and enabled under the approved service token. If the exact required privileges or API preconditions are absent, it must fail closed; do not switch to LocalSystem, WTSQueryUserToken, Task Scheduler or a privileged broker as a workaround.
- Create only suspended workers, pass no inherited handles across sessions, assign the exact Job Object before resume, verify the AppContainer token/session/image and retain the original process/thread handles. The AppContainer SECURITY_CAPABILITIES attribute combination with CreateProcessAsUserW must be proven, not assumed.
- This decision permits offline code/probe development only. It does not approve service installation, privilege assignment, elevation, Task Scheduler registration, system-wide security changes, real automation or ERP access. A real Windows 11 multi-session acceptance test remains mandatory.

### 12.8 Independent review and protected operations

- No independent reviewer is appointed by this delegation. Prepare a complete review bundle, but do not represent any AI or tool as an independent reviewer until the owner explicitly appoints it.
- Protected operations remain disabled until integrated production components, same-user red-team tests, independent review and owner Windows 11 acceptance all pass. A green hosted CI run is necessary evidence, not production acceptance.


#### F8 implementation caveat — Microsoft API preconditions reviewed 2026-12-14

Microsoft documents that CreateProcessAsUserW typically requires SE_INCREASE_QUOTA_NAME and may require SE_ASSIGNPRIMARYTOKEN_NAME for a non-assignable token; the target primary token must have TOKEN_QUERY, TOKEN_DUPLICATE and TOKEN_ASSIGN_PRIMARY access. Interactive creation on winsta0\default also requires DACL changes to both the window station and desktop for the target user/logon session. These are engineering preconditions, not permission to grant privileges or modify desktop ACLs. F8 remains fail-closed: inspect the actual restricted service token and design the minimal per-session desktop ACL before probing. If a required privilege is absent, do not use CreateProcessWithLogonW, CreateProcessWithTokenW, LocalSystem, WTSQueryUserToken, Task Scheduler or a broker as fallback. A new owner architecture decision is required if the approved token cannot satisfy the API. See docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md.


#### F5 challenge lifecycle prototype — 2026-12-14

A pure in-memory challenge ledger has been added as an offline implementation foundation. It binds one-use challenges to the exact transition purpose, runtime, epoch, revision, Guardian state, request ID and canonical confirmation-summary digest; expires them after 60 seconds; permits only one outstanding challenge per transition purpose; rechecks the live snapshot before and after injected assertion verification; and applies the selected five-attempt/60-second cooldown. This does not implement Windows WebAuthn, credential enrollment/storage, native assertion parsing/signature verification, trusted display, persistent lockout or GuardianController integration. It does not close F5 or authorize RESUME/DISENGAGE. See docs/GUARDIAN_WEBAUTHN_DESIGN.md.


#### F5 challenge lifecycle prototype validation — 2026-12-14

The pure challenge ledger and its 21 synthetic tests passed in hosted run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438), with 17/17 jobs green. The 152-test focused Guardian smoke and 797-test Python 3.15 full suite passed. This remains an in-memory lifecycle prototype only; no native WebAuthn assertion verification, credential enrollment/storage, trusted display, durable lockout or controller integration is implemented. No RESUME or DISENGAGE transition is authorized by this prototype.


#### CNG key ACL implementation caveat — 2026-12-14

The CNG signer now requires an explicit, distinct Guardian service SID and owner-authorized maintenance SID when ACL checks are enabled. It verifies a protected DACL, exact two-principal allow-list and trusted owner. The result is named key_acl_principals_verified, not full ACL verification. The current descriptor inspector does not validate ACE access masks, and no authoritative KSP generic mapping has been selected. Do not claim that the service ACE is signing-only or cannot alter/delete the key. Production key custody remains blocked until provider-specific access rights and actual Windows 11 service/maintenance token access are independently verified. See docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md.


#### Latest Guardian validation — 2026-12-14

Hosted Windows run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17 jobs after the WebAuthn concurrent-cooldown race fix and CNG ACL principal-policy tests. Python 3.11–3.15, three repetitions each; Python 3.15 run 1/3 passed 164 focused Guardian smoke tests and 810 full-suite tests. The CNG principal-policy test module contains 11 tests. This remains hosted Windows Server evidence, not owner Windows 11 acceptance. CNG access masks/provider-specific key rights remain unverified; WebAuthn remains a lifecycle prototype only.


#### Authenticated SQLite repository prototype — 2026-12-14

An offline AuthenticatedSQLiteGuardianRepository now implements signed SQLite state/audit storage against an injected monotonic-anchor compare-and-swap protocol. It uses explicit FROZEN first-install, complete chain verification, bounded typed rows, full re-verification under the SQLite write lock, SQLite-first/anchor-second ordering, poison-on-ambiguous-anchor-failure and in-transaction readback before SQLite COMMIT. This is a reference adapter only. No protected HKLM anchor, production CNG key custody, key ACL access-mask verification, crash/power-loss recovery, GuardianController wiring or owner Windows 11 acceptance exists. Keep it non-authoritative.


#### CNG key ACL implementation caveat — 2026-12-14

The CNG signer requires an explicit, distinct Guardian service SID and owner-authorized maintenance SID when ACL checks are enabled. It verifies a protected DACL, exact two-principal allow-list and trusted owner. The result is named key_acl_principals_verified, not full ACL verification. The descriptor inspector does not validate ACE access masks or prove provider-specific KSP signing-only permissions. Do not claim that the service ACE cannot alter/delete the key. Production key custody remains blocked pending provider-specific access-rights and actual Windows 11 service/maintenance-token verification.

#### Authenticated SQLite prototype validation — 2026-12-14

Hosted Windows run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937) passed **17/17 jobs**. The focused Guardian smoke passed **187 tests** and Python 3.15 full suite passed **833 tests**. The authenticated SQLite adapter remains a reference prototype using a synthetic HMAC signer and in-memory anchor; no production HKLM anchor, CNG key provisioning, Windows 11 acceptance or GuardianController integration exists.


#### HKLM monotonic-anchor adapter prototype — 2026-12-14

A WindowsRegistryAnchorStore reference adapter now opens a pre-provisioned HKLM key and implements bounded anchor reads plus named-mutex serialized compare-and-swap, RegFlushKey and readback. It never creates or ACL-modifies the registry key. The mutex name is random and read from the protected key. Both the Guardian service and maintenance identities must be distinct NT SERVICE SIDs; interactive user SIDs are rejected to preserve the same-user attacker threat model. The current descriptor inspector checks principals/owner/protection only, not registry/mutex ACE masks. No real HKLM provisioning, service installation or machine change is authorized or performed. Windows 11 token/access-mask/crash acceptance remains open.
