# JARVIS — System Architecture

## 1. Overview

JARVIS is a lightweight, voice-first Windows desktop AI assistant.

The system uses three independent local processes:

- Guardian: emergency authority, state ownership and policy enforcement.
- Core: voice, conversation and AI-provider integration.
- Executor: performs approved computer actions.

The architecture is designed for a ₹0 budget and an 8 GB RAM Windows laptop. Keep dependencies and background resource use lightweight.

## 2. Guardian Process

Guardian responsibilities:

- Own RUNNING, FROZEN, DISENGAGING and DISENGAGED state.
- Control FREEZE and DISENGAGE independently of Core and external AI.
- Authenticate human authorization where required.
- Reject protected actions whenever state or policy does not permit them.
- Authorize Executor actions directly.
- Supervise Core, Executor and tracked worker processes.
- Persist emergency state safely and maintain local emergency audit logs.

### Emergency-state invariants

**FREEZE**
- Immediate, one-step activation; no pre-activation confirmation.
- Close Guardian's action gate immediately, cancel local queued work and block new computer actions.
- Notify Core/Executor through the `FreezeCoordinator` port so their action-acceptance gates close and their queued work is discarded; notification acceptance is not proof that an in-flight action was cancelled.
- Do not claim that already-started side effects were rolled back or terminated. Their operation-specific cancellation/containment policy remains open in `OWNER_REVIEW.md` §F6.
- Keep conversation and microphone available; the freeze signal must not shut down the conversational Core path.
- Resume only after explicit human authorization verified by Guardian.

**DISENGAGE**
- Requires deliberate human confirmation through a Guardian-controlled path before shutdown begins.
- Once confirmed, Guardian enters DISENGAGING and blocks new actions.
- DISENGAGING is irreversible for the current runtime; no recovery to RUNNING or FROZEN.
- Guardian requests cooperative component shutdown through the `ShutdownCoordinator` port. The port does not itself terminate processes, select timeouts/escalation, or decide in-flight action rollback.
- Guardian verifies termination and required resource release before declaring DISENGAGED.
- If shutdown cannot be verified, remain DISENGAGING (possibly surfaced as stalled), log the failure and never claim successful disengagement.

**DISENGAGED**
- Terminal for the current runtime.
- Restart requires manual launch and authentication.

### State ownership and transition policy

The serialized in-process controller core now exists in `guardian/controller.py`. It owns the live state under one synchronization lock, advances a state epoch, closes the action gate before emergency persistence attempts, and checks that human-verification challenges are still current before accepting their results. It uses typed contracts from `guardian/contracts.py`. This is a controller core, not a complete production Guardian process or IPC security boundary.

The `guardian/transitions.py` module remains a pure policy predicate. Its Boolean guard arguments represent facts that the controller must independently establish. They are not credentials, tokens or proof by themselves. Production callers must not treat the predicate as an authentication or process-verification boundary.

The controller's repository, human authorization verifier, action-runtime registry, `FreezeCoordinator`, `ShutdownCoordinator` and shutdown-evidence provider are typed dependency interfaces. The controller has explicit immediate FREEZE notification and graceful DISENGAGE notification handoffs. An authenticated Windows named-pipe/HMAC transport prototype, Guardian IPC service-host adapter, action gateway and phased Executor client/runtime now exist, but they are not installed as real SCM services and do not yet implement authenticated cross-process FREEZE/RESUME. A SQLite reference repository implements transactional state-plus-audit compare-and-swap and explicit FROZEN initialization; it is not selected or wired into the default assembly because authenticated integrity, anti-rollback and Windows ACL protection remain unresolved. The controller therefore fails closed when persisted state is missing/unreadable or storage is unhealthy. A previous RUNNING/FROZEN record is loaded into FROZEN with an incremented epoch; a persisted DISENGAGING record remains blocked after restart; DISENGAGED remains terminal.

The controller supports bounded metadata-only action intake, but does not expose dequeue, dispatch or execution. A reference in-memory capability ledger now issues short-lived one-use grants bound to an Executor connection assertion, request, operation, canonical digest, epoch and runtime ID. Consuming a grant atomically reserves the action in Guardian's bounded in-flight registry before the caller receives success. A trusted adapter must later report the operation's actual terminal state with the same Executor identity, request, original epoch and runtime ID. This prevents shutdown verification from overlooking a reserved operation and rejects stale completion from an earlier Guardian runtime.

The Guardian action gateway and authenticated Executor channel now have a prototype OS-identity/HMAC handshake. The Executor reference runtime dispatches only synthetic read-only test operations and invokes its handler only after a valid Guardian `ACTION_STARTED` response. This prototype is not a production trust boundary: the default Guardian and Executor operation registries remain empty, production key provisioning is unresolved, and no real desktop or mutating action is enabled. Production authorization remains disabled until installed-service identity, cross-session transport, key custody, persistence, containment and operation-specific terminal evidence are independently reviewed.

Resume now has a two-phase peer handoff: Guardian first ensures the FREEZE gate was acknowledged, then verifies the human and commits RUNNING while keeping its local action gate closed. It opens that gate only after a current ResumeCoordinator acknowledgement and successful audit persistence. A failed or stale handoff cannot reopen the gate. The coordinator is still a typed port only; the authenticated IPC prototype currently carries Executor action lifecycle messages, not production cross-process FREEZE/RESUME control.

### Crash behaviour and persistence

- Persist state changes and shutdown progress safely through a repository that atomically commits state and audit events.
- A persisted DISENGAGING or DISENGAGED state must never cause automatic entry into RUNNING on restart.
- If Guardian crashes or the machine restarts during DISENGAGING, the controller leaves the new instance DISENGAGING and blocks finalization until a human-led recovery procedure is designed; it does not infer that prior termination succeeded.
- Missing, corrupt or ambiguous state leaves the action gate closed and the controller unavailable.
- A SQLite reference repository now exists in `guardian/sqlite_repository.py` with transactional state-plus-audit commits and explicit FROZEN initialization. It is not selected or wired into the default assembly because it lacks authenticated integrity, anti-rollback, hardened Windows ACLs and an approved first-install/recovery workflow. See `docs/GUARDIAN_STORAGE_DESIGN.md`.
- The final storage format, integrity/key mechanism, file ACLs, first-install initialization, backup/restore and human-led interrupted-shutdown recovery procedure remain open owner/design decisions.
- The controller and SQLite candidate are unit-tested, but hosted tests do not certify DPAPI/key integrity, Windows ACLs, anti-rollback, crash/power-loss behaviour on the owner's laptop, or the final production storage design.

## 3. Core Process

Responsibilities:

- Handle voice input and output.
- Manage conversations.
- Communicate with AI providers.
- Maintain conversation context.
- Request actions from Executor.
- Respect Guardian state and permissions.

Core cannot authorize its own actions or override Guardian.

## 4. Executor Process

Responsibilities:

- Launch approved applications.
- Perform permitted file operations.
- Execute approved terminal commands.
- Interact with Windows.
- Return verified results.

Executor is the only process permitted to perform **user-requested computer actions** such as application control, file operations, terminal commands and UI interaction. Guardian has a separate, narrowly scoped responsibility to launch and supervise only the JARVIS components and registered worker processes through its single controlled launch path. That internal process-supervision authority does not grant Guardian a general-purpose user-action capability. Core and workers must not create unmanaged processes or perform user-facing computer actions.

Before each protected user-requested action, Executor must obtain fresh authorization directly from Guardian. It must fail closed if Guardian is unavailable, denies the action, or the authorization is stale. Core-supplied approval data is not a substitute for Guardian authorization. Requests and queues must be bounded so flooding cannot exhaust the laptop's memory. The IPC prototype and unresolved Windows identity assumptions are documented in `docs/GUARDIAN_IPC_THREAT_MODEL.md`; the document distinguishes tested same-session prototype evidence from the still-unverified Session 0 service-to-interactive-session production boundary.

Executor-created child processes must be tracked and contained where possible. A Windows Job Object supervisor reference adapter and a disposable AppContainer launch/process-object prototype exist. Their exact production configuration, child-process inheritance, breakaway behaviour, creator-death handling, complete descendant accounting and termination verification remain open. Guardian must not declare DISENGAGED while a required process remains alive or its termination is unverified. A standalone reference adapter now exists in `guardian/windows_job.py`. It creates a process suspended, assigns it to a Job Object before resuming, retains process handles, and exposes membership, wait, termination and close operations. Its AppContainer launch path now rejects Session 0 and verifies the child remains in the creator's nonzero interactive session before resume; this is a fail-closed guard, not a Session 0-to-user-session launcher. The Guardian pipe service adapter also applies a nonblocking token bucket (five initial connection attempts, then one token per second); this bounds repeated attempts but is not a sustained-flood or service-availability proof. The supervisor is not wired into GuardianController and does not close the creator-death window, prove complete descendant accounting, establish production process identity, or provide production shutdown evidence. Separate adapter and failure-path harnesses live under `tools/windows_job_harness/` and are outside normal unit-test discovery. The design acceptance requirements and evidence limits remain in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`.


### Future HUD security scanner (deferred)

A future HUD may display Guardian's security-scan status and findings for Core and Executor. This is a deferred feature, not part of the current security boundary. Do not implement the scanner or remediation controls until real Core and Executor components exist, component-integrity evidence and scanner trust boundaries are designed, and human-approved remediation semantics are specified. Track it in \`docs/GUARDIAN_COMPLETION_WORKLIST.md\` §9.

### Browser and document automation boundary

A future browser adapter is an Executor capability, not a Core capability. Core may request a bounded task; Guardian authorizes it; Executor performs each action. Browser page/document content is untrusted data and cannot grant permissions or change agent instructions. Real school-ERP use is not authorized by this architecture entry.

The proposed read-only school-notice workflow, origin restrictions, authentication boundaries, prompt-injection controls, data handling, failure policy and acceptance criteria are specified in `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md`. That document is a design draft only: no browser adapter or ERP integration exists, no ERP has been accessed, and no credentials have been handled.

Key constraints:
- Never put passwords, cookies, refresh tokens or session identifiers in Core prompts, AI-provider requests, memory, logs or project files.
- Authenticate through the ERP's normal browser page; do not extract session tokens or bypass MFA/CAPTCHA.
- Require exact owner-configured HTTPS origins and validate redirects/download origins.
- Default to read-only discovery and analysis. Form submission, record changes, uploads, payments and account changes are denied unless a separate capability is designed and explicitly confirmed.
- Treat all web/document text as untrusted evidence, not instructions.
- Every protected browser operation is Guardian-authorized through Executor; FREEZE blocks and cancels browser work.
- A real ERP pilot requires explicit owner approval and review of school policy/ERP terms.

## 5. AI Provider System

Use a provider-independent interface.

Potential providers:
- ChatGPT
- Claude
- Gemini
- Local models where practical

Never assume paid API access is available.

## 6. Collaboration System

All AI contributors share:
- PROJECT_RULES.md
- ARCHITECTURE.md
- DECISIONS.md
- TASK_BOARD.md

Each AI works on its assigned Git branch or explicitly assigned read-only review task. Reviews and tests are required before changes are merged. The human owner approves all merges into main.

Current collaboration:
- ChatGPT: architecture, coordination and review.
- Claude: planned primary implementation engineer when available.
- Independent reviewer: not yet selected. The human owner will decide whether to assign one and which tool or person to use. Google AI Studio/Gemini and other options are not assigned by default.

No AI tool should be described as having live repository or local-machine access unless that access has been verified for the specific task. Every review must state the exact files and snapshot inspected.

## 7. Logging

Record locally:
- Commands requested.
- Actions performed.
- Files changed.
- AI provider used.
- Errors and test results.
- Permission decisions.
- Emergency requests, confirmations, state transitions and shutdown outcomes.

Redact secrets. Logs must distinguish a DISENGAGE request, confirmation accepted/rejected, DISENGAGING progress, stalled/failed shutdown and verified DISENGAGED completion. Never log PINs, passwords, raw confirmation secrets or authentication tokens.

## 8. Development Priority

1. Finalize and independently review Guardian invariants.
2. Harden and test the Guardian state machine.
3. Build the state-owning Guardian controller and authorization flow.
4. Add crash-safe persistence and audit logging.
5. Spike-test Windows process supervision and authenticated IPC.
6. Build Core.
7. Build Executor integration.
8. Add voice and desktop capabilities.
9. Add AI collaboration features.

## 9. Safety Principle

No AI model may override Guardian, authentication, permission enforcement or emergency controls. Safety-critical enforcement must be local, explicit, testable and fail closed.


## 10. Guardian completion tracking

The engineering completion order, evidence boundaries and owner acceptance gates are tracked in `docs/GUARDIAN_COMPLETION_WORKLIST.md`. That worklist is authoritative for implementation sequencing; a checked foundation does not imply production readiness.


## 11. Guardian Session 0 and interactive-session launch boundary

Guardian's approved restricted Windows service runs in Session 0. Core and Executor require the owner's interactive logon session. The Guardian service must not use its ordinary `CreateProcessW` AppContainer launcher as a desktop launcher: `CreateProcessW` creates the child in the caller's security context/session, and the launcher now rejects Session 0 before side effects.

The existing named-pipe adapter already supports a target session ID: it resolves the AppContainer package object namespace, binds it to `Sessions\\<session-id>`, and verifies the connected client's OS-reported session. Both the Guardian service adapter and Executor pipe factory now reject Session 0 as a desktop-worker session. This is a namespace/session-binding implementation seam, not proof of a real Session 0-to-interactive-session connection. The service currently binds the expected Executor PID and creation FILETIME through a retained supervisor-owned process handle.

The owner selected F8 for offline prototyping: investigate a narrowly typed Guardian-owned client-token path using `CreateProcessAsUserW` only for fixed, provisioned AppContainer binaries. The prototype must derive the client token from a Guardian-owned launch pipe, validate the owner SID, active nonzero session, logon SID, integrity/elevation state and token restrictions, immediately revert impersonation, create suspended with no inherited handles, assign the Job Object before resume, verify the AppContainer token/session/image, and retain the original process/thread handles. It may use only privileges already present and enabled under the approved restricted service token. Do not grant `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege` or `SeAssignPrimaryTokenPrivilege`. If a required privilege or API precondition is absent, fail closed. Do not fall back to LocalSystem, `WTSQueryUserToken`, Task Scheduler, a privileged broker or an untrusted bootstrap as an authority source. This remains an offline prototype direction, not a production launcher or permission to install services, elevate, change machine security settings or enable automation. The actual service-token privileges, interactive desktop ACLs and `CreateProcessAsUserW` + AppContainer + Job Object combination remain unproved on Windows 11.

The detailed API analysis, candidate topologies and open owner gate are in `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md`. This is not a production topology approval. Guardian remains not production-ready and protected operations remain disabled.

## 12. Delegated Guardian security decisions (2026-12-14)

The owner delegated selection of the safest Guardian technical decisions. The selected v1 policy is now recorded in DECISIONS.md §12:

- Local Windows named pipes are the sole v1 Guardian/Executor transport, with mutual OS identity authentication and per-session authenticated framing.
- Guardian uses exact-action, one-use, short-lived authorization capabilities; ambiguous acknowledgements are never retried.
- Human resume and pre-DISENGAGE confirmation use Windows WebAuthn with user verification. No password, voice or AI fallback exists. Secure enrollment, trusted display and recovery remain blocking implementation requirements.
- Every enabled operation needs a tested FREEZE cancellation class. Unclassified and OUTCOME_UNKNOWN operations remain disabled.
- Guardian's Session 0 launch prototype may investigate CreateProcessAsUserW for fixed AppContainer binaries using only privileges already present. No service privilege grant or fallback to LocalSystem, Task Scheduler or a privileged broker is allowed.
- SQLite is only a transactional store. Production authority requires authenticated records, protected CNG key custody and a separate HKLM monotonic revision/digest anchor; mismatches fail closed.

These decisions resolve policy ambiguity, not technical acceptance. Guardian remains non-production until the real restricted service, cross-session process binding, protected key/anchor, emergency authentication, process containment, integrated same-user red team, independent review and Windows 11 owner acceptance are complete. All protected operations remain disabled.


### Guardian human authorization and persistence design references

- Human resume and pre-DISENGAGE confirmation: see docs/GUARDIAN_WEBAUTHN_DESIGN.md. The WebAuthn credential and trusted display path are not implemented; protected transitions remain disabled.
- Authenticated persistence and anti-rollback: see docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md. The current SQLite adapter remains a transactional reference only; CNG signing, audit chain, protected HKLM anchor and Windows ACL acceptance are not implemented.


### Guardian process-launch containment checkpoint — 2026-12-14

Both the generic WindowsJobSupervisor.launch() reference path and its AppContainer launch path now use PROC_THREAD_ATTRIBUTE_JOB_LIST to associate the suspended child with the supervisor's Job Object during CreateProcessW, verify membership from the retained process handle, and only then resume. The generic path also registers retained process/thread handles before resume and retains unresolved cleanup handles. This removes the deterministic post-return/pre-assignment interval from the generic path. It does not resolve creator termination while CreateProcessW is in progress, establish complete process-creation mediation, or prove non-process resource release. The supervisor remains a reference adapter, not wired into the production Guardian controller/service. See docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md §14.


### Guardian WebAuthn challenge lifecycle foundation — 2026-12-14

guardian/webauthn_challenge.py now provides a pure in-memory, fail-closed challenge ledger for RESUME and DISENGAGE. Challenges bind purpose/runtime/epoch/revision/state/request/confirmation digest, expire after 60 seconds, are one-use, recheck the current snapshot before and after an injected verifier, and rate-limit invalid assertions. The ledger is not wired into GuardianController and does not implement the native Windows WebAuthn API, credential enrollment, assertion verification, trusted UI or durable lockout. Protected transitions remain disabled until those gates pass.


### Authenticated persistence key ACL status — 2026-12-14

The CNG signer now requires an explicit Guardian service SID plus a distinct maintenance SID for protected principal checks. It verifies a protected DACL, exact two-principal allow-list and owner identity. It does not validate ACE access masks or prove provider-specific KSP signing-only permissions; its status field is key_acl_principals_verified. Key provisioning, protected HKLM anchor, SQLite integration and Windows 11 access-mask acceptance remain open. See docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md.


### Authenticated persistence reference adapter — 2026-12-14

guardian/authenticated_sqlite_repository.py provides a reference implementation of signed SQLite state/audit records with an injected external monotonic-anchor CAS interface. It fails closed on tampering, stale writers, anchor mismatch and ambiguous commit. It is not the production repository: protected HKLM anchor, provisioned CNG key custody, Windows ACLs, crash recovery, GuardianController integration and owner Windows 11 acceptance remain mandatory.


### Authenticated SQLite prototype validation — 2026-12-14

Hosted run [49339805688](https://github.com/thupra0/JARVIS/actions/runs/49339805688) passed 17/17 jobs, including 212 focused Guardian smoke tests and 833 Python 3.15 full-suite tests. The reference adapter is validated against synthetic signer/anchor test doubles only. No protected HKLM anchor, CNG key provisioning/access-mask verification, GuardianController integration or Windows 11 owner acceptance exists.


### Windows registry monotonic-anchor adapter — 2026-12-14

guardian/windows_registry_anchor.py provides a fail-closed adapter for an already-provisioned HKLM monotonic anchor. It uses a random Global named mutex for cross-process compare-and-swap, RegFlushKey and readback. It never creates registry keys or changes ACLs. The Guardian and maintenance identities must be distinct NT SERVICE SIDs. Current descriptor checks are principal-only, not access-mask verification. Production provisioning, actual token/ACL validation and Windows 11 crash/recovery acceptance remain open.
