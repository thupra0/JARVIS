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
- Do not claim that already-started side effects were rolled back or terminated. A per-operation cancellation/containment policy was selected on 2026-12-20 (`OWNER_REVIEW.md` §F6, `DECISIONS.md` §13). The Executor reference runtime requests cooperative cancellation; safe-point enforcement and independent terminal evidence remain open.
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

The controller's repository, human authorization verifier, action-runtime registry, `FreezeCoordinator`, `ResumeCoordinator`, `ShutdownCoordinator` and shutdown-evidence provider are typed dependency interfaces. A duplex Windows named-pipe/HMAC prototype now carries both Executor action lifecycle messages and Guardian-initiated FREEZE/RESUME/SHUTDOWN control messages. The Guardian service host requires the exact same `GuardianIpcControlCoordinator` instance to own all three controller ports, rejects action traffic until that peer has completed the current freeze/resume handshake, and forces a fresh session back to FROZEN when the Guardian was RUNNING. The Executor client uses one receive pump and serialized writes; its runtime starts FROZEN and binds control transitions and action grants to the Guardian runtime ID and state epoch. This remains a prototype, not an installed SCM service or a production trust boundary. A SQLite reference repository implements transactional state-plus-audit compare-and-swap and explicit FROZEN initialization; it is not selected or wired into the default assembly because authenticated integrity, anti-rollback and Windows ACL protection remain unresolved. The controller therefore fails closed when persisted state is missing/unreadable or storage is unhealthy. A previous RUNNING/FROZEN record is loaded into FROZEN with an incremented epoch; a persisted DISENGAGING record remains blocked after restart; DISENGAGED remains terminal.

The controller supports bounded metadata-only action intake, but does not expose dequeue, dispatch or execution. A reference in-memory capability ledger now issues short-lived one-use grants bound to an Executor connection assertion, request, operation, canonical digest, epoch and runtime ID. Consuming a grant atomically reserves the action in Guardian's bounded in-flight registry before the caller receives success. A trusted adapter must later report the operation's actual terminal state with the same Executor identity, request, original epoch and runtime ID. This prevents shutdown verification from overlooking a reserved operation and rejects stale completion from an earlier Guardian runtime.

The Guardian action gateway and authenticated Executor channel have a prototype OS-identity/HMAC handshake. The duplex protocol maps `ACTION_AUTHORIZE`, `ACTION_EXECUTE`, `ACTION_ABORT` and `ACTION_COMPLETE` to explicit success/denial response allowlists, while `CONTROL_FREEZE`, `CONTROL_RESUME` and `CONTROL_SHUTDOWN` are independently correlated. Request IDs may be reused across distinct action phases but not for the same phase on one session. The Executor reference runtime dispatches only synthetic read-only test operations and invokes its handler only after a valid Guardian `ACTION_STARTED` response and a still-open local control gate. A FREEZE closes the Executor admission gate and rejects queued/new work; an already-entered handler is asked to cancel cooperatively at its checkpoints but is not forcibly cancelled, and remains in-flight until its terminal outcome is reconciled. DISENGAGED is terminal in the Executor runtime. This prototype is not a production trust boundary: the default Guardian and Executor operation registries remain empty, production key provisioning is unresolved, and no real desktop or mutating action is enabled. Production authorization remains disabled until installed-service identity, cross-session transport, key custody, persistence, containment and operation-specific terminal evidence are independently reviewed.

Resume uses a two-phase peer handoff over the authenticated duplex channel: Guardian first ensures the current FREEZE gate was acknowledged, then verifies the human and commits RUNNING while keeping its local action gate closed. It opens that gate only after the current Executor runtime/epoch acknowledges RESUME and audit persistence succeeds. A failed or stale handoff cannot reopen either gate. On a new peer session, readiness is reset; the service synchronizes the current FROZEN/terminal state or forces a running Guardian into FROZEN. The service rejects action requests until the exact peer acknowledges the fresh RESUME. This acknowledgement proves protocol acceptance only, not that a compromised Executor process has no malicious work.

### Duplex Guardian↔Executor IPC invariants

- The service creates one authenticated local named-pipe session after the OS identity handshake. The same session carries Guardian controls and Executor action requests; the multiplexer has one reader, serialized writes, a bounded dispatch queue, bounded pending requests, a total inbound-message budget and a bounded receive deadline. The generic multiplexer supports a configurable bounded worker pool, but the Guardian service uses one inbound worker so ACTION_AUTHORIZE/EXECUTE/ABORT/COMPLETE handlers preserve per-connection request order; correlated control responses are still handled by the reader thread. Both authenticated pipe endpoints combine a per-channel close signal with their owner-specific stop event for handshake and active-session overlapped reads/writes. Channel close cancels sibling I/O and waits for send/receive operations to drain before releasing the pipe handle. The service revokes the authenticated Executor connection before closing the old multiplexer, checks that the initial Guardian freeze was actually applied, and treats revocation/detach/channel-close failures as fatal. It also waits for previous reader/handler threads to exit before accepting another session; a worker-drain timeout permanently disables further accepts for that service instance. Client-side error handling never calls the server-only DisconnectNamedPipe API; native Windows cancellation and handle-lifetime acceptance remains open.
- The normal service constructor refuses to run without a `GuardianIpcControlCoordinator` that is the exact same object supplied to the controller's FREEZE, RESUME and SHUTDOWN ports. The action-only synchronous compatibility mode is retained only as an explicit test/legacy option and is not the normal service path.
- Each new authenticated Executor session resets peer readiness. If Guardian is RUNNING, the service forces a Guardian FREEZE; if already FROZEN, it resynchronizes the current epoch; if DISENGAGING/DISENGAGED, it sends terminal shutdown control. The service returns `ACTION_DENIED` until the current peer has acknowledged the authenticated resume handoff.
- Executor starts with its local action gate closed. FREEZE is monotonic by runtime ID and epoch, RESUME must name the exact prior frozen epoch, reused control request IDs with changed content are rejected, and DISENGAGED cannot return to RUNNING.
- The Guardian's one-use action capability and `ACTION_STARTED` boundary remain authoritative. The Executor local gate is additional defense; it does not replace Guardian authorization.
- FREEZE prevents new/queued Executor handler entry, but does not claim to terminate an already-entered handler. Guardian tracks in-flight work and must not resume until terminal completion or explicit recovery. No forced cancellation or rollback is implied.
- Loss of the Guardian connection now signals cooperative cancellation to in-flight Executor handlers (commit `6e29841`). It does not preempt non-cooperative code, and native acceptance remains open.
- The current protocol and CI tests use fake/in-memory channel callbacks for end-to-end composition. They do not prove real SCM service startup, Session 0 ↔ interactive-session transport, installed-service DACLs, logon-SID endpoint scoping, key provisioning/rotation/revocation, sustained flood resistance, endpoint-squatting resistance or emergency responsiveness under load.
### Crash behaviour and persistence

- Persist state changes and shutdown progress safely through a repository that atomically commits state and audit events.
- A persisted DISENGAGING or DISENGAGED state must never cause automatic entry into RUNNING on restart.
- If Guardian crashes or the machine restarts during DISENGAGING, the controller leaves the new instance DISENGAGING and blocks finalization unless `recover_interrupted_shutdown()` receives human authorization and complete recovery evidence; it does not infer that prior termination succeeded. The production authorizer and evidence providers are not implemented.
- Missing, corrupt or ambiguous state leaves the action gate closed and the controller unavailable.
- A SQLite reference repository now exists in `guardian/sqlite_repository.py` with transactional state-plus-audit commits and explicit FROZEN initialization. It is not selected or wired into the default assembly because it lacks authenticated integrity, anti-rollback, hardened Windows ACLs and an approved first-install/recovery workflow. See `docs/GUARDIAN_STORAGE_DESIGN.md`.
- The storage design was selected on 2026-12-20 (`DECISIONS.md` §13). `guardian/authenticated_sqlite.py` is a reference implementation that depends on key-provider and monotonic-anchor interfaces; no production implementation of either exists. Key custody, a trustworthy anti-rollback anchor, file ACLs, first-install initialization and backup/restore remain to be implemented and accepted.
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

Executor-created child processes must be tracked and contained where possible. A Windows Job Object supervisor reference adapter and a disposable AppContainer launch/process-object prototype exist. Their exact production configuration, child-process inheritance, breakaway behaviour, creator-death handling, complete descendant accounting and termination verification remain open. Guardian must not declare DISENGAGED while a required process remains alive or its termination is unverified. A standalone reference adapter now exists in `guardian/windows_job.py`. It creates a process suspended, assigns it to a Job Object before resuming, retains process handles, and exposes membership, wait, termination and close operations. It is not wired into GuardianController and does not close the creator-death window, prove complete descendant accounting, establish authenticated process identity, or provide production shutdown evidence. Separate adapter and failure-path harnesses live under `tools/windows_job_harness/` and are outside normal unit-test discovery. The design acceptance requirements and evidence limits remain in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`.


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


## 11. Security threat model and explicit exclusions

The approved initial threat model includes malicious software already running under the same standard Windows user account as JARVIS. A shared user SID, session ID, PID, executable path, command line, caller-supplied role label or shared secret is not proof of a trusted Guardian/Core/Executor identity. The OS-enforced role boundary must be demonstrated by adversarial tests before protected actions are enabled.

The following are explicit exclusions from this initial user-mode threat model: local-administrator compromise, kernel compromise and arbitrary code execution inside Guardian itself. These exclusions are limitations, not evidence that the remaining threat model is already satisfied. The owner-approved scope is recorded in `DECISIONS.md` §9 and `OWNER_REVIEW.md` §F1.


## 12. Delegated technical design defaults — 2026-12-20

The owner delegated selection of the best technical design defaults to ChatGPT on 2026-12-20. The complete decision catalogue is in `docs/JARVIS_COMPLETE_OWNER_DECISION_CATALOGUE_2026-12-20.md`; formal decisions are in `DECISIONS.md` §13.

### Human authentication and emergency lifecycle
- Normal FROZEN-to-RUNNING authentication uses a fresh nonce-bound Windows Hello assertion verified by Guardian. If the verifier is unavailable, remain FROZEN.
- DISENGAGE requires the exact typed phrase DISENGAGE JARVIS plus a fresh Guardian-verifiable Windows Hello assertion bound to runtime and epoch. The confirmation expires after 60 seconds and can be cancelled only before DISENGAGING.
- DISENGAGED master recovery remains a separate credential and cannot be used for normal RESUME.
- Cooperative DISENGAGE shutdown has a 15-second initial window. Bounded termination is allowed only for independently verified Guardian-owned contained workers, followed by a five-second evidence window. Otherwise remain DISENGAGING.
- Interrupted DISENGAGING starts recovery-only and action-disabled. It can reach a new FROZEN runtime only after state/audit integrity, anti-rollback, process, action-outcome, identity and human-authentication evidence passes.

### IPC and action lifecycle
- Authenticated sessions have a one-hour absolute lifetime in addition to the existing idle/message bounds. Expiry requires a fresh OS-authenticated reconnect and HMAC handshake; no in-session rekey is planned for protocol v1.
- One-use authorization binds exact Executor process/role and connection, request, operation/schema, canonical target/parameters, Guardian runtime, state epoch and expiry. Consumption is atomic before STARTED/side effect.
- A lost or ambiguous action response is never automatically retried.
- FREEZE uses per-operation cancellation contracts. The authorization gate closes immediately, unused grants are revoked, queued work is cancelled and cooperative cancellation is requested. Unknown outcomes remain in-flight/outcome-unknown; force termination is limited to verified contained JARVIS workers.

### Persistence
- SQLite remains the selected transactional state/audit base, but production requires keyed integrity, tamper-evident audit, OS-protected keys, restrictive service ACLs, an external anti-rollback anchor, authenticated backups and a restore drill.
- If a trustworthy anti-rollback anchor cannot be established on the target machine, protected actions remain disabled.

### Core, Executor and user-facing capabilities
- Core uses bounded DAG proposals, not unrestricted autonomous loops. Guardian authorizes every side-effecting node.
- AI provider routing is provider-neutral and local/free-first. No paid API or mandatory provider is allowed; Guardian and emergency controls remain independent of provider availability.
- Executor remains empty-by-default and uses narrow typed operations. No generic shell, arbitrary scripts or unrestricted process launch.
- Push-to-talk is the initial voice mode; wake-word/background listening is deferred. Voice transcription is untrusted input and never human authorization.
- Application memory is local, minimal and task-scoped; persistent facts require explicit user-visible save.
- Playwright with a dedicated JARVIS browser profile is the selected future prototype direction. No personal-profile attachment or remote-debugging port. Any real ERP pilot remains separately gated, read-only, user-present and single-origin.
- Raw school/ERP documents and student records are not sent to remote AI by default.
- HUD and Guardian scan remain deferred.

These are design defaults only. They do not enable operations, approve native test stages, authorize service installation/elevation, permit ERP access, appoint an independent reviewer, change branch protection or authorize a merge. Guardian remains NOT PRODUCTION-READY.


### Durable action-reconciliation audit substrate — 2027-01-02

The SQLite reference schema now has version 4 typed audit metadata for human-reviewed action reconciliation. Reconciliation events bind the original runtime ID, request ID, operation ID, action epoch and canonical action digest; approved dispositions also carry an opaque authorization ID. The SQLite transaction requires an exact matching durable action-start event and rejects duplicate approved dispositions. The authenticated SQLite reference adapter includes the new fields in its audit-chain HMAC. Historical v1–v3 records are migrated by adding nullable columns; old events are not rewritten or back-filled.

OUTCOME_UNKNOWN remains in durable unresolved-action reconstruction even after an administrative disposition. Authorization denial never clears an action. GuardianController now exposes a recovery-only `reconcile_action(request_id=...)` path. It retrieves the exact durable action identity, refuses actions still present in the in-flight registry, requires independent operation-specific terminal evidence and a Guardian-owned human authorization bound to the current runtime/revision, then rechecks state and identity before the atomic audit append. Only an observed success/failure disposition removes the exact action from the in-memory unresolved set. Missing providers, unknown evidence, ambiguous IDs, stale/expired authorization and persistence failures remain fail-closed. The typed provider contracts are dependency seams only: no production evidence provider, trusted Windows Hello reconciliation UI or authorization adapter is wired. See `docs/GUARDIAN_CONTROLLER_RECONCILIATION.md`. The SQLite and authenticated SQLite adapters still require production OS key custody, a non-rollbackable anchor and hardened service ACLs. No protected action is enabled.
