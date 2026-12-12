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

The controller's repository, human authorization verifier, action-runtime registry, `FreezeCoordinator`, `ShutdownCoordinator` and shutdown-evidence provider are typed dependency interfaces. The controller has explicit immediate FREEZE notification and graceful DISENGAGE notification handoffs, but no real IPC/component notifier exists. A SQLite reference repository implements transactional state-plus-audit compare-and-swap and explicit FROZEN initialization; it is not selected or wired into the default assembly because authenticated integrity, anti-rollback and Windows ACL protection remain unresolved. The controller therefore fails closed when persisted state is missing/unreadable or storage is unhealthy. A previous RUNNING/FROZEN record is loaded into FROZEN with an incremented epoch; a persisted DISENGAGING record remains blocked after restart; DISENGAGED remains terminal.

The controller supports bounded metadata-only action intake, but does not expose dequeue, dispatch or execution. A reference in-memory capability ledger now issues short-lived one-use grants bound to an Executor connection assertion, request, operation, canonical digest, epoch and runtime ID. Consuming a grant atomically reserves the action in Guardian's bounded in-flight registry before the caller receives success. A trusted adapter must later report the operation's actual terminal state with the same Executor identity, request, original epoch and runtime ID. This prevents shutdown verification from overlooking a reserved operation and rejects stale completion from an earlier Guardian runtime.

These are in-process reference primitives, not an authenticated Executor channel. The AuthenticatedExecutorConnection object is only an identity assertion until the selected Windows IPC/OS role boundary constructs it. No operation dispatcher or side-effect execution is implemented. Production action authorization remains disabled until role identity, canonicalization, transport, capability key custody and Executor execution semantics are reviewed.

Resume now has a two-phase peer handoff: Guardian first ensures the FREEZE gate was acknowledged, then verifies the human and commits RUNNING while keeping its local action gate closed. It opens that gate only after a current ResumeCoordinator acknowledgement and successful audit persistence. A failed or stale handoff cannot reopen the gate. The coordinator is a typed port only; no authenticated IPC receiver exists.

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

Before each protected user-requested action, Executor must obtain fresh authorization directly from Guardian. It must fail closed if Guardian is unavailable, denies the action, or the authorization is stale. Core-supplied approval data is not a substitute for Guardian authorization. Requests and queues must be bounded so flooding cannot exhaust the laptop's memory. The IPC trust boundary and unresolved Windows identity assumptions are documented in `docs/GUARDIAN_IPC_THREAT_MODEL.md` (design draft only; no IPC implementation exists).

Executor-created child processes must be tracked and contained where possible. Windows Job Objects are a candidate mechanism; their exact configuration, child-process inheritance, breakaway behaviour and termination verification require testing on the target Windows environment. Guardian must not declare DISENGAGED while a required process remains alive or its termination is unverified. A standalone reference adapter now exists in `guardian/windows_job.py`. It creates a process suspended, assigns it to a Job Object before resuming, retains process handles, and exposes membership, wait, termination and close operations. It is not wired into GuardianController and does not close the creator-death window, prove complete descendant accounting, establish authenticated process identity, or provide production shutdown evidence. Separate adapter and failure-path harnesses live under `tools/windows_job_harness/` and are outside normal unit-test discovery. The design acceptance requirements and evidence limits remain in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`.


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
8. After Core and Executor foundations exist, implement and validate the deferred Guardian HUD health/security scan.
9. Add voice and desktop capabilities.
10. Add AI collaboration features.

## 9. Safety Principle

No AI model may override Guardian, authentication, permission enforcement or emergency controls. Safety-critical enforcement must be local, explicit, testable and fail closed.

## 10. Deferred Guardian HUD health and security scan

The HUD is planned to include an owner-triggered **Ask Guardian to scan** control for Core and Executor. This is a deferred feature: do not implement the HUD control or scan pipeline until the Core and Executor foundations exist.

The intended scan is a read-only assessment of component health, source/configuration, dependencies, expected process identity and containment, approved build/file integrity, runtime anomalies, suspicious code indicators and policy violations. Exact checks depend on the components and evidence available when this workstream begins.

Security boundaries for the future feature:

- Guardian owns scan admission, scope and result recording. Core and Executor cannot self-certify or suppress findings.
- Perform parsing and analysis in a separate, constrained, read-only scanner worker. Do not parse or execute untrusted source/content inside the privileged Guardian service.
- Bind each report to exact component/build or source snapshot identities; record coverage, timestamp, findings, severity, evidence and limitations.
- Incomplete coverage must be reported as **INCONCLUSIVE**. "No findings" must never be presented as proof of safety or absence of malicious code.
- The scan button grants no remediation authority. File modification, deletion, quarantine, process termination or execution requires a separate owner-authorized and Guardian-authorized workflow.
- Scanning must not bypass FREEZE/DISENGAGE or open the action gate.

Detailed future requirements: `docs/GUARDIAN_HUD_SECURITY_SCAN.md`.
