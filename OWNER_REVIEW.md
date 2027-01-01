# JARVIS — Owner Review Brief

- Branch: `work` (renamed from `chatgpt-work` on 2026-12-31)
- Prepared: 2026-12-08
- Status: **Partially approved; remaining owner decisions and execution gates remain open**
- This file contains choices for the human owner. Explicitly approved choices are marked below; all other choices remain open. No unapproved choice is inferred.
- Engineering documentation and static review may continue without these decisions. Harness implementation, process experiments and GuardianController implementation remain gated as described below.
- Note (2026-12-31): the line above and parts of §D and §E predate later work. Read them with "Status reconciliation — 2026-12-09", the later §F entries and §G. No approval is added or changed by this note.

## A. Windows Job Object harness choices

### A1. Harness folder

**Proposal:** `spikes/windows_job_object/`

- Keeps experimental code outside `guardian/` production code.
- Keeps it outside `tests/`, so ordinary `python -m unittest discover -s tests` does not run Windows process experiments automatically.
- Makes it easier to delete/archive the spike without affecting production modules.

**Owner decision (2026-12-08): APPROVED.** Use `spikes/windows_job_object/`.

### A2. Test-result storage

**Proposal:** keep machine-specific runtime results outside Git at `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\`; commit only a short human-reviewed summary if useful.

- Avoids committing PIDs, local paths, machine build details and transient logs.
- The harness plan does not require committing raw JSONL reports.

**Owner decision (2026-12-08): APPROVED.** Keep raw runtime results outside Git at `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\`; commit only a reviewed summary if useful.

### A3. Default Python interpreter

**Proposal:** use the base Python interpreter for dummy workers by default; compare it with the venv interpreter in T07-4.

- The workers use only the standard library.
- This avoids assuming the venv launcher has no extra process layer.
- The comparison test records whether the process tree or job membership differs.

**Owner decision (2026-12-08): APPROVED.** Use the base Python interpreter by default; retain the planned venv comparison in T07-4.

### A4. Supported Windows versions

**Choice:** Windows 11 only, or Windows 10 and Windows 11.

- The plan's JOB_LIST method requires Windows 10 / Server 2016 or later.
- Supporting both desktop versions requires evidence on both; a successful test on one build does not establish support on the other.
- T00-1 and T00-3 first record the actual Windows build and installed SDK.

**Owner decision (2026-12-08): APPROVED.** Windows 11 is the initial target. Do not claim broader Windows support without testing each claimed version. Record the actual Windows build and SDK before experiments.

### A5. Optional and race tests

No optional/race test is approved yet. Decide each individually after reviewing its preconditions and recovery steps.

| Test | What it examines | Main caution |
|---|---|---|
| T04-5 | Negative control: an intentionally inherited Job Object handle can defeat last-handle-close | Deliberately creates a handle-leak condition; isolated control only |
| T04-6 | Assignment racing with job termination | Concurrent process-control calls; child must never resume without confirmed membership |
| T05-7 | Nested Job Object assignment | Characterisation only; does not decide production watchdog design |
| T06-5 | WMI-created process outside normal job inheritance | Uses a separate process-creation route and reports an escape; not a containment solution |
| T07-3 | Creator interruption around process creation | Record-only; no finite trial count proves an API guarantee |
| T07-5 | Runner forcibly terminated during cleanup | Requires a separate driver that duplicates worker handles from the runner using the driver's retained runner-process handle; the runner is not given PROCESS_DUP_HANDLE access to the driver. Recovery must be verified |

### A6. Stage-by-stage approval

Approval of the four setup defaults above is **not** approval to implement the harness or execute any stage.

| Stage | What it does | Approval boundary |
|---|---|---|
| Stage 0 | Environment/build/SDK-header inspection and structure checks; no harness Job Object and no dummy process | Local-machine run still needs explicit approval |
| Stage 1 | Implements bounded dummy worker, journal and dry-run cleanup discovery; creates harmless dummy processes but must not terminate them | Requires separate approval |
| Stage 2 | Creates Job Objects and launches/assigns processes using the two candidate methods | Requires separate approval |
| Stages 3–6 | Inheritance, termination, assignment-failure injection and breakaway tests | Each stage requires approval before it runs |
| Stage 7 | Race and interpreter comparisons | Each optional/race test requires separate approval |
| Stage 8 | Report and review only | No process-control experiment; review required before any design conclusion |

**Owner decision:** no stage is approved yet. Approve stages individually before any local-machine execution.

**Hosted-CI clarification (2026-12-20):** GitHub Actions run `50590961010` executed the repository's existing Windows Job Object reference tests and harnesses on hosted Windows runners. This is not approval for, or execution of, the owner-gated local harness stages 0–8, optional/race tests, native IPC A0–A8, service installation or owner-laptop experiments. Those gates remain unchanged.

## B. Guardian product-policy decisions

These are separate from harness setup. The harness choices do not decide Guardian behaviour.

### B1. DISENGAGE confirmation

**Selected under owner delegation (2026-12-20):** require the exact typed phrase DISENGAGE JARVIS plus a fresh Guardian-verifiable Windows Hello assertion, bound to runtime and epoch. Confirmation expires after 60 seconds; it may be cancelled only before DISENGAGING. See §G and the complete decision catalogue.

**Constraint already approved:** confirmation is required before shutdown begins; after DISENGAGING starts, the current runtime cannot recover to RUNNING/FROZEN or cancel the shutdown.

### B2. Graceful shutdown and escalation

**Selected under owner delegation (2026-12-20):** 15 seconds cooperative shutdown, then bounded termination only for independently verified Guardian-owned containment-job workers, followed by a 5-second terminal-evidence window. Otherwise remain DISENGAGING and surface stalled status. See §G.

**Reference implementation update (2026-12-20):** `WindowsJobSupervisor` now exposes a bounded 15-second cooperative-drain wait (the Guardian coordinator must send the cooperative stop first), a serialized termination request, and a maximum 5-second post-termination evidence phase. The termination deadline is shared across retries and `close()`; it cannot be extended by repeated calls. It reaps direct process/thread handles before querying Job Object active-process accounting, so untracked descendants must also exit. Query failure, timeout or unresolved handles never count as success; the Job Object handle is retained. Hosted Windows CI run `50590961010` passed 12/12 jobs, including the adapter and failure-path harnesses. **Not yet wired into the production Guardian shutdown coordinator/service; creator-death, external-handle and owner-machine acceptance remain open.**

**Constraint already approved:** a timeout or unresponsive worker must never be treated as successful shutdown. If termination cannot be verified, Guardian remains DISENGAGING.

### B3. Interrupted-shutdown recovery

**Selected under owner delegation (2026-12-20):** restart in recovery-only mode; remain action-disabled and preserve DISENGAGING until integrity, anti-rollback, process, action-outcome, identity and human-authentication evidence passes. Only then may a new runtime enter FROZEN. Never auto-resume RUNNING. See §G.

**Constraint already approved:** startup fails closed; it must not silently resume normal automation or pretend the prior shutdown completed.

**Reference state-machine implementation update (2026-12-20):** `GuardianController.recover_interrupted_shutdown()` now requires a separate Guardian-owned human authorizer and recovery coordinator. It refuses queued, in-flight or unresolved actions; binds evidence to the exact old runtime ID, epoch and persisted revision plus a proposed new runtime ID; requires recovery-only mode, worker/descendant termination, released handles, closed launch gate, integrity/anti-rollback, old capability/session invalidation and fresh Core/Executor identities/peer authentication. On complete evidence it atomically commits a new FROZEN runtime at the next epoch and leaves startup recovery required/action gate closed. Hosted Windows run `50594175934` passed 12/12 jobs and 813 full-suite tests per job. **Production Windows Hello authorizer, recovery evidence provider, anti-rollback/key custody and owner-machine acceptance remain unimplemented.**

### B4. Persistence

**Selected under owner delegation (2026-12-20):** SQLite with atomic state/audit transactions, keyed integrity and tamper-evident audit, OS-protected keys, restrictive ACLs, an external anti-rollback anchor, authenticated backups and a restore drill. If a trustworthy anchor is unavailable, production actions remain disabled. See §G.

**Constraint already approved:** missing, corrupt or ambiguous state fails closed.

### B5. FREEZE resume authentication

**Selected under owner delegation (2026-12-20):** Windows Hello with a fresh nonce-bound assertion for normal FROZEN-to-RUNNING. No fallback to the DISENGAGED master recovery password; verifier unavailability leaves Guardian FROZEN. Durable bounded rate limiting is required. See §G.

**Constraint already approved:** FROZEN-to-RUNNING requires explicit human authorization verified by Guardian; Core/AI cannot authorize it.

### B6. Independent reviewer

**Policy selected under owner delegation (2026-12-20):** an independent human security reviewer is mandatory before production protected actions; AI review is supplemental only. The owner must still appoint the actual human reviewer.

**Current status:** Gemini supplied a one-off review of the Windows harness plan, but has not been appointed to an ongoing reviewer role. No reviewer is currently appointed.

## C. Technical blockers that are not owner preferences

These cannot be solved merely by choosing a folder or approving a test.

1. **Create-suspended → assign crash window:** Guardian can die after process creation returns but before Job Object assignment. A suspended child may remain outside the job.
2. **Creator dies inside CreateProcessW/JOB_LIST:** the public contract does not settle every outcome. T07-3 is record-only and finite trials cannot prove a guarantee.
3. **Complete descendant accounting:** Toolhelp snapshots and repeated zero samples are not exhaustive process-creation proof. If creation coverage is incomplete, the result is INCONCLUSIVE.
4. **JOB_LIST access/rollback uncertainty:** the local SDK header and actual Windows behaviour still need verification; no undocumented minimum access mask or multi-job rollback guarantee is assumed.
5. **Handle-transfer implementation:** the T07-3/T07-5 driver protocols are design sketches. Their IPC framing, DuplicateHandle calls, handle lifetime and failure handling need implementation review before those tests can be approved.

Even after harness experiments, the production supervisor must meet the acceptance criteria in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` and receive security review. No harness result alone makes JARVIS operationally ready.

## D. Current status

> Historical (noted 2026-12-31): written on 2026-12-08. A Job Object reference adapter, harnesses and `GuardianController` have since been implemented (see "Status reconciliation — 2026-12-09" and §B).

- Guardian transition-policy foundation exists; the owner reports all 17 transition tests passed on Windows. This is not Windows process-supervision evidence.
- Windows Job Object research and test plans are documentation only; no harness code or Job Object experiment has run.
- The process-supervision contract is a design draft, not owner-approved or implemented.
- `main` remains untouched. No merge is requested by this brief.


## E. Browser and school-ERP pilot decisions — future gate

These choices are not required to continue offline design and synthetic testing. They must be resolved before any real ERP pilot. No credentials or school account details should be placed in this file.

> Noted 2026-12-31: §G (G-14, G-15), selected on 2026-12-20, supersedes the OPEN labels in E2–E5 where it addresses the same question. ERP origin, school/ERP permission, profile creation and pilot approval remain open.

### E1. ERP origin and permission

**Proposal:** owner supplies the exact official HTTPS origin only when a real pilot is being considered; verify school policy and ERP terms permit supervised read-only automation first.

**Status: OPEN.** No ERP origin has been requested or configured. If policy/terms prohibit automation, use a manual user-driven workflow.

### E2. Browser profile

**Recommendation:** use a dedicated JARVIS browser profile with no unrelated accounts, extensions or saved passwords.

**Status: OPEN.** The profile-isolation capability of the selected browser-control technology must be reviewed before choosing. Attaching to an existing personal profile is not approved by default.

### E3. Temporary document retention

**Recommendation:** per-task temporary directory, minimal retention, user-visible cleanup behaviour, no Git commits or ordinary debug logging of school documents.

**Status: OPEN.** Exact retention and cleanup policy must be selected before downloading real school documents. Do not claim secure deletion unless it is technically demonstrated.

### E4. Remote AI processing of school documents

**Recommendation:** no full school document or raw ERP page sent to a remote AI provider by default; prefer local extraction and minimum-necessary excerpts.

**Status: OPEN.** Any remote processing requires an explicit privacy/data-flow decision and review of what student information may be present.

### E5. Browser-control technology

**Status: OPEN.** First perform a capability/security survey. Compare profile isolation, credential exposure, debugging interfaces, permission granularity, download controls, update/security model, resource use and ₹0 compatibility. Do not install extensions, enable remote debugging or connect a real ERP as part of the survey.

### E6. Real pilot scope

**Recommendation:** read-only, user-present, one configured ERP origin, one task at a time. No form submissions, registration, RSVP, uploads, record changes, payments or account changes.

**Status: OPEN.** A real pilot requires separate explicit owner approval after the technical and school-policy gates pass.



## F. Guardian IPC and local-process trust decisions

These questions must be resolved before a production GuardianController or IPC implementation. The transport-neutral requirements are in `docs/GUARDIAN_IPC_THREAT_MODEL.md`.

### F1. Same-user attacker scope

**Question:** Must JARVIS defend against malicious software already running as the same Windows user, or is the initial threat model limited to accidental bugs, untrusted model/page content and unauthorized clients without same-user code execution?

**Status: OWNER DECISION ACCEPTED — 2026-12-11.** The owner explicitly requires JARVIS to defend against malicious software already running as the same standard Windows user. Same-user malware is in scope. This does not silently expand the threat model to local administrators, kernel compromise, or arbitrary code execution inside Guardian itself. Three processes under one Windows account are not automatically isolated. Do not claim protection until the selected OS-enforced boundary is demonstrated by adversarial tests.

### F2. Guardian privilege and deployment model

**Owner decision (2026-12-12): APPROVED.**

- Guardian runs as a Windows service under the dedicated virtual service identity `NT SERVICE\\JARVISGuardian` with a restricted service SID.
- The one-time installation and initial configuration may request administrator approval. This is installation consent only; Guardian must not run with a broad administrator or LocalSystem token during normal operation.
- After a crash or machine restart, Guardian starts in `FROZEN`. No automation or protected action is enabled until the owner explicitly authorizes recovery through Guardian.
- Updates and uninstall are owner-authorized maintenance operations. They use a separate, narrowly scoped elevated maintenance process with an audit trail. Uninstall requires explicit owner approval.

**Approval boundary:** this decision approves Guardian's identity and deployment model only. It does not select or approve the Core/Executor identity mechanism, three Windows services, AppContainer, a broker design, a production installer, process DACL implementation, or any protected desktop/ERP operation. These require their own engineering evidence and, where applicable, owner review.

### F3. IPC transport and server identity

**Owner decision (2026-12-19): APPROVED.** Windows named pipes are approved as JARVIS's selected IPC transport, subject to the security constraints and acceptance gates in `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`.

Implementation direction: continue the existing Windows named-pipe implementation, subject to the constraints and acceptance matrix in `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`.

Reasons: the current prototype already uses first-instance local named pipes, explicit DACLs, `PIPE_REJECT_REMOTE_CLIENTS`, server/client OS-token verification, exact process/session binding, HMAC framing and one-use action authorization. Windows named pipes provide the most direct service-oriented Windows path among the compared candidates. AF_UNIX and RPC remain viable alternatives, but neither has a JARVIS identity/endpoint prototype or acceptance suite.

This approval selects the transport candidate only. It does not approve production deployment or protected actions. The current prototype's same-user, availability, logon-SID, installed-service and Session 0 limitations remain open and must pass their acceptance gates.

### F4. Authorization capability and retry semantics

**Policy selected under owner delegation (2026-12-20):** bind to exact authenticated Executor process and connection, request/action ID, operation/schema, canonical target/parameters, Guardian runtime, state epoch, expiry and one-use ID. Consume atomically before STARTED/side effect. Never automatically retry an ambiguous action; reconcile with trusted evidence. Implementation and acceptance remain open.

**Reference implementation update (2026-12-20):** the capability ledger already binds each one-use grant to principal ID, connection ID, request ID, operation ID, canonical action digest, Guardian runtime, state epoch and monotonic expiry; consumption/reservation is serialized before STARTED and the Executor client consumes its copy before sending, so no retry is possible after an ambiguous send. The Windows IPC handshake now derives the versioned Executor principal ID from the OS-verified user/AppContainer SIDs, integrity, AppContainer flag, PID, process-creation time and session ID. The connection ID remains independently random per session. Hosted Windows run `50591946174` passed 12/12 jobs, including the new process-identity binding tests and 797 full-suite tests per job. **Production identity provisioning, installed-service/Session 0 acceptance, handle duplication/inheritance analysis and the full zero-side-effect matrix remain open.**


### F5. Human authentication and emergency UI

**Policy selected under owner delegation (2026-12-20):** Windows Hello with a fresh nonce-bound Guardian-verifiable assertion for normal RESUME and DISENGAGE authentication; DISENGAGE additionally requires the exact typed phrase DISENGAGE JARVIS and a 60-second pre-transition confirmation expiry. The DISENGAGED master recovery password remains exclusive to DISENGAGED recovery. Implementation remains open.


### F6. FREEZE handling for already-started actions

**Question:** Once Guardian atomically closes the action gate and enters FROZEN, what cancellation/containment policy applies to each class of action that had already started?

**Policy selected under owner delegation (2026-12-20):** per-operation cancellation contract. FREEZE closes the gate immediately, revokes unused grants, cancels queued work and sends cooperative cancellation. Force termination is allowed only for independently verified Guardian-owned contained workers. Otherwise preserve in-flight/outcome-unknown status. No operation lacking a tested policy may be enabled.

**Implementation update (2026-12-20, chatgpt-work):** GuardianBoundExecutor now registers a cancellation event for each active dispatch. FREEZE, SHUTDOWN, fail-closed control deduplication and local close signal all active events. The dispatcher propagates cancellation through its normal ExecutionContext checkpoint path; operation handlers must checkpoint before/after side effects. This is cooperative only and does not preempt blocking or non-cooperative code. The in-flight cancellation regression passed in hosted Windows matrix run 50588866915 (12/12 jobs). Operation-specific safe points, cancellation-latency bounds and independent terminal evidence are still required before any operation is enabled.

**Registry contract update (2026-12-20):** `OperationSpec` now requires a `CancellationContract` for registration. It declares a cancellation mode, named unique safe points, a positive maximum safe-point interval no greater than the operation timeout, and escalation. `TERMINATE_CONTAINED_JOB` is accepted only for `CONTAINED_PROCESS`; unsupported or missing contracts are rejected. Terminal evidence is mandatory, timeouts remain outcome-unknown, and rollback cannot be claimed. Hosted Windows run `50593150456` passed 12/12 jobs and 803 full-suite tests per job. **This is metadata/registry enforcement only:** the runtime still needs to enforce named safe points and latency, propagate per-operation cancellation, and provide independent terminal evidence. No real operation is registered.


**Safe interim constraint:** issue FREEZE immediately; do not wait for an Executor acknowledgement before closing the authorization gate. Revoke outstanding unused authorizations and classify already-started work separately. Do not claim rollback or successful cancellation without evidence. Do not enable an operation with unbounded or undefined in-flight cancellation behaviour. Record the operation-specific policy and verification evidence before enabling that operation.


## F. Status reconciliation — 2026-12-09 (no new owner decisions)

Some earlier status text in this brief predates the current source tree. This reconciliation records implementation facts only; it does not change or expand any owner approval.

- A standalone reference adapter now exists at `guardian/windows_job.py`.
- Standalone Windows adapter and failure-path harnesses now exist under `tools/windows_job_harness/`.
- The owner reported that both harness commands passed on their Windows 11 machine. That is owner-reported evidence, not an independent review or a complete process-containment proof.
- The adapter is not wired into GuardianController. Creator-death windows, complete process-creation/descendant accounting, external process creation routes, authenticated process identity, and production shutdown evidence remain unresolved.
- The approval in §A for setup defaults still does **not** approve any additional local harness stage or optional/race test. No such approval is inferred here.
- The current operational verdict remains NOT READY FOR DESKTOP AUTOMATION OR REAL ERP ACCESS.


## F7. Core/Executor identity prototype direction

**Owner delegation decision (2026-12-12): APPROVED FOR PROTOTYPING.** The owner explicitly delegated selection of the safest engineering direction to the assistant and instructed that this trust must not be misused. The selected first prototype is **distinct AppContainer identities for Core and Executor**, while retaining Guardian as the already-approved restricted Windows service identity `NT SERVICE\\JARVISGuardian`.

- Create separate, stable AppContainer profiles and distinct package SIDs for Core and Executor.
- Give each role zero optional capabilities by default; add only individually justified capabilities after review.
- Guardian must authenticate the actual OS token identity on each connection and bind the role to the provisioned package SID. A caller-supplied role string, PID, executable path, shared secret or protocol label is not sufficient.
- Keep the production operation registry empty and protected actions disabled until the isolation, IPC, key-provisioning and compatibility gates pass.
- Treat the interactive broker, if required, as untrusted and narrowly typed. It must not become a generic command, shell, filesystem or process proxy.
- Preserve the same-user malware threat model in §F1. AppContainer is a prototype direction, not proof that same-user malware cannot open, inject into, duplicate handles from, or impersonate the target process. Process-object DACLs, handle inheritance, launch races, endpoint ACLs and server authentication require independent tests.
- Test whether desktop automation, browser control, child-process management, file selection and required networking can work without broadening capabilities. If they cannot, keep the affected operation disabled and revisit the architecture rather than weakening isolation silently.

**Approval boundary:** this authorizes offline design, harmless disposable probes and synthetic tests of distinct AppContainer identities. It does not authorize production deployment, installation of services, elevation, enabling real automation, access to ERP/school accounts, or any test that changes system-wide security settings. No three-service topology or broad broker authority is approved.

**Acceptance gate:** the prototype must demonstrate distinct OS token SIDs and expected integrity levels; deny cross-role process/handle access under a same-user standard-token attacker; authenticate both IPC directions; reject role confusion, endpoint squatting, replay and stale authorization; and fail closed on Guardian loss. Hosted CI is supplemental. Windows 11 local adversarial evidence is required before any production-readiness claim.

## F8. Authenticated IPC session lifetime and key rotation

**Policy selected under owner delegation (2026-12-20):** one-hour absolute lifetime in addition to the idle deadline and bounded message count. Expiry closes the session and requires a fresh OS-authenticated reconnect and HMAC handshake; no in-session rekey in protocol v1. Revoke unused grants, cancel work not yet STARTED, retain started/ambiguous work as in-flight/outcome-unknown and never automatically retry.

**Implementation update (2026-12-20, chatgpt-work):** the reference code now enforces the absolute deadline in the authenticated multiplexer (reads, writes, requests and queued dispatch), binds a server-created monotonic expiry to the authenticated Executor connection, clamps one-use grant TTL to that session, and rejects capability issue/consume, RESERVED-to-STARTED and Executor completion receipts after expiry. A sequential `serve_forever()` accept loop with bounded retry delay and stop-event handling is also implemented. Fresh reconnection uses a new OS-authenticated client/session; no automatic action retry is added.

**Hosted validation completed (2026-12-20):** GitHub Actions safety-core run 50588866915 passed 12/12 Windows jobs: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each. Each job passed the focused Guardian/IPC/Executor tests, compileall, the full 786-test JARVIS suite and the existing hosted Windows Job Object/AppContainer harness steps. Full-history secret scan run 50588866875 also passed. These are hosted Windows CI results, not owner-laptop or installed-production-service acceptance.

**Still incomplete:** integrated client-session recreation/orchestration, independent reconciliation of already-STARTED actions after session loss, SCM service hosting, interruptible native handshake waits, persistent first-instance pipe availability, and owner Windows 11 acceptance. This remains prototype-level.

**Latest hosted validation (2026-12-20):** run `50594521845` passed 12/12 Windows jobs (Python 3.11–3.14 × 3), with 813 full-suite tests per job. The suite includes absolute-lifetime expiry/non-refresh tests and service-loop tests. On disconnect/expiry, the gateway removes pending pre-STARTED requests and revokes unused grants; actions that crossed STARTED remain in-flight for trusted reconciliation, and the Executor client does not automatically retry. This validates the reference policy, not production client recreation or installed-service acceptance.


## G. Technical design decisions selected under owner delegation — 2026-12-20

The owner explicitly delegated selection of the best technical design defaults to ChatGPT on 2026-12-20. The following decisions supersede earlier OPEN labels in this brief where they address the same question. They do not approve production deployment, protected actions, gated native tests, service installation, elevation, ERP access or a merge to main.

| ID | Selected default | Remaining implementation / approval gate |
|---|---|---|
| G-01 / F8 | 1-hour absolute authenticated IPC session lifetime in addition to idle/message caps; expire by closing and requiring fresh OS-authenticated reconnect/HMAC handshake; no in-session rekey in v1. Cancel unstarted work, retain started work as in-flight/outcome-unknown, revoke grants, never auto-retry. | Reference enforcement and regression tests passed hosted Windows matrix run 50588866915 (12/12). Integrated client recreation, trusted started-action reconciliation, SCM hosting and owner Windows 11 acceptance remain open. |
| G-02 / F4 | One-use grant bound to exact Executor process/role and connection, request ID, operation/schema, canonical target/parameters, Guardian runtime, epoch and expiry; atomic consumption before STARTED/side effect. Lost/ambiguous response is never automatically retried. | Production OS identity, IPC, durable reconciliation and real operation semantics. |
| G-03 / F6 | Per-operation FREEZE policy. Immediate gate closure, unused-grant revocation, queued cancellation and cooperative in-flight cancellation. Force termination only for independently verified Guardian-owned contained workers. | Operation-specific contracts, cancellation and terminal-evidence tests. |
| G-04 / B5/F5 | Windows Hello for normal FROZEN-to-RUNNING, via fresh nonce-bound Guardian-verifiable assertion. No fallback to the DISENGAGED recovery password; failure leaves FROZEN. Durable bounded rate limiting. | Interactive broker, cryptographic verifier and Windows acceptance. |
| G-05 / B1 | Exact typed phrase DISENGAGE JARVIS plus fresh Windows Hello assertion; 60-second expiry/cancel window before DISENGAGING. | Guardian-controlled UI/broker and production auth. |
| G-06 / B2 | 15-second cooperative shutdown, bounded termination only for verified Guardian-owned job members, then 5-second independent terminal-evidence window. Otherwise remain DISENGAGING. | Reference WindowsJobSupervisor implements the 15s wait and shared 5s evidence deadline with active-process accounting; production coordinator/service wiring, creator-death/handle-theft/escape analysis and owner Windows 11 acceptance remain open. |
| G-07 / B3 | Interrupted DISENGAGING restarts recovery-only/action-disabled. Preserve state; only enter a new FROZEN runtime after integrity, anti-rollback, process, action-outcome, identity and human-auth evidence. Never auto-enter RUNNING. | Reference controller recovery state machine and typed evidence contract implemented/hosted-tested; production Windows Hello authorizer, recovery coordinator/evidence providers, protected storage and owner Windows 11 acceptance remain open. |
| G-08 / B4 | SQLite with atomic state/audit, keyed integrity/tamper-evident audit, OS-protected keys, restrictive ACLs, external anti-rollback anchor, authenticated backups and restore drill. No trusted anchor means no production actions. | DPAPI/service ACL, TPM/anchor feasibility, backup and restore acceptance. |
| G-09 / B6 | Independent human security review mandatory before production protected actions; AI review is supplementary. | Owner appoints the actual human reviewer; none is currently appointed. |
| G-10 | No new native Windows test stage approved by this delegation. | A0-A8 and Job Object stages remain individually owner-gated. |
| G-11 | Core uses bounded DAG plans, not unrestricted agent loops; Guardian authorizes each side-effecting node independently. | Scheduler and integration are not implemented. |
| G-12 | Provider-neutral, local/free-first AI routing; no paid API or mandatory provider; external providers optional and data-flow constrained; Guardian remains AI-independent. | Provider adapters and resource measurements. |
| G-13 | Executor remains empty-by-default with typed, narrow operations only; no generic shell/arbitrary script; per-operation schema, target, approval, cancellation, retry and evidence contract. | Production registry remains empty until security gates pass. |
| G-14 | Playwright and dedicated JARVIS browser profile for a future prototype; no personal-profile attachment or remote-debugging port. First possible pilot is read-only, user-present, one origin, one task at a time. | Exact origin, school permission, profile creation and pilot approval remain open. |
| G-15 | No raw school/ERP documents or student data sent to remote AI by default; local/minimal extraction; per-task temporary storage and cleanup after verified output. | External disclosure, if ever needed, requires separate per-task confirmation. |
| G-16 | Push-to-talk first; separate immediate FREEZE control; local/offline speech preferred; wake-word/background listening deferred. | Voice implementation and false-activation/resource tests. |
| G-17 | Local, minimal, task-scoped memory; persistent facts require explicit save; never store credentials or sensitive school records as memory. | Memory implementation and retention controls. |
| G-18 | HUD and Guardian scan remain deferred until real Core/Executor components, integrity baselines and remediation policy exist. | No HUD work authorized. |
| G-19 | PR-based release governance, required relevant CI, no force-push/deletion, full-history secret scan, traceability and rollback evidence. | GitHub API observation 2026-12-31: `main` is protected by active `JARVIS-main-protection` ruleset; it blocks deletion/non-fast-forward and requires PRs, but requires 0 approvals, no required reviewers and no status checks. `work` is unprotected. | **PARTIAL / OPEN.** Owner must decide required human approvals/reviewers and CI checks; decide whether to protect `work`. No settings changed. |

The full rationale, constraints, implementation status and ordered worklist are in docs/JARVIS_COMPLETE_OWNER_DECISION_CATALOGUE_2026-12-20.md.

### Deliberately still open

- Appointment of the actual independent human reviewer.
- Exact ERP origin and confirmation that school policy/ERP terms permit automation.
- Each individual native Windows test-stage approval.
- Owner-laptop Windows 11 acceptance.
- Production service installation/elevation and protected-action enablement.
- Complete the main ruleset with owner-approved required human approvals/reviewers and required CI checks; decide whether `work` should be protected; any main integration.
- Verification that the target machine supports a trustworthy anti-rollback anchor.
- Creation of a real browser profile, login or ERP access.

These are real-world identity, external permission, machine access, or privileged-operation gates; the general design delegation does not silently authorize them.


## H. TPM-backed key custody and anti-rollback acceptance gates

**Engineering proposal (2026-12-31):** `docs/GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md` recommends a TPM-backed CNG key for wrapping the Guardian integrity key and a TPM 2.0 NV counter as a possible monotonic anchor. This is a feasibility direction only. No provider, TPM index, key or provisioning workflow is approved or implemented.

### H1. Read-only target-device capability inventory

**Status: NOT APPROVED / NOT RUN.** Requires explicit owner approval before any owner-laptop commands. Scope must be read-only and limited to identifying TPM presence/model/firmware and Windows TPM provisioning state, CNG Platform Crypto Provider availability/properties, and TBS/command-profile capability. No key creation, TPM index definition, TPM writes, owner-auth retrieval/change, TPM clear, registry policy changes, service installation, elevation or DACL changes.

### H2. Disposable TPM NV-counter feasibility experiment

**Status: NOT APPROVED / NOT RUN.** Requires separate explicit owner approval after the read-only inventory and a reviewed recovery plan. Any experiment must use one disposable, non-production NV index only; verify authorization, read/increment/readback, no-orderly semantics, `TPMA_NV_NO_DA` behavior with a random 256-bit auth value, TPM lockout resistance, response-loss handling, service-identity access and same-user denial. Do not use or create a production Guardian index. Do not clear the TPM, change owner/platform authorization, retain TPM owner authorization, modify TBS policy, or alter machine-wide TPM settings. Stop if the supported provisioning authority is unavailable.

### H3. Production key/anchor provisioning

**Status: NOT APPROVED.** Creating the service-scoped TPM key, setting key DACLs, creating the production NV index, provisioning its authorization, installing the Guardian service or changing protected storage ACLs each require their own explicit approval and acceptance plan. A missing TPM/provider/anchor must not trigger software fallback or automatic key/anchor regeneration.

### H4. Loss and recovery

TPM clear, replacement, firmware identity change, missing key or missing/mismatched counter means the prior trust domain cannot be silently restored. Preserve the old database/backups as evidence, keep Guardian unavailable/action-disabled, and require a separately reviewed owner-authenticated recovery or new trust-domain ceremony. The DISENGAGED master recovery password is not a storage-key or anti-rollback recovery key.

**No approval is inferred** from the 2026-12-31 autonomous engineering delegation. The owner retains final authority over native machine tests and production provisioning.


## I. Open pull-request and independent-review status — 2027-01-01

The following branches are review candidates only. None is approved for merge into `main`, and no independent human reviewer has been appointed.

| PR | Scope | Hosted evidence | Current disposition |
|---|---|---|---|
| [#29](https://github.com/thupra0/JARVIS/pull/29) | Session 0 Executor launch boundary | Earlier safety-core 12/12 and secret scan passed on its recorded head | Draft; 5 commits behind current `work`; refresh and rerun before review. Independent human security review required. |
| [#32](https://github.com/thupra0/JARVIS/pull/32) | Full action-identity correlation for lifecycle audit | Recorded safety-core 13/13 and full-history scan passed | Draft; current base; independent human security review required. |
| [#33](https://github.com/thupra0/JARVIS/pull/33) | Typed monotonic-anchor adapter, HKLM byte-CAS backend and native descriptor inspector | Safety-core 13/13 and full-history scan passed on latest documented branch head | Draft; no installer/provisioning, TPM anti-rollback acceptance or production Guardian wiring. Independent human security review required. |
| [#34](https://github.com/thupra0/JARVIS/pull/34) | Challenge-digest binding in standalone in-memory reconciliation reference | Safety-core 13/13 and full-history scan passed on source/test snapshot; later changes are continuity documentation only | Draft; no durable repository/controller integration; no operational recovery blocker is cleared. |

Repository state observed: `main` remains at `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf`; `work` remains the integration base at `090c82f0b9b35979d2ff584ef4bf5313989d3711bb7dd41964249853951cc06a`. The two histories remain substantially divergent (work 2,518 commits ahead and 22 behind main). No merge, force-push, branch deletion or ruleset change was performed.

The hosted Windows CI evidence does not satisfy the independent human review requirement and does not replace owner-laptop Windows 11 acceptance. No actual HKLM key, ACL, mutex, TPM object or Guardian service was provisioned or modified.


### PR #33 native mutex handle follow-up

The current PR #33 code/test head is `72400b9c599afcfd14f208660cadba796ecfc23111ba1bed87e59daa4274bde9`. It replaces the full-access CreateMutexW/OpenMutexW downgrade sequence with CreateMutexExW requesting only the required mutex access mask. Hosted Windows safety-core CI [53138102690](https://github.com/thupra0/JARVIS/actions/runs/53138102690) passed 13/13 jobs; inspected Python 3.13 run 1/3 passed 1,031 full-suite tests including the native mutex DACL/wait/release test; full-history scan [53138102559](https://github.com/thupra0/JARVIS/actions/runs/53138102559) passed. No real HKLM key, Guardian service identity, service installation or owner-machine state was touched.


### PR #33 limited-access mutex verification — final code/test head

The current code/test head is `06b0285645cee52e5a7120aba050284edb02589cd2ef94ca20d1ed6e1d4c954c`. Hosted Windows safety-core CI [53138597337](https://github.com/thupra0/JARVIS/actions/runs/53138597337) passed 13/13 jobs; inspected Python 3.13 run 1/3 passed 1,031 full-suite tests. The native mutex test verifies the protected DACL, wait/release behavior and that `SetKernelObjectSecurity` fails with `ERROR_ACCESS_DENIED` through the returned limited handle. Full-history secret scan [53138597340](https://github.com/thupra0/JARVIS/actions/runs/53138597340) passed. This is a disposable hosted Local mutex, not owner-machine or installed-service acceptance.


### PR #33 supplemental static finding — 2027-01-02

An AI-assisted review of exact head `764aa7e350ff6e04e0d049d491286e455b64fe29cc198316c03e619cad51f9f7` found the default native registry descriptor-inspector contract mismatch (four returned fields versus five unpacked by the store). The finding was posted as a COMMENT review with an inline note. A REQUEST_CHANGES review could not be submitted because the connected GitHub identity is the PR author. The feature branch now contains a consumer correction and Windows-only default-composition regression. Hosted safety-core CI is pending; independent human security review remains unappointed and owner Windows 11 acceptance remains open. This is not production approval.


## J. Supplemental AI review checkpoint — 2027-01-02

AI-assisted review comments were posted to the five open Guardian PRs. These comments are technical supplements only and do not appoint or substitute for an independent human security reviewer.

- PR #29: no source-level bypass found in the bounded Session 0 guard diff. The code proves same nonzero session as creator, not that the session is currently active or has an interactive desktop. PR remains 5 commits behind work; no cross-session broker exists.
- PR #32: no blocking defect identified in the inspected full-identity lifecycle paths. It overlaps the later durable reconciliation work in PR #35; do not integrate both independently.
- PR #33: default native registry descriptor-inspector defect found and corrected on its feature branch. Final hosted safety-core CI passed 13/13 jobs and full-history Gitleaks passed. This does not verify a provisioned HKLM key, real service identity, TPM anchor or production deployment.
- PR #34: duplicate challenge_digest dataclass annotation noted; branch remains an in-memory reference and does not provide durable controller integration.
- PR #35: supplemental review found no blocking defect in the inspected reference integration path; bounded-history capacity follow-up is tracked in issue #36.

The owner has not appointed an independent human reviewer. Owner Windows 11 acceptance, trusted human authentication, service/IPC production composition, key custody and nonrollbackable anchor acceptance remain open. No protected actions are approved.
