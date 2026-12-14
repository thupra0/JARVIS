# JARVIS — Owner Review Brief

- Branch: `chatgpt-work`
- Prepared: 2026-12-08
- Status: **Partially approved; remaining owner decisions and execution gates remain open**
- This file contains choices for the human owner. Explicitly approved choices are marked below; all other choices remain open. No unapproved choice is inferred.
- Engineering documentation and static review may continue without these decisions. Harness implementation, process experiments and GuardianController implementation remain gated as described below.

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

## B. Guardian product-policy decisions

These are separate from harness setup. The harness choices do not decide Guardian behaviour.

### B1. DISENGAGE confirmation

Choose the Guardian-controlled confirmation interaction and its timeout/cancellation behaviour *before* entering DISENGAGING.

**Constraint already approved:** confirmation is required before shutdown begins; after DISENGAGING starts, the current runtime cannot recover to RUNNING/FROZEN or cancel the shutdown.

### B2. Graceful shutdown and escalation

Choose how long workers get to stop cooperatively, what escalation is permitted, and how a stalled shutdown is shown.

**Constraint already approved:** a timeout or unresponsive worker must never be treated as successful shutdown. If termination cannot be verified, Guardian remains DISENGAGING.

### B3. Interrupted-shutdown recovery

Choose the human-led startup procedure after Guardian crashes or Windows restarts during DISENGAGING.

**Constraint already approved:** startup fails closed; it must not silently resume normal automation or pretend the prior shutdown completed.

### B4. Persistence

Choose the state/log format, atomic-write strategy, and corruption-recovery procedure.

**Constraint already approved:** missing, corrupt or ambiguous state fails closed.

### B5. FREEZE resume authentication

Choose the human authentication method and failed-attempt lockout/recovery details.

**Constraint already approved:** FROZEN-to-RUNNING requires explicit human authorization verified by Guardian; Core/AI cannot authorize it.

### B6. Independent reviewer

Choose whether to appoint an independent reviewer and, if yes, which person/tool.

**Current status:** Gemini supplied a one-off review of the Windows harness plan, but has not been appointed to an ongoing reviewer role.

## C. Technical blockers that are not owner preferences

These cannot be solved merely by choosing a folder or approving a test.

1. **Create-suspended → assign crash window:** Guardian can die after process creation returns but before Job Object assignment. A suspended child may remain outside the job.
2. **Creator dies inside CreateProcessW/JOB_LIST:** the public contract does not settle every outcome. T07-3 is record-only and finite trials cannot prove a guarantee.
3. **Complete descendant accounting:** Toolhelp snapshots and repeated zero samples are not exhaustive process-creation proof. If creation coverage is incomplete, the result is INCONCLUSIVE.
4. **JOB_LIST access/rollback uncertainty:** the local SDK header and actual Windows behaviour still need verification; no undocumented minimum access mask or multi-job rollback guarantee is assumed.
5. **Handle-transfer implementation:** the T07-3/T07-5 driver protocols are design sketches. Their IPC framing, DuplicateHandle calls, handle lifetime and failure handling need implementation review before those tests can be approved.

Even after harness experiments, the production supervisor must meet the acceptance criteria in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` and receive security review. No harness result alone makes JARVIS operationally ready.

## D. Current status

- Guardian transition-policy foundation exists; the owner reports all 17 transition tests passed on Windows. This is not Windows process-supervision evidence.
- Windows Job Object research and test plans are documentation only; no harness code or Job Object experiment has run.
- The process-supervision contract is a design draft, not owner-approved or implemented.
- `main` remains untouched. No merge is requested by this brief.


## E. Browser and school-ERP pilot decisions — future gate

These choices are not required to continue offline design and synthetic testing. They must be resolved before any real ERP pilot. No credentials or school account details should be placed in this file.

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

**Status: OPEN.** Compare Windows named pipes, local sockets and supported RPC options. The selected design must authenticate both directions: clients verify they are talking to the real Guardian endpoint, and Guardian verifies client identity/role. Endpoint squatting, remote access, stale endpoints and duplicate Guardian instances must be addressed.

### F4. Authorization capability and retry semantics

**Status: OPEN.** The protocol must bind each one-use authorization to the exact Executor, operation, target, parameters, state epoch and expiry. Consumption must be atomic before the side effect. A lost response must not cause an unsafe automatic retry.

### F5. Human authentication and emergency UI

**Status: OPEN.** The existing FREEZE/DISENGAGE semantics remain owner-approved. The exact Guardian-controlled UI/authentication mechanism, resume authentication, DISENGAGE confirmation, lockout and recovery remain unresolved as listed in `DECISIONS.md`.


### F6. FREEZE handling for already-started actions

**Question:** Once Guardian atomically closes the action gate and enters FROZEN, what cancellation/containment policy applies to each class of action that had already started?

**Status: OPEN.** The approved immediate FREEZE semantics remain unchanged: close the gate immediately, cancel queued work, and block new actions. The current decisions do not define whether an already-started file operation, application launch, download, browser navigation or command is cooperatively cancelled, terminated, allowed to reach a safe point, or reported as outcome-unknown.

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


## F8. Session 0 to interactive-session process launch and binding

**Status: OPEN — no owner decision recorded.**

The approved Guardian identity in §F2 is a restricted virtual service account. `WTSQueryUserToken` requires LocalSystem plus `SeTcbPrivilege` and is not compatible with silently preserving F2. A more promising candidate is a dedicated launch pipe where Guardian impersonates a same-user interactive client, duplicates its primary token, validates the real user/session/integrity facts, and calls `CreateProcessAsUserW` for only the fixed AppContainer Executor. This could let Guardian retain the exact process handle without LocalSystem, but it may require `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege`, and possibly `SeAssignPrimaryTokenPrivilege`; the actual virtual service token has not been inspected. `CreateProcessAsUserW` also needs interactive desktop ACL review, and its AppContainer attribute combination needs Windows 11 acceptance. No such privilege or API use is approved yet.

The current AppContainer launcher correctly refuses Session 0. The pipe namespace resolver now rewrites the API-returned caller session to the expected Executor session, and the server checks the connected client's actual session. The service constructor and pipe factory reject Session 0. The service composition still expects a process instance derived from a supervisor-retained process handle; a service-owned `CreateProcessAsUserW` launch could preserve that property if approved and proven. A user-session bootstrap cannot prove a worker's identity by sending Guardian a PID, path, parent PID, role label, package SID or session ID.

Owner review is requested on these separate questions before production implementation:

1. May Guardian prototype the client-token launch pipe and `CreateProcessAsUserW` route for only fixed AppContainer Core/Executor binaries? If required privileges are absent, may the install-time maintenance process grant only the reviewed minimum set to the restricted virtual service account?
2. May the installation-time maintenance process register a protected Task Scheduler logon task, or must the owner manually start JARVIS from the desktop if the service-owned launch route is unavailable?
3. Which token restrictions, desktop ACL changes, and cross-session process-instance binding tests are required before acceptance?
4. Is a per-user logon-triggered bootstrap an acceptable fallback if Guardian cannot safely use the client-token route?
5. May a separate, narrowly scoped privileged session-launch broker be researched as a last resort, or is that category prohibited?

**No authority is granted by this section.** It does not approve service installation, elevation, LocalSystem, new privileges, a Task Scheduler task, a privileged broker, real automation or ERP access. F2 and F7 remain unchanged. See `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md`.

## G. Delegated security decisions — 2026-12-14

The owner has explicitly delegated the technical choices needed to advance Guardian to the assistant. The selected decisions are recorded in DECISIONS.md §12. This closes the policy-choice portion of F3, F4, F5, F6 and F8, but it does not close implementation or acceptance gates.

- F3 — DECIDED: Windows local named pipes; first-instance creation, explicit DACL, remote-client rejection, mutual OS identity authentication and bounded framing. Existing code remains a prototype.
- F4 — DECIDED: exact-action, one-use, short-lived capabilities bound to Executor process/connection, operation, canonical digest, request, epoch, runtime and expiry. Ambiguous acknowledgements are never retried.
- F5 — DECIDED: Windows WebAuthn with user verification for resume and pre-DISENGAGE confirmation; no password, voice or AI fallback. Credential enrollment, trusted display and recovery remain unimplemented and block enablement.
- F6 — DECIDED: each operation must declare CANCEL_BEFORE_SIDE_EFFECT, TERMINATE_AND_VERIFY, FINISH_TO_SAFE_POINT or OUTCOME_UNKNOWN. The last class is disabled; all unclassified operations are denied.
- F8 — DECIDED FOR OFFLINE PROTOTYPING: investigate Guardian-owned CreateProcessAsUserW with fixed AppContainer binaries and only already-present service-token privileges. Do not grant new privileges. If required privileges are absent, fail closed; no LocalSystem, Task Scheduler or privileged-broker fallback is authorized.
- B1/B2/B3/B4 — DECIDED AS DESIGN DEFAULTS: WebAuthn confirmation; five-second cooperative shutdown; bounded ten-second initial verification after an authorized termination request; interrupted DISENGAGING remains blocked; SQLite plus authenticated records and a separate protected monotonic anchor, with mismatch requiring owner-authorized recovery.
- B6 — UNCHANGED: no independent reviewer has been appointed.

These are assistant-selected choices under the owner's delegation, not implementation claims. No service installation, elevation, privilege change, local process experiment, protected operation or merge is authorized by this record. The full technical acceptance conditions and rationale are in DECISIONS.md §12.
