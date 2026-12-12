# JARVIS — Owner Review Brief

- Branch: `chatgpt-work`
- Prepared: 2026-12-08
- Status: **Partially approved; remaining owner decisions and execution gates remain open**
- This file contains choices for the human owner. Explicitly approved choices are marked below; all other choices remain open. No unapproved choice is inferred.
- Engineering documentation and static review may continue without these decisions. The in-process Guardian reference/controller code and Windows Job Object harnesses now exist; production IPC, OS identity isolation, production process-supervision integration and any separately gated local experiments remain subject to the approvals and evidence described below.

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

- Guardian transition-policy and in-process controller/reference components exist; the owner has reported successful local test runs. These results do not establish production IPC, OS identity isolation or complete process-supervision evidence.
- Windows Job Object reference adapter and harness code now exist under `guardian/windows_job.py` and `tools/windows_job_harness/`. The owner has reported successful local runs of the adapter/failure-path harnesses. This is owner-reported evidence, not independent review or proof of exhaustive process containment.
- The production process-supervision contract remains a design draft; production integration, creator-death coverage, complete descendant accounting, authenticated process identity and trusted shutdown evidence remain unresolved.
- The original harness-folder preference in §A1 was `spikes/windows_job_object/`; the current harness files are under `tools/windows_job_harness/`. This is a documented implementation deviation, not an inferred owner approval to relocate or reorganize them.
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

### F2. Guardian privilege and service-installation model

**Owner decision: APPROVED — 2026-12-12.** The owner approved the recommended direction for all four F2 choices:

1. **Guardian runtime identity:** a dedicated virtual service identity, `NT SERVICE\JARVISGuardian`, with a restricted service SID. Guardian must not run as LocalSystem or hold a broad administrator token during normal operation.
2. **Installation:** one-time administrator approval may be used to install/register the service and configure its service and IPC ACLs. Administrator privileges are not used for ordinary Guardian runtime.
3. **Crash recovery:** Windows service recovery may restart Guardian, but recovery must fail closed. A recoverable normal startup enters **FROZEN** and requires fresh human authorization before RUNNING. If persisted state says DISENGAGING, preserve the interrupted-shutdown block; if it says DISENGAGED, preserve its terminal semantics; if state is missing, corrupt or ambiguous, remain unavailable/fail-closed. Never silently restore RUNNING or reuse prior authorizations.
4. **Updates and uninstall:** require an explicit owner-authorized maintenance process, elevated only for the narrowly required installation/maintenance steps, with an auditable record. Ordinary Core/Executor operation cannot update, replace or uninstall Guardian.

Core and Executor remain planned for distinct, minimally capable AppContainer identities, with a narrow untrusted per-user interactive broker. AppContainer compatibility and the same-user-malware boundary still require native Windows proof.

**Approval boundary:** this approves the architecture direction only. It does **not** authorize installing a service, changing the owner's machine, running new local experiments, enabling desktop actions, or claiming the boundary is implemented. The detailed service DACLs, service configuration protections, update-signing/verification, recovery mechanics and IPC identity proof remain engineering gates.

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


## G. Status reconciliation — 2026-12-09 (no new owner decisions)

Some earlier status text in this brief predates the current source tree. This reconciliation records implementation facts only; it does not change or expand any owner approval.

- A standalone reference adapter now exists at `guardian/windows_job.py`.
- Standalone Windows adapter and failure-path harnesses now exist under `tools/windows_job_harness/`.
- The owner reported that both harness commands passed on their Windows 11 machine. That is owner-reported evidence, not an independent review or a complete process-containment proof.
- The adapter is not wired into GuardianController. Creator-death windows, complete process-creation/descendant accounting, external process creation routes, authenticated process identity, and production shutdown evidence remain unresolved.
- The approval in §A for setup defaults still does **not** approve any additional local harness stage or optional/race test. No such approval is inferred here.
- The current operational verdict remains NOT READY FOR DESKTOP AUTOMATION OR REAL ERP ACCESS.
