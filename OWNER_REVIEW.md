# JARVIS — Owner Review Brief

- Branch: `chatgpt/guardian-production-hardening`
- Prepared: 2026-12-14
- Status: **Guardian policy choices delegated/selected; implementation and acceptance gates remain open**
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

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Require a fresh Windows WebAuthn assertion with user verification and a separate explicit confirmation before Guardian commits DISENGAGING. The challenge binds the exact transition, runtime and state epoch. No password, voice or AI fallback is permitted. Credential enrollment, assertion verification and trusted display remain implementation/acceptance gates. See DECISIONS.md §12.3 and docs/GUARDIAN_WEBAUTHN_DESIGN.md.

**Constraint retained:** after DISENGAGING starts, the current runtime cannot recover to RUNNING/FROZEN or cancel the shutdown.

### B2. Graceful shutdown and escalation

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Use a five-second cooperative shutdown window. Only after the production containment contract is proven may Guardian request termination through the exact retained Job Object/process handles. Use a ten-second initial verification window; if the required stopped/resource predicate is not independently proven, remain DISENGAGING and surface an incomplete/stalled state. Never treat a timeout or API success code as successful shutdown. See DECISIONS.md §12.5.

### B3. Interrupted-shutdown recovery

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** A persisted DISENGAGING state remains blocked after restart. Never restore the old runtime. Owner-authorized maintenance may create a new FROZEN runtime only after independent evidence proves required prior processes/resources are safe. Missing, corrupt, rolled-back or ambiguous state blocks recovery. See DECISIONS.md §12.5.

### B4. Persistence

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Keep SQLite for transactional state/audit, but require ECDSA P-256/SHA-256 record signatures through Windows CNG/KSP, an append-only audit chain and a separate protected HKLM monotonic revision/digest anchor. Any mismatch fails closed; no automatic backup rollback. See DECISIONS.md §12.6 and docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md. This is a design choice, not an implemented adapter.

### B5. FREEZE resume authentication

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Use Windows WebAuthn with user verification for FROZEN-to-RUNNING. No password, voice or AI fallback. Credential enrollment, public-key storage, trusted display, rate limiting and recovery remain unimplemented and block resume. See DECISIONS.md §12.3 and docs/GUARDIAN_WEBAUTHN_DESIGN.md.

### B6. Independent reviewer

**Status: UNCHANGED — no independent reviewer appointed.** Gemini supplied a one-off review of the Windows harness plan, but has not been appointed to an ongoing reviewer role.

## C. Technical blockers that are not owner preferences

These cannot be solved merely by choosing a folder or approving a test.

1. **Create-suspended → assign crash window:** Guardian can die after process creation returns but before Job Object assignment. A suspended child may remain outside the job.
2. **Creator dies inside CreateProcessW/JOB_LIST:** the public contract does not settle every outcome. T07-3 is record-only and finite trials cannot prove a guarantee.
3. **Complete descendant accounting:** Toolhelp snapshots and repeated zero samples are not exhaustive process-creation proof. If creation coverage is incomplete, the result is INCONCLUSIVE.
4. **JOB_LIST access/rollback uncertainty:** the local SDK header and actual Windows behaviour still need verification; no undocumented minimum access mask or multi-job rollback guarantee is assumed.
5. **Handle-transfer implementation:** the T07-3/T07-5 driver protocols are design sketches. Their IPC framing, DuplicateHandle calls, handle lifetime and failure handling need implementation review before those tests can be approved.

Even after harness experiments, the production supervisor must meet the acceptance criteria in `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` and receive security review. No harness result alone makes JARVIS operationally ready.

## D. Current status — reconciled 2026-12-14

- Guardian transition-policy foundation and reference controller tests exist. Latest hosted run [49246407277](https://github.com/thupra0/JARVIS/actions/runs/49246407277) passed 14/14 jobs: 724 full-suite tests in each of 12 Python matrix jobs, Windows Job Object adapter/failure-path harnesses, the standard-user AppContainer probe, and the bounded credential sweep with isolated synthetic current/history detection and redaction tests.
- The hosted runner was Windows Server 2025, not the owner's Windows 11 laptop. The owner previously reported successful local harness commands, but those do not establish complete creator-death/descendant accounting or production process containment.
- Windows Job Object harness and process-supervision contract remain experimental/reference work. The production supervisor is not integrated into a real Guardian service and the complete containment contract is not accepted.
- PR #11 remains draft/open on chatgpt/guardian-production-hardening. main and chatgpt-work remain untouched; no merge is requested or performed.
- Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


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

**Approval boundary:** F2 approves Guardian's identity and deployment model only. F7 separately selects distinct Core/Executor AppContainer identities for offline prototyping; it does not approve production deployment, three Windows services, a broker design, a production installer, process DACL implementation, or any protected desktop/ERP operation. These require their own engineering evidence and Windows 11 acceptance.

### F3. IPC transport and server identity

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Windows local named pipes are the sole v1 transport, with first-instance creation, explicit DACL, remote-client rejection, mutual OS identity authentication and bounded authenticated framing. Endpoint squatting, remote access, stale endpoints, duplicate instances and cross-session operation remain implementation/acceptance gates. See DECISIONS.md §12.1.

### F4. Authorization capability and retry semantics

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Use exact-action, one-use, short-lived capabilities bound to Executor process/connection, operation, canonical target/parameter digest, request, runtime, epoch and expiry. Consume atomically before STARTED; never retry after an ambiguous acknowledgement. See DECISIONS.md §12.2.

### F5. Human authentication and emergency UI

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Use Windows WebAuthn with user verification for resume and pre-DISENGAGE confirmation; no password, voice or AI fallback. Credential enrollment, assertion verification, trusted display, lockout and recovery remain unimplemented and block enablement. See DECISIONS.md §12.3 and docs/GUARDIAN_WEBAUTHN_DESIGN.md.


### F6. FREEZE handling for already-started actions

**Question:** Once Guardian atomically closes the action gate and enters FROZEN, what cancellation/containment policy applies to each class of action that had already started?

**Status: DECIDED UNDER OWNER DELEGATION — 2026-12-14.** Every operation must declare CANCEL_BEFORE_SIDE_EFFECT, TERMINATE_AND_VERIFY, FINISH_TO_SAFE_POINT or OUTCOME_UNKNOWN. Current policy code defaults to OUTCOME_UNKNOWN and permits only CANCEL_BEFORE_SIDE_EFFECT; other classes remain disabled until their supervisor/evidence providers exist. See DECISIONS.md §12.4. This does not implement cancellation.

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

**Status: DECIDED FOR OFFLINE PROTOTYPING UNDER OWNER DELEGATION — 2026-12-14.** See DECISIONS.md §12.7.

Selected direction: investigate a dedicated Guardian-owned launch pipe and client-token duplication path, using CreateProcessAsUserW only for fixed, provisioned AppContainer binaries. Guardian must validate the kernel-reported client PID/session, owner SID, logon SID, active nonzero session, integrity/elevation state and token restrictions; revert impersonation immediately; create suspended with no inherited handles; assign the Job Object before resume; verify the exact AppContainer token/session/image; and retain the original process/thread handles.

**Privilege boundary:** do not grant SeImpersonatePrivilege, SeIncreaseQuotaPrivilege or SeAssignPrimaryTokenPrivilege to the Guardian service. Prototype only with privileges already present and enabled. If a required privilege or API precondition is absent, fail closed. LocalSystem, WTSQueryUserToken, Task Scheduler, a privileged broker and an untrusted bootstrap as an authority source are rejected v1 fallbacks.

The current AppContainer launcher correctly refuses Session 0. The pipe namespace resolver rebinds the API-returned path to the expected Executor session, and the server checks the connected client's actual session. These are not real cross-session service acceptance. The CreateProcessAsUserW + AppContainer SECURITY_CAPABILITIES + Job Object combination, desktop ACLs, service token privileges and exact process binding still require a disposable Windows 11 probe and security review.

**Approval boundary:** this decision authorizes offline code/probe development only. It does not authorize service installation, elevation, privilege assignment, Task Scheduler registration, system-wide security changes, real automation or ERP access. No protected operation may be enabled until the real Windows 11 multi-session acceptance and integrated same-user adversarial tests pass.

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


### F6 implementation checkpoint — 2026-12-14

The policy choice is selected in DECISIONS.md §12.4. GuardianOperationSpec now has an explicit freeze_policy field, defaults to OUTCOME_UNKNOWN, and rejects invalid values. GuardianActionPolicy denies unclassified and every policy other than CANCEL_BEFORE_SIDE_EFFECT; GuardianActionGateway refuses to construct with a registry containing unsupported policies. Synthetic tests cover missing/default classification, invalid policy names and unsupported TERMINATE_AND_VERIFY/FINISH_TO_SAFE_POINT. This is only an authorization-time deny gate. It does not implement cancellation, safe-point completion, Job Object termination or independent terminal evidence. Production operations remain disabled.


### F8 technical precondition clarification — 2026-12-14

Microsoft's CreateProcessAsUserW documentation states that the caller typically needs SeIncreaseQuotaPrivilege and may need SeAssignPrimaryTokenPrivilege, and that interactive launch on winsta0\default requires DACL changes to both the window station and desktop for the target user/logon session. These are not granted by the owner's F8 decision. The actual restricted service token privilege inventory and exact minimal desktop ACL design remain open. If the required privileges are absent, F8 requires fail-closed behavior and a new owner architecture decision; no API/broker/LocalSystem fallback is authorized.


### F5 challenge lifecycle implementation checkpoint — 2026-12-14

A pure in-memory GuardianWebAuthnChallengeLedger prototype now binds RESUME/DISENGAGE challenges to runtime, epoch, revision, state, request and confirmation-summary digest; enforces 60-second expiry, one outstanding challenge per purpose, one-use consumption, live snapshot rechecks and the selected five-attempt cooldown. Twenty-one synthetic tests are added to the focused Guardian smoke. This is not a native WebAuthn assertion verifier or trusted UI, is not wired into GuardianController, and does not authorize either transition. Windows Hello/FIDO2 integration, credential storage, trusted display and Windows 11 same-user spoof testing remain blocking.


### F5 challenge lifecycle hosted validation — 2026-12-14

Hosted run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438) passed 17/17 jobs. The focused Guardian smoke passed 152 tests, including 21 challenge-ledger tests; the Python 3.15 full suite passed 797 tests. Native WebAuthn, credential storage, trusted display, durable attempt guard and Windows 11 acceptance remain unimplemented and blocking.


### Authenticated persistence key ACL checkpoint — 2026-12-14

CNG key ACL principal checks now require exactly the Guardian service SID and an explicitly configured distinct maintenance SID; SYSTEM is not implicitly trusted. The code only verifies protected DACL structure/principals, not ACE access masks or provider-specific KSP permissions. The field is deliberately named key_acl_principals_verified. Do not treat it as proof of signing-only access or production key custody. Windows 11 access-mask validation and key provisioning remain blocking.


### Authenticated SQLite prototype hosted validation — 2026-12-14

Hosted Windows run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937) passed 17/17 jobs. Focused Guardian smoke passed 187 tests; Python 3.15 full suite passed 833 tests. The repository prototype uses a synthetic HMAC signer and in-memory anchor interface only. Protected HKLM anchor, CNG key provisioning/access-mask acceptance, crash/power-loss and backup recovery, GuardianController wiring and owner Windows 11 acceptance remain blocking.


### HKLM anchor adapter checkpoint — 2026-12-14

A reference WindowsRegistryAnchorStore now opens an already-provisioned HKLM key, serializes anchor CAS through a random Global mutex, flushes the hive and reads back the written value. It does not create keys or modify ACLs. Both Guardian and maintenance identities must be distinct NT SERVICE SIDs; interactive user SIDs are rejected. Current security-descriptor validation checks principals/owner/protection only, not registry/mutex ACE masks. Owner-approved provisioning, exact ACL rights, real Windows 11 service-token tests and crash/recovery acceptance remain blocking. No machine changes were performed.
