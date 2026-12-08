# JARVIS — Independent Security Audit (ChatGPT)

- Branch reviewed: `chatgpt-work`
- Reviewed branch tip: `275b28af4d330a25023ffd3914e3a330ae128f197914aec3b11f19b1a7f9fa9e`
- Review date: 2026-12-08
- Review type: static, read-only source and design review
- Status: **preliminary audit; not a runtime penetration test**
- Scope: Guardian state model/transitions/tests; project rules and decisions; process-supervision contract; browser/ERP workflow contract.
- Not reviewed in this pass: complete Windows harness plan, complete Windows process spike, full repository/history secret scan, dependency/build pipeline, runtime Windows behaviour.

## 1. Executive verdict

**NOT READY for production execution, process supervision, or real ERP automation.**

The current Guardian Python implementation is a pure state-transition policy function. It does not implement a Guardian controller, authentication, durable state, process creation, process containment, shutdown orchestration, or evidence collection. This is not itself a defect in the small module; the critical risk is treating the module as if it enforces the system's security requirements.

No confirmed exploitable runtime vulnerability is claimed by this static review. The findings below are readiness blockers and design gaps supported by the inspected source.

## 2. Findings

### JARVIS-AUD-001 — No enforcing Guardian controller exists in the reviewed implementation
- Severity: **Critical readiness blocker**
- Status: Confirmed absence in reviewed scope; not a demonstrated exploit.
- Evidence: `guardian/state.py` defines only the enum; `guardian/transitions.py` exposes a pure predicate accepting caller-supplied booleans. Project rules and decisions assign authority to Guardian, but the reviewed files do not provide an authenticated controller or protected action gateway.
- Risk: Any future caller that treats `human_authorized=True`, `disengage_confirmed=True`, or `shutdown_verified=True` as proof without independently establishing those facts can authorize a transition incorrectly.
- Required action: Do not connect this predicate directly to UI, Core, Executor, IPC, or process APIs. Design the controller/IPC trust boundary first. Authentication and confirmation must be verified by Guardian-owned code, not represented by caller assertions.
- Verification needed: controller threat model, IPC authentication/replay tests, unauthorized caller tests, concurrent request tests.

### JARVIS-AUD-002 — Shutdown completion has no implementation-grade evidence model yet
- Severity: **Critical readiness blocker**
- Status: Confirmed design gap.
- Evidence: Owner decisions require verified worker and tracked-child termination, cleanup, and fail-closed DISENGAGING behaviour. The pure transition predicate accepts one boolean `shutdown_verified`; it does not define or collect evidence.
- Risk: A future integration may collapse multiple independent predicates (process exit, descendants, handles/resources, cleanup, launch-gate closure) into one unsubstantiated boolean.
- Required action: Define a typed shutdown evidence record and an explicit verifier owned by Guardian. It must identify the complete expected process set, retain identity-safe handles, prove launch-gate closure and reconciliation of in-flight launches, distinguish process exit from resource cleanup, and preserve an INCOMPLETE/UNKNOWN result on uncertainty.
- Verification needed: missing process, untracked descendant, stale PID, inaccessible process, failed cleanup, timeout, Guardian crash, and evidence tampering tests.

### JARVIS-AUD-003 — Crash-safe persistence and startup recovery remain unresolved
- Severity: **High readiness blocker**
- Status: Confirmed unresolved owner/design requirement.
- Evidence: `DECISIONS.md` requires durable state, fail-closed handling of corrupt/missing state, and detection of interrupted DISENGAGING. It explicitly lists persistence format, atomic-write strategy, corruption recovery, and human-led startup procedure as unresolved.
- Risk: Restart could incorrectly enable automation after an interrupted or ambiguous shutdown if persistence semantics are improvised.
- Required action: Before controller implementation, specify authenticated/integrity-protected state records, atomic commit semantics, versioning, corruption handling, rollback/replay handling, and a startup state machine. Never automatically resume normal operation from persisted DISENGAGING or ambiguous state.
- Verification needed: power-loss simulations in a separately approved test environment, truncated/corrupt records, stale versions, replay, concurrent writes, and interrupted transitions.

### JARVIS-AUD-004 — Process launch/containment race remains a hard blocker
- Severity: **Critical readiness blocker**
- Status: Contract-level risk identified; not experimentally verified.
- Evidence: `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` requires containment before execution, one launch authority, serialized launch gate, and creator-death-window analysis. The reviewed implementation has no launch supervisor.
- Risk: A child may execute or create descendants before Guardian has established containment and recorded identity. Shutdown may race with in-flight process creation.
- Required action: Keep all process-supervision execution gated. Complete a documented launch protocol that closes creator-death windows, proves containment before resume, retains original handles, and reconciles all accepted launch requests before shutdown verification.
- Verification needed: harness stages and race/failure tests only after separate explicit owner authorization for each stage.

### JARVIS-AUD-005 — Browser/ERP integration is not implemented and must remain isolated
- Severity: **High readiness blocker for any ERP pilot**
- Status: Confirmed absence and documented gates.
- Evidence: `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md` describes a design only and explicitly states no adapter, ERP integration, credential manager, downloader, or real ERP access exists.
- Risk: Premature integration could expose credentials/session data, follow hostile redirects, allow prompt injection to expand actions, or perform unintended state-changing operations.
- Required action: Preserve synthetic/offline-only prototype boundary. Before any real pilot, complete exact-origin authorization, school-policy/terms review, dedicated profile and credential isolation, data retention/privacy decisions, local-first document processing, and explicit owner approval.
- Verification needed: synthetic prompt-injection, redirect/SSRF, malicious download, stale session, origin confusion, oversized document, conflicting notice, and emergency interruption tests.

### JARVIS-AUD-006 — The state module is policy logic, not a security boundary
- Severity: **High integration warning**
- Status: Confirmed by code and module documentation.
- Evidence: `is_transition_allowed` accepts booleans and the module docstring explicitly says those values are assertions, not proof. Python module-level objects can also be rebound by code with in-process access.
- Risk: In-process hostile or buggy code can bypass assumptions if the function is used as an authority boundary.
- Required action: Keep policy evaluation inside a narrowly controlled Guardian process; use authenticated IPC and OS isolation for other processes. Avoid exposing mutation-capable state authority to Core/Executor.
- Verification needed: unauthorized IPC, forged/replayed messages, import/module tampering assumptions, and process-boundary tests.

### JARVIS-AUD-007 — Project requirements need a traceable implementation/verification matrix
- Severity: **Medium**
- Status: Confirmed process improvement opportunity.
- Evidence: `DECISIONS.md`, Guardian contract and browser contract contain extensive requirements and unresolved decisions. The pure state tests cover transition combinations well, but do not establish system-level requirements.
- Risk: Documentation may be mistaken for implementation or test coverage; future contributors may close tasks without evidence.
- Required action: Maintain a matrix mapping each invariant/decision to implementation location, test ID, evidence, owner gate, and status (not implemented / designed / implemented / verified).
- Verification needed: CI should fail when required safety tests are missing or skipped; review checklist should reject documentation-only completion claims.

## 3. Positive controls observed

- The transition graph is immutable at the mapping/container level and uses strict enum and exact-bool validation.
- Tests exhaustively exercise all state pairs and all eight combinations of the three boolean guards.
- DISENGAGING has no recovery edge; DISENGAGED is terminal.
- Project decisions explicitly prohibit AI override of emergency controls and require fail-closed interrupted-shutdown handling.
- Browser contract explicitly rejects arbitrary browser control, real ERP access in the prototype, and remote processing of full school documents by default.
- The process-supervision contract correctly distinguishes termination request from verified shutdown.

These controls are useful foundations, but they do not substitute for a controller, operating-system isolation, or runtime evidence.

## 4. Required order of work

1. Complete independent static review of the entire pinned source set, including the complete Job Object harness plan and Windows spike.
2. Build the requirement-to-test traceability matrix.
3. Resolve owner decisions required for a controller design; do not invent security-critical policy.
4. Design Guardian controller and authenticated IPC without launching processes.
5. Define durable state and crash-recovery semantics.
6. Define typed shutdown evidence and launch-gate reconciliation.
7. Only then prepare implementation proposals and separate approvals for each Windows experiment stage.
8. Keep browser/ERP work synthetic and offline until all pilot gates are explicitly approved.

## 5. Explicit non-claims

- This report does not claim a successful exploit against a running JARVIS system.
- No Windows process or Job Object experiment was run.
- No real ERP or credentials were accessed.
- No full repository/history secret scan was performed.
- No test suite was executed during this audit.
- No production Guardian controller or browser adapter was found in the reviewed files; this statement is limited to the inspected scope.

## 6. Review evidence

Files directly inspected in this pass:
- `PROJECT_RULES.md`
- `DECISIONS.md`
- `guardian/state.py`
- `guardian/transitions.py`
- `tests/test_guardian_transitions.py`
- `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`
- `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md`

Branch tip recorded before this audit: `275b28af4d330a25023ffd3914e3a330ae128f197914aec3b11f19b1a7f9fa9e`.

The review is preliminary until the remaining pinned files and full repository configuration are inspected.


## 7. Supplemental harness-plan review

A subsequent static pass inspected the full 785-line `claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` and the 147-line `chatgpt-work:docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`.

### JARVIS-AUD-008 — Conflicting duplicate T07-5 definitions remain in the harness test matrix
- Severity: **Medium documentation/test-integrity blocker**
- Status: Confirmed.
- Evidence: In §11 of the harness plan, lines 572 and 573 both assign ID `T07-5` to different optional tests:
  - line 572: recovery after the runner is killed during cleanup;
  - line 573: kill the launcher/controller subprocess during its own cleanup `finally` path.
  The plan's §13.2 gives a detailed definition for the second T07-5, but the first remains in the expected-results table. The duplicate can cause ambiguous approval, execution, reporting, and traceability.
- Required action: On the plan-owning branch, choose one canonical T07-5 definition or allocate a distinct unused ID to one scenario; update every cross-reference, stage gate, approval list, and result schema consistently. Do not silently choose which test the owner approved.
- Verification needed: enumerate all test IDs and assert uniqueness in the canonical test registry; separately verify that summary tables intentionally repeating IDs are clearly labelled as summaries rather than duplicate test definitions.

### Additional harness observations
- The handle-ownership table's wording is internally consistent: the process handle must not be closed before verification finishes; §9.1 independently requires retaining the original handle through identity and termination verification.
- The harness plan is detailed and repeatedly labels code illustrative/not run. It has explicit INCONCLUSIVE outcomes for incomplete identity, launch coverage, snapshots, and creator-death evidence.
- The plan records unresolved JOB_LIST access-mask/rollback guarantees and requires local SDK-header checks before implementation.
- All harness stages and optional/race tests remain owner-gated. No harness implementation or Windows experiment was performed in this review.
- The Windows spike explicitly says finite snapshots and Job Object active counts cannot prove exhaustive process absence; unknown process creation outcomes remain INCONCLUSIVE.

This supplemental pass does not close the audit. Repository CI/dependency configuration, complete tracked-file and history secret scanning, and remaining governance/security consistency checks are still outstanding.
