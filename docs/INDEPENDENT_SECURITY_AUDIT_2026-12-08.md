# JARVIS — ChatGPT-Coordinated Security Architecture Review

> The filename is retained for link continuity. This is a ChatGPT-coordinated static review, not an independent external audit or runtime penetration test.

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


## 8. Supplemental repository-readiness review

The current `chatgpt-work` tree was enumerated recursively through the GitHub API. The tree was not truncated and contained 24 entries (21 files plus 3 directories). No workflow, dependency manifest, packaging metadata, linter configuration, or project-level test configuration existed at the inspected baseline.

### JARVIS-AUD-009 — All four repository branches are unprotected
- Severity: **Medium repository-governance risk**
- Status: Confirmed by GitHub branch-list metadata on 2026-12-08.
- Evidence: `chatgpt-work`, `claude-work`, `gemini-work`, and `main` were all reported with `protected: false`.
- Risk: A mistaken direct push, force push, or unreviewed change can alter a branch without server-side review/status enforcement. This is especially relevant because the project requires owner-approved merges and separate contributor branches.
- Safe disposition: Do not change branch protection automatically; the project governance explicitly reserves repository configuration changes for owner approval. Recommend later enabling protection for `main` (PR required, no force pushes, required CI check after stable CI is established) and protecting contributor branches against force pushes where appropriate.
- Residual: No protection settings were changed in this audit.

### JARVIS-AUD-010 — Public commit metadata exposes a personal author email
- Severity: **Medium privacy exposure**
- Status: Confirmed in public commit metadata.
- Risk: Public commit history reveals an email address that may be personal. This can enable unwanted contact and automated harvesting.
- Safe disposition: Avoid repeating the address in project documentation. Configure future local Git commits to use the account's GitHub noreply address after the owner verifies the correct address in GitHub settings. Existing history rewrite would affect commit IDs and collaborators' clones, so it requires a separately approved coordinated migration; no history rewrite was performed.
- Residual: Existing public commit metadata remains unchanged.

### Repository quality baseline added
- Added `.github/workflows/guardian-policy-tests.yml`: Windows CI on Python 3.11, 3.12 and 3.13; read-only repository permission; bounded job timeout; cancellation of superseded runs.
- Added `docs/REQUIREMENTS_TRACEABILITY.md` mapping safety requirements to code, tests and missing implementation evidence.
- Expanded `README.md` with the current test command and explicit safety boundaries.
- The workflow was observed active and a hosted run was in progress at the time of this update. A pending/in-progress run is not a passing result.
- No dependency manifest was introduced because the current test suite uses only the Python standard library; inventing a dependency stack would add maintenance and supply-chain surface without need.

### Scope and privacy limitations
- The recursive tree inventory is a current-tree inventory, not a complete scan of all historical objects.
- No full secret scanner or complete reachable-history scan was executed.
- No repository setting was changed; branch protection, author identity settings, visibility, and history remain as found.


## 9. CI failure-driven remediation and validation

The first workflow run exposed two real automation defects. Both were repaired based on hosted Windows logs, then the complete matrix was rerun.

### JARVIS-AUD-011 — unittest discovery could not import the tests directory
- Severity: **Low build/test infrastructure defect**
- Status: Confirmed and fixed.
- Evidence: On Python 3.11, 3.12 and 3.13, `python -m unittest discover -s tests -t . -v` failed with `ImportError: Start directory is not importable` because `tests/` had no package marker.
- Fix: Added empty `tests/__init__.py`. The documented command remains unchanged.
- Verification: All 17 tests were discovered and passed on each of the three Windows matrix jobs.

### JARVIS-AUD-012 — shallow checkout attempted to fetch the event SHA directly and failed
- Severity: **Low CI reliability defect**
- Status: Confirmed and fixed.
- Evidence: Initial checkout logs repeatedly returned `fatal: couldn't find remote ref <event-sha>` for the branch commit created through the GitHub Contents API. Python setup and tests were skipped.
- Fix: Changed checkout to fetch branch refs with `fetch-depth: 0`; pinned `actions/checkout` to v7.0.1 commit `3d3c42e5aac5ba805825da76410c181273ba90b1` and `actions/setup-python` to v7.1.0 commit `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`.
- Verification: The subsequent run checked out the exact branch head and reached the test step in all three jobs.

### Hosted CI result
- Workflow run: [48040597030](https://github.com/thupra0/JARVIS/actions/runs/48040597030)
- Tested commit: `9e57c34a9bbff08b6e4fbe9212c30336f2cb4dee1396b620062a985cd98b7b4d`.
- Environment: GitHub-hosted Windows Server 2025 runners.
- Python 3.11: 17 tests passed.
- Python 3.12: 17 tests passed.
- Python 3.13: 17 tests passed.
- Total: 51 successful test executions across the matrix.
- Scope: pure Guardian transition-policy tests only. This is not a Windows 11 laptop validation, process-supervision test, authenticated controller test, or security certification.

### Current-tree secret-pattern scan
- A bounded heuristic scan was run across 24 current tracked text files in two batches.
- Patterns included common private-key headers, GitHub token formats, AWS access-key IDs, quoted credential assignments, and bearer-token shapes.
- Result: no matches.
- Limitation: this does not scan binary blobs, every historical commit, deleted objects, external files, all possible secret formats, or entropy-based custom secrets. It is not a complete secret audit.

### Branch synchronization observation
- The working branch and `main` were divergent at the time of comparison: `chatgpt-work` was 124 commits ahead and 5 commits behind.
- The five main-only commits included collaboration-rule changes, a gitignore addition, and owner-approved inscription updates.
- The `.gitignore` content was byte-for-byte identical on both branches. The owner-approved current `PROJECT_INSCRIPTION.md` content was copied to `chatgpt-work` so the working branch does not later remove those approved additions.
- `PROJECT_RULES.md` differs intentionally: the working branch contains the later explicit human-selection and contributor-branch governance rules. No broad merge/rebase/cherry-pick of `main` was performed.
- No change was made to `main`.


## 10. Guardian IPC design follow-up

### JARVIS-AUD-013 — Component authority wording was ambiguous around process creation
- Severity: **Low documentation consistency issue**
- Status: Confirmed and clarified.
- Evidence: `ARCHITECTURE.md` said Executor was the only process permitted to perform computer actions, while Guardian's responsibilities and process-supervision contract require Guardian to create/manage JARVIS components and registered workers. Without a distinction, future contributors could misread whether Guardian's internal supervised process launches violate the Executor-only action rule.
- Fix: Clarified that Executor alone performs user-requested computer actions, while Guardian has a separate, narrow authority to launch/supervise only JARVIS components and registered workers through its controlled path. Core and workers cannot launch unmanaged processes or perform user-facing actions.
- Verification: Re-fetched the updated architecture and confirmed the distinction is explicit. This is documentation only; no process launcher exists.

### Guardian IPC threat model added
- Added `docs/GUARDIAN_IPC_THREAT_MODEL.md` as a transport-neutral design draft.
- It specifies Guardian-only authorization, role separation, action-bound one-use capabilities, freshness and replay resistance, state-epoch invalidation, FREEZE/DISENGAGE race ordering, bounded parsing/queues, Windows identity/ACL considerations, abuse cases and required adversarial tests.
- No IPC transport was selected. No named pipe, socket, server, client, token, GuardianController or authorization implementation was created.
- The draft explicitly limits claims about same-user process isolation and leaves transport, token/key custody, user privilege model, and authentication/confirmation UX as unresolved decisions.


## 11. CI workflow efficiency adjustment

- Added path filters so the Guardian policy workflow runs for changes under `guardian/`, `tests/`, or to the workflow itself, plus manual dispatch.
- Pull requests targeting `main` use the same filter.
- Documentation-only commits no longer create redundant test runs or cancel an active code-validation run.
- The earlier successful 3-version run remains the verified evidence for the unchanged test suite. The latest workflow definition itself is being validated by a new hosted run.


### Final workflow-definition verification
- The path-filtered workflow definition was tested by hosted run [48041670986](https://github.com/thupra0/JARVIS/actions/runs/48041670986) at workflow commit `ec4acd62e9ca1e3a23c7892a5274a3a96cf698b4fdb19142736f27fa8ce59543`.
- All three Windows Server 2025 matrix jobs completed successfully; 17/17 tests passed on Python 3.11, 3.12 and 3.13.
- This confirms the branch-ref checkout, pinned action revisions, path filters and unit-test invocation all work together.
- Later commits since that run were documentation-only and excluded by the verified path filters; Guardian source and tests were unchanged.


### IPC protocol review refinement
- Tightened the draft to require mutual endpoint identity: clients must authenticate the Guardian server, not merely connect to a familiar endpoint name.
- Specified atomic one-use authorization consumption before a protected side effect, duplicate-request non-reexecution, and fail-closed handling when a disconnect/crash leaves the outcome uncertain.
- Added owner review gates for same-user attacker scope, least-privilege Guardian execution, transport/server identity, authorization capability semantics, and human authentication/confirmation UI.
- These remain design requirements; no transport or implementation has been selected.


### Branch divergence recheck
- At parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`, GitHub compare reported `chatgpt-work` was 172 commits ahead and 5 commits behind `main` (diverged).
- The five main-only commits are earlier collaboration-rule, gitignore and inscription changes. The gitignore blobs are identical and the owner-approved inscription content is now synchronized. The newer project rules on chatgpt-work intentionally retain the stricter reviewer/branch governance.
- This branch must not be merged or broadly synchronized blindly. A future integration should use an explicit file/commit review and owner-approved plan. No rebase, force-push, merge, or main modification was performed.


## 10. Second-pass reconciliation and remediation notes — 2026-12-08

This section reconciles the preliminary findings with the subsequent read-only Antigravity second pass. The second pass is adversarial static-review input, not runtime verification and not an appointment as JARVIS's ongoing independent reviewer. ChatGPT remains the project's coordinator/architect under `PROJECT_RULES.md`. This report is therefore **not** an independent external audit.

### Finding calibration

| Finding | Reconciled status |
|---|---|
| AUD-001 / production Guardian enforcement absence | The in-process controller core now exists, but authenticated IPC, production repository/authentication adapters, Executor dispatch and OS enforcement remain absent; critical operational-readiness blocker, not a demonstrated exploit. |
| AUD-002 / shutdown evidence | Confirmed design gap. A typed evidence model and reconciliation protocol remain prerequisites. |
| AUD-003 / persistence | Confirmed unresolved requirement and owner decision. Do not implement speculative recovery semantics. |
| AUD-004 / process launch race | Conditional/platform design blocker. Creator-death windows and Job Object behaviour require the separately approved Windows harness stages; no runtime escape is claimed. |
| AUD-005 / browser and ERP absence | Correct as an implementation gate, but not a separate demonstrated vulnerability. Keep synthetic/offline-only and do not treat the absence itself as a high-severity exploit. |
| AUD-006 / policy module boundary | Confirmed integration warning. The pure predicate is not a process/authentication boundary. Python module-global rebinding is a language/runtime property, not a standalone vulnerability in the current pure module. |
| AUD-007 / traceability | Process-quality requirement; useful, but documentation does not establish implementation or runtime verification. |
| AUD-008 / duplicate T07-5 | Confirmed documentation defect on `claude-work`. Do not edit that contributor's branch from this branch; coordinate the correction with its owner. |

### Antigravity second-pass findings

- **F01, F03 and F07:** remain critical readiness blockers before operational Guardian/IPC use. An in-process state controller now exists, but no concrete durable repository, authenticated transport, OS-backed role identity or one-use authorization implementation exists.
- **F02:** downgrade to low-priority integration guidance. Python module-global rebinding is inherent to in-process Python and does not make the current pure policy module exploitable by itself. Future controller encapsulation still matters.
- **F04:** conditional architectural risk. Same-user processes may have broad access under ordinary desktop tokens, but a sandboxed Chromium/Edge/Firefox renderer is not automatically equivalent to an unsandboxed same-user Executor. Do not claim a renderer can open or tamper with Guardian without establishing its token/integrity level and access rights. Owner threat-scope decision remains open.
- **F05:** theoretical/conditional platform blocker. The create-suspended/assign window, JOB_LIST creation failure semantics, broker-created process escape and Guardian crash recovery require design analysis and approved Windows experiments. Finite tests cannot prove an API guarantee.
- **F06:** verified plan-document defect on the Claude-owned branch only. The duplicate test identifier and stale preamble are not current runtime vulnerabilities.
- **F08:** unresolved contract detail. FREEZE closes the authorization gate immediately and cancels queued work; already-started work needs an operation-specific cancellation/containment policy. The IPC draft now clarifies that state activation must not wait for cancellation acknowledgement and that uncertain side effects must not be described as rolled back.
- **F09:** browser/ERP adapter absence is a pilot gate, not a separate high-severity vulnerability.
- **F10:** retain as a browser-automation design warning but qualify the transport claim. Playwright's default browser transport is not equivalent to explicitly exposing a localhost Chrome remote-debugging port; Selenium/WebDriver and custom CDP configurations have different exposure models. Any future controller still has powerful browser scripting and profile/session access that must be constrained.
- **F11:** conditional privacy/design risk. No AI/ERP adapter currently exists. Remote-provider data handling must be decided before real school data is sent anywhere.
- **F12:** genuine CI reliability/coupling issue, not evidence of arbitrary unpinned code execution. The Guardian workflow has now been separated from the network-dependent batch-tooling workflow.
- **F13:** arithmetic correction: the pinned ChatGPT snapshot is 10 commits behind the reviewed branch tip, not 9. The pin is intentional for reproducible review archives and is not automatically stale or defective. The batch script's URL path encoding and ZIP read-back checks have been improved; the pinned snapshot was not silently advanced.
- **F14:** personal author email in public commit metadata is a privacy exposure, not by itself a code vulnerability. GitHub branch metadata reported all four inspected branches unprotected during this check. No branch settings or history were changed.
- **F15:** the task-board evidence contradiction has been corrected: hosted run 48043681363 records the 17-test matrix and Windows PowerShell 5.1 batch-builder smoke test. Hosted Windows Server 2025 evidence is not local Windows 11 evidence.

### New findings and disposition

- **NEW-01 — Core/Executor role identity:** valid design blocker. Shared user SID/logon SID/session ID cannot distinguish two processes running under the same account. Added `docs/IPC_ROLE_IDENTITY_OPTIONS.md` with alternatives and limitations. Owner must choose a role boundary matching the attacker model; no option has been silently selected.
- **NEW-02 — Windows path and command input:** valid design blocker before Executor implementation. Added `docs/EXECUTOR_INPUT_BOUNDARY.md` with deny-by-default path, reparse-point, UNC, ADS, hard-link, argument and Python/DLL-loading requirements. It is a design specification, not implementation.
- **NEW-03 — independence wording:** corrected this report's title and explicitly identified it as ChatGPT-coordinated, not an independent external audit.
- **NEW-04 — batch-builder validation:** corrected URL segment encoding, explicitly allowlisted the intentionally empty `tests/__init__.py` marker, rejected other empty downloads, and added ZIP entry read-back length/hash checks with normalized entry paths. Hosted Windows PowerShell 5.1 run 48117016999 passed and verified all three archives; follow-up run 48117410771 passed after TLS 1.2-only hardening. The integrity scope is explicitly limited to archive fidelity against downloaded bytes.
- **NEW-05 — test evidence contradiction:** corrected the task-board summary to cite the hosted 17-test matrix and distinguish it from local-machine verification.
- **NEW-06 — Python environment hygiene:** the repository's `.gitignore` already ignores root `.venv/`; a dependency lockfile is not required for the current standard-library-only suite. The new Executor boundary specification requires isolated Python invocation and hardened DLL search before future worker execution. The prior untracked local `.venv` observation was not independently verifiable from the GitHub tracked tree.

### Remaining readiness verdict

**NOT READY for operational desktop automation, Guardian enforcement, process supervision, or real ERP access.** The work above improves documentation, CI separation and review tooling. It does not implement GuardianController, IPC, durable state, Windows Job Object supervision, Executor path enforcement or browser automation. Owner decisions and separately approved local Windows experiments remain mandatory.


## 11. Guardian controller core follow-up — 2026-12-08

The in-process controller implementation partially remediates the original AUD-001/F01 readiness gap. The original finding must now be read as **no production Guardian enforcement boundary exists**, not as "no controller code exists."

Implemented:
- Single in-process state owner using a lock and monotonically increasing epoch.
- Startup fail-closed handling for missing/unreadable state, automatic RUNNING/FROZEN restart closure, blocked interrupted DISENGAGING and terminal DISENGAGED.
- Immediate/idempotent FREEZE, synchronous queued-request cancellation, verifier-gated resume/DISENGAGE and stale-verification race rejection.
- Bounded metadata-only request intake, with no dequeue/dispatch/execute method.
- Typed shutdown evidence and a second in-flight-action-registry check immediately before DISENGAGED.
- Fail-closed disabled assembly when production adapters are absent.

Evidence:
- `guardian/controller.py`
- `guardian/contracts.py`
- `guardian/unavailable.py`
- `tests/test_guardian_controller.py`
- `tests/test_guardian_unavailable.py`
- `docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md`
- Hosted run 48126744008 passed 92 tests on Python 3.11, 3.12 and 3.13 (276 executions) on Windows Server 2025, including disabled-assembly, SQLite repository, controller integration and FREEZE notification tests. Authentication, notification and process-evidence adapters remain fakes.

Residual blockers:
- A SQLite transactional repository candidate exists, but no approved cryptographically authenticated/anti-rollback storage or hardened Windows ACL implementation exists.
- No Guardian-owned authentication/confirmation UI.
- No IPC transport, mutual endpoint authentication or OS-backed Core/Executor role identity.
- No one-use action capability ledger, canonical action validation or Executor dispatch.
- No actual action lifecycle registry implementation.
- No in-flight cancellation policy for actions already started.
- No Windows process creation, Job Object containment, termination coordinator or handle-backed evidence provider.
- No approved first-install or new-runtime startup flow, and no human-led interrupted-shutdown recovery path.

The built-in `create_disabled_guardian_controller()` deliberately remains FROZEN and non-operational. The controller core is a meaningful implementation milestone, but it does not make JARVIS safe for desktop automation, process supervision or real ERP access.

### Storage and shutdown-notification implementation update

- `guardian/sqlite_repository.py` supplies a standard-library SQLite candidate with explicit FROZEN initialization, transactional state-plus-audit commit, revision CAS, epoch fencing and schema/corruption checks.
- `docs/GUARDIAN_STORAGE_DESIGN.md` records its limitations. It does not provide cryptographic file integrity, rollback protection, DPAPI/key custody or hardened Windows ACLs; it is not enabled by the default assembly.
- `ShutdownCoordinator` provides a typed graceful-stop request and idempotent retry contract. Controller shutdown verification remains blocked until the request is accepted; acceptance is not proof of process termination.
- Hosted run 48125217096 passed 81 tests on Python 3.11, 3.12 and 3.13 (243 executions) on Windows Server 2025. Fake authentication, notification and process evidence adapters remain in use.

- `FreezeCoordinator` now provides an idempotent immediate gate-closure notification port. The controller closes its local gate and clears its local queue first; the notifier cannot claim an in-flight action was rolled back or terminated.
- No actual authenticated Core/Executor notification receiver or Windows IPC implementation exists. The disabled default assembly cannot deliver component notifications.
- Hosted run [48126744008](https://github.com/thupra0/JARVIS/actions/runs/48126744008) passed 92 tests per Python 3.11, 3.12 and 3.13 (276 executions) on Windows Server 2025.


### 2026-12-12 supplemental static review — branch changes and scan boundary

On the dedicated `codex/guardian-hardening-2026-12-12` branch based on `chatgpt-work` at `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`, static review found two additional prototype issues:

- The AppContainer pipe path resolver did not use its existing helper to replace a session prefix returned for the Guardian's current session with the target Executor session. A correction and regression were added; the regression passed in all 12 jobs of hosted run 48984620327. Real Session 0 service testing remains open.
- `GuardianExecutorChannel.close()` could close the shared native pipe while its concurrent read/write calls still owned overlapped I/O state. Close now blocks new operations, waits for active operations to return, and then closes the handle. The deterministic mocked full-duplex regression passed in all 12 jobs of hosted run 48984620327; native Windows cancellation testing remains open.

Repository configuration review found no Python dependency manifest or third-party runtime package; workflow actions are pinned to immutable commit SHAs. `tools/Scan-JARVIS-Secrets.ps1 -ScanReachableHistory` found no matches for six selected common credential formats in tracked text files or reachable Git history. This bounded pattern sweep does not cover all secret formats, binary/untracked data, all sensitive personal information, or replace a maintained scanner and manual review.

No Python interpreter was accessible in this checkout, so the new regressions were not run locally. No service was installed, no elevation or system security change was made, and no local Windows test was run. This remains a static review and bounded pattern scan, not an independent penetration test. Production Guardian readiness remains **NOT READY**.


### In-flight action reservation and one-use capability update

- Added a bounded runtime registry and one-use short-lived capability ledger.
- A capability is bound to the Executor principal/connection assertion, request ID, operation ID, exact canonical action digest, state epoch and monotonic expiry. Only its one-use consume path creates a reservation in the in-flight registry.
- The consume/reserve step is serialized against controller state transitions. A stale state snapshot cannot authorize consumption after FREEZE/DISENGAGE has won.
- Shutdown verification reads the in-flight registry and cannot declare DISENGAGED until every accepted reservation is completed by its trusted adapter.
- These are in-process reference components only. No authenticated Windows IPC, OS-backed role identity, operation canonicalizer or side-effect Executor is implemented. The identity record itself is not proof.
- Hosted run 48132271749 passed 134 tests per Python 3.11/3.12/3.13 (402 executions) on Windows Server 2025; fake adapters remain for platform security boundaries.
