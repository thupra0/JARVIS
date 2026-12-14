# JARVIS — AI Collaboration Task Board

## Project Status

Latest Guardian hardening checkpoint (2026-12-14): draft PR #11 on chatgpt/guardian-production-hardening. Hosted Windows run 49246407277 passed 14/14 jobs: 12 Python matrix jobs (Python 3.11–3.14, three repetitions each; 724 full-suite tests per job), standard-user AppContainer/process-object/pipe probe, and bounded credential scanner with synthetic current/history detection and redaction. The scanner no longer has a global synthetic-value allowlist; five reviewed immutable commit/path pairs are narrowly exempted for historical synthetic test fixtures only. The scanner is six-pattern coverage, not a complete secret audit. GuardianActionPolicy denies unclassified/unsupported FREEZE classes; only CANCEL_BEFORE_SIDE_EFFECT is accepted by the current gateway. WebAuthn and authenticated CNG/registry persistence remain design-only. No service installation, privilege grants, local Windows 11 acceptance, protected action or merge occurred. Guardian remains NOT PRODUCTION-READY.


Latest Guardian hardening continuation (2026-12-14): branch chatgpt/guardian-production-hardening, draft PR #11 targeting chatgpt-work. Fixed Guardian IPC full-duplex close lifetime race; added concurrent-close and sticky-close-failure tests; added Guardian operation FREEZE-policy classification with deny-by-default behavior; added WebAuthn and authenticated persistence design contracts; and hardened the bounded credential scanner. Hosted run 49246407277 passed 14/14 jobs and 724 full-suite tests per Python matrix job. No service installation, privilege grants, local Windows 11 acceptance, protected actions or merge occurred. Guardian remains NOT PRODUCTION-READY.


Phase: Executor reference hardening, canonical action binding, bounded frame parsing and admission control implemented; production worker/IPC/adapters remain gated  
Budget: ₹0  
Main branch: main  
Active development branch for ChatGPT: chatgpt-work  
Latest Executor/Guardian red-team matrix run [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069) passed 339 tests in each of nine hosted Windows jobs (3,051 executions total) across Python 3.11, 3.12 and 3.13, repeated three times. Hosted CI does not verify the owner's Windows 11 environment, real authentication, authenticated IPC/OS role identity, durable authenticated storage, Windows process supervision or desktop integration. The owner previously reported local passes for the standalone supervisor adapter and failure-path harnesses; rerun both on the current branch after pulling.

## Collaboration Rules

- Every AI reads PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md before contributing.
- Each AI works only on its assigned branch; independent reviews are read-only unless explicitly assigned otherwise.
- Never edit the same task simultaneously without coordination.
- Submit changes and test evidence for review before merging.
- Human approval is mandatory for merging into main.
- Clearly separate approved requirements, recommendations and unresolved decisions.
- Every review must identify the exact branch/commit or uploaded snapshot inspected.
- No ongoing independent reviewer has been appointed. The owner has now explicitly requested a separate, one-off Gemini adversarial review of the browser workflow and Windows supervision design package; this assignment does not appoint Gemini to an ongoing role. The exact review scope is in docs/GEMINI_RED_TEAM_BRIEF_2026-12-08.md.

## AI Roles

### ChatGPT
Role: Architect, coordinator and reviewer.

Responsibilities:
- Maintain architecture and decision consistency.
- Coordinate milestones and handoffs.
- Review security and implementation.
- Prepare test plans and evaluate evidence.

### Claude
Role: Planned primary implementation engineer when available.

Responsibilities:
- Implement approved tasks when assigned.
- Write maintainable code and tests.
- Document changes, actual test results and limitations.

### Independent Reviewer
**Status: Not selected by the human owner.**

The owner may later choose a reviewer or decide not to use one. Google AI Studio/Gemini and other tools are possibilities only; none is currently assigned.

## Guardian Owner Decisions

- [x] FREEZE is immediate and requires no pre-activation confirmation.
- [x] FREEZE blocks automation while keeping conversation and microphone available.
- [x] FREEZE resume requires explicit human authorization.
- [x] DISENGAGE requires deliberate human confirmation before shutdown.
- [x] DISENGAGING is irreversible; no recovery to RUNNING or FROZEN.
- [x] Guardian must verify tracked worker/child-process termination before DISENGAGED.
- [x] Failed or unverifiable shutdown remains DISENGAGING and is logged.
- [x] DISENGAGED requires manual restart and authentication.

## Milestone 1A — Guardian State Model

**Status:** Complete for the pure transition-policy scope on chatgpt-work. The owner ran the 15-test suite on Windows at commit 3dc09de; all 15 passed. This validates the pure transition model only; it does not validate a running Guardian process or Windows process supervision. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for the initial internal red-team review and remaining operational gates.

- [x] Replace order-dependent enum auto-values with explicit state values.
  - Acceptance: all four states have stable explicit string values.
- [x] Make the structural transition table immutable.
  - Acceptance: mapping mutation fails and transition collections are frozensets.
- [x] Remove the DISENGAGING-to-RUNNING recovery path and the recovery_authorized parameter.
  - Acceptance: every attempted transition from DISENGAGING to RUNNING or FROZEN is rejected.
- [x] Require strict Boolean guard inputs.
  - Acceptance: integers, strings, lists, dictionaries, None and arbitrary objects raise TypeError instead of being treated as authorization.
- [x] Gate FROZEN-to-RUNNING on human_authorized.
  - Acceptance: transition is denied by default and allowed by the predicate only when the guard is exactly True.
- [x] Gate transitions into DISENGAGING on disengage_confirmed.
  - Acceptance: RUNNING/FROZEN cannot enter DISENGAGING by default; the predicate requires the confirmation guard.
- [x] Gate DISENGAGING-to-DISENGAGED on shutdown_verified.
  - Acceptance: transition is denied by default and the predicate requires the verification guard.
- [x] Complete guard-isolation tests.
  - Acceptance: a guard for one transition cannot substitute for another guard; illegal transitions remain denied even when every guard is True.
  - Evidence: owner-run Windows suite passed all 15 tests at commit 3dc09de.
- [x] Expand the Guardian transition suite to 17 test methods.
  - Acceptance: regression tests cover transition-table completeness/type integrity and malformed guard values on disallowed edges.
  - Evidence: hosted run 48116070541 passed all 17 tests on Python 3.11, 3.12 and 3.13 on Windows Server 2025. This is hosted CI evidence, not a fresh run on the owner's Windows 11 laptop.

**Security boundary note:** The predicate's Boolean arguments are assertions, not proof. The new in-process GuardianController calls the transition predicate only after its injected Guardian-owned authorization/evidence verifiers return typed decisions. Those verifier adapters and Windows process enforcement are not implemented.

**Latest controller-core test evidence:** Hosted run 48123111382 passed 59 test methods on Python 3.11, 3.12 and 3.13 on Windows Server 2025 (177 executions). The suite uses in-memory fake repository/authentication/evidence adapters and verifies the disabled default assembly. It verifies controller logic, not production integrations or local Windows 11 behaviour.

## Milestone 1B — Guardian Controller Core and Human Authorization

**Status:** The in-process controller core is implemented and hosted-tested. Production human-authentication/confirmation UI and adapters remain blocked by OWNER_REVIEW.md §B and §F5. The code fails closed when these adapters or durable state are absent.

Dependencies: Milestone 1A; a concrete durable repository; approved human authentication/confirmation UX; interrupted-startup recovery policy.

- [x] Implement the serialized in-process GuardianController.
  - Evidence: `guardian/controller.py`; one lock owns transitions, state epoch and action-gate status.
  - Tests: concurrent stale-resume/DISENGAGE and stale-verification races.
- [x] Implement immediate, idempotent FREEZE in the controller core.
  - Evidence: action gate closes before persistence; queued metadata-only requests are cleared; storage failure cannot reopen the gate.
- [x] Implement verifier-gated resume and DISENGAGE transitions.
  - Evidence: controller calls Guardian-owned verifier ports; caller booleans are not accepted; stale approval snapshots are rejected.
- [x] Implement bounded metadata-only action intake.
  - Evidence: queue capacity is explicit; no dequeue/dispatch API exists; a queue request is not an authorization.
- [x] Implement typed shutdown-evidence validation.
  - Evidence: current-epoch check, retained process identity set equality, launch reconciliation, complete creation coverage, resource-release equality and no unresolved work.
- [x] Implement a safe disabled default assembly.
  - Evidence: `guardian/unavailable.py` starts FROZEN with no state repository, zero queue capacity, deny-all human authorization and unavailable process evidence.
- [ ] Implement Guardian-owned DISENGAGE confirmation UI and FREEZE resume authentication.
  - Acceptance: Core/AI cannot synthesize confirmation; failed/stale/ambiguous authentication is denied and logged without leaking secrets.
- [ ] Integrate an emergency UI path that remains available when Core is stopped.
  - Acceptance: FREEZE can be activated without Core health.

## Milestone 1C — Durable Repository, Audit and Startup Recovery

**Status:** Controller contract and fail-closed startup logic are implemented; no production repository adapter or first-install/recovery workflow exists. See `docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md`.

- [x] Define repository protocol requiring atomic compare-and-swap state + audit-event commit.
- [x] Fail closed on missing/unreadable state; force persisted RUNNING/FROZEN to FROZEN on process restart.
- [x] Keep interrupted DISENGAGING blocked; never auto-finalize it from stale persisted state.
- [ ] Select and implement a durable, integrity-protected repository and local audit storage.
  - Acceptance: torn, reordered, stale, corrupt or tampered records fail closed; state update and audit event commit atomically.
- [ ] Define first-install initialization and a new runtime after DISENGAGED.
- [ ] Define human-led startup after interrupted DISENGAGING.
  - Acceptance: incomplete shutdown is never silently treated as complete or automatically reset to RUNNING.

## Milestone 1D — Process Supervision and Executor Gate

Dependencies: state controller, persistence contract and Windows-specific spike tests.

- [ ] Track Guardian-managed workers and child processes.
  - Acceptance: every launched process is tracked; tests verify whether descendants remain contained when parents exit.
- [ ] Evaluate Windows Job Objects and termination verification.
  - Research spike: `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md` records documented behaviour, limitations, candidate architecture and a Windows test matrix.
  - Harness plan: `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` on `claude-work` contains the staged, owner-gated experimental plan; no harness code exists and no Job Object experiment has run.
  - Production contract draft: `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` (latest design revision `791f3e74623c396ecc93e55ff35c64281e9ada94efe6eda0ca354e855d4cc291`) defines launch, shutdown, identity, evidence and acceptance requirements. It separately identifies creator death after process creation returns but before assignment, and creator death inside `CreateProcessW`/JOB_LIST setup, as unresolved production blockers.
  - Status: research and design drafts documented; implementation and target-Windows tests remain open.
  - Acceptance: every JARVIS process-creation route is controlled or explicitly excluded; containment is established before execution; the launch gate and accepted in-flight requests are reconciled; identity-sensitive termination uses retained handles; incomplete evidence remains INCONCLUSIVE; no false DISENGAGED state.
- [ ] Implement direct Guardian-to-Executor authorization.
  - Acceptance: Executor denies protected actions on FREEZE/DISENGAGING/DISENGAGED, Guardian disconnect/timeout, malformed request or stale authorization; Core approval alone is rejected.
- [ ] Bound IPC payloads, queues and request rates.
  - Acceptance: flood tests do not cause unbounded queue growth or memory exhaustion.


## Milestone 4 — Browser and School-ERP Document Workflow (Design Only)

**Status:** A first-pass security and workflow contract is documented. No browser adapter, ERP login, credential handling, download pipeline or real school-data processing is implemented.

- [x] Define the target school-event question workflow and component trust boundaries.
- [x] Define action classes: read-only observation, bounded local document handling, and denied-by-default consequential actions.
- [x] Specify Guardian-scoped browser authorization, FREEZE/DISENGAGE behaviour, exact HTTPS-origin and redirect checks.
- [x] Specify credential/session isolation: no password or cookie extraction, no credentials in prompts/logs/memory/files, and user-completed MFA/CAPTCHA.
- [x] Specify prompt-injection handling for hostile pages/documents, bounded passive extraction, provenance, conflict handling and uncertainty.
- [x] Define synthetic/offline implementation stages and real-ERP pilot gates.
- [ ] Select and review a browser-control technology for credential/profile isolation and ₹0 compatibility.
- [ ] Build an offline synthetic-site browser adapter only after the technology review.
- [ ] Build bounded passive document extraction and provenance tests using synthetic fixtures.
- [ ] Integrate browser actions with Guardian/Executor only after authorization and process-supervision prerequisites are met.
- [ ] Obtain explicit owner approval and verify school-policy/ERP terms before any real ERP pilot.

Contract: `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md`. This is a design contract, not an implementation authorization.


## Remaining Owner Decisions

The Guardian product-policy choices for DISENGAGE confirmation, shutdown timing, interrupted recovery, persistence/key custody, resume authentication, IPC transport, authorization semantics, FREEZE cancellation classes and Session 0 launch prototype were selected under the owner's explicit delegation on 2026-12-14. See DECISIONS.md §12 and OWNER_REVIEW.md §G.

- [ ] The owner may appoint an independent reviewer and select the person/tool. No ongoing independent reviewer is currently appointed.

The selected policy choices do not close their implementation or acceptance gates. Do not reopen them as unanswered owner preferences unless the owner changes scope or explicitly revises a decision. Any proposed monotonic epoch/lease mechanism remains an engineering detail to document and review if introduced.


## Owner Review Queue — Separate From Engineering Work

The full decision brief is in [`OWNER_REVIEW.md`](OWNER_REVIEW.md). On 2026-12-08, the owner approved the four harness setup defaults: `spikes/windows_job_object/`, raw results outside Git under `%LOCALAPPDATA%\\JarvisJobHarness\\<run-id>\\`, base Python by default, and Windows 11 as the initial target. Optional/race tests and every execution stage remain unapproved. Guardian product-policy choices were selected under owner delegation on 2026-12-14; their implementation/acceptance gates remain open. No ongoing independent reviewer has been appointed. Browser/ERP pilot decisions E1–E6 remain open; the browser contract is design-only and does not authorize a real ERP pilot.

## Later Milestones

### Core
- [ ] Build conversation engine.
- [ ] Design provider interface.
- [ ] Add voice input and output.

### Executor
- [ ] Design permission system.
- [ ] Add approved application launching.
- [ ] Add safe file operations.
- [ ] Add controlled terminal execution.

## Completed Foundation

- [x] Create GitHub repository.
- [x] Create PROJECT_RULES.md.
- [x] Create initial Guardian state enum and transition predicate.
- [x] Complete Claude's initial Guardian engineering proposal.
- [x] Complete initial internal DISENGAGE security review (not an independent audit).
- [x] Record revised emergency-control decisions in DECISIONS.md.
- [x] Align ARCHITECTURE.md with the revised Guardian invariants.
- [x] Harden the state model and add initial transition unit tests.
- [x] Document the initial Windows Job Object process-supervision research spike (design only; no process-control code).


## Claude handoff — Windows Job Object harness plan

- [x] Claude produced `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` on `claude-work`, commit `1dbdb2c9c7a8e69fb46ba38ff7c5b54517dfbc69536bdc4af5685c3ffd73abca`.
- [x] ChatGPT performed an initial read-only review and recorded findings in `SECURITY_REVIEW.md` (commit `a87c4153`).
- [x] ChatGPT revised the plan on `claude-work` through commit `4bb84ff4de109aa1f2fa91d14a7567d2adf349117082c8e0bb6e6080b9c46d7d` for Gemini's termination-sweep, cleanup-identity, journal-validation, process-cap, and JOB_LIST verdict findings; removed reliance on named jobs for T07-3; added T00-4, T04-6, T05-8 and T07-5. T07-1 is record-only; the stopped predicate requires controller-owned creation-coverage evidence. Stage 1 is dry-run only and ambiguous cleanup must not fall back to Task Manager or PID/name killing. See the Gemini and follow-up red-team addenda in SECURITY_REVIEW.md and the plan.
- [x] The plan records the `PROC_THREAD_ATTRIBUTE_JOB_LIST` header expression and the still-undocumented minimum access mask; the owner's installed SDK header check (T00-3) remains pending.
- [x] Updated the process-supervision spike to account for assignment failures that terminate the child and the limits of point-in-time process snapshots.
- [ ] Owner reviews the revised plan and explicitly approves any implementation stage. No harness code or Windows process tests are authorized by this handoff alone.

The plan remains documentation only. Gemini's review and ChatGPT's revisions did not execute the harness or perform Windows experiments. No Windows Job Object integration test has been run. ChatGPT's follow-up static red-team pass and cross-document consistency pass are complete; owner review remains before any implementation stage. The owner has approved the harness location, raw-results storage, default interpreter and Windows 11 initial target. Stage 0 still requires explicit local-machine approval; any later stage that creates jobs, assigns/terminates processes, injects failures, or kills a runner requires separate explicit approval. Optional/race tests remain individually gated.

## Latest harness-plan consistency review — 2026-12-08

- Owner approved harness setup defaults A1–A4; recorded in `DECISIONS.md` and `OWNER_REVIEW.md`.
- Static review of `claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` (blob `5ff126e4b939170fc47ef4baacc907a775125276b1fc9105cb83bf3026dcd1a3`) found two documentation issues to reconcile before implementation: the plan still lists A1–A4 as unresolved, and §11 contains two conflicting test definitions with the same ID T07-5.
- This review did not edit `claude-work`. The plan remains documentation only.
- Stage 0, all later execution stages, and optional/race tests remain unapproved. No local Windows inspection or process experiment has been authorized.

## Continuity maintenance — mandatory operating practice

The owner instructed ChatGPT to proactively maintain durable project continuity records and update them after every major project change. These records are part of the project workflow, not optional session notes.

- Current snapshot and workstream status: [PROJECT_STATUS.md](PROJECT_STATUS.md)
- Chronological major-change log: [SESSION_LOG.md](SESSION_LOG.md)
- Prioritized next actions and approval gates: [NEXT_ACTIONS.md](NEXT_ACTIONS.md)
- Owner-approved decisions remain authoritative in [DECISIONS.md](DECISIONS.md).

After every major architecture/design change, implementation, test result, security review, external review, owner decision, approval, blocker, or merge:
1. Update PROJECT_STATUS.md.
2. Append a dated entry to SESSION_LOG.md with branch/commit and evidence level.
3. Update NEXT_ACTIONS.md and TASK_BOARD.md to reflect completed work, new blockers and dependencies.
4. Keep DECISIONS.md limited to actual owner-approved decisions; record proposals separately.
5. Verify the resulting branch state and links.

This continuity work does not authorize implementation of gated features, local-machine experiments, changes to other contributors' branches, or merging to main.


## Independent static security audit — 2026-12-08

- [x] ChatGPT performed a preliminary static review of project rules, owner decisions, Guardian state/transitions/tests, Guardian process-supervision contract, and browser/ERP contract.
- [x] Added `docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md` on `chatgpt-work`.
- [x] Recorded critical readiness blockers: no enforcing GuardianController/authenticated IPC in reviewed implementation; no typed shutdown evidence verifier; crash-safe persistence/startup semantics unresolved; process launch/containment races remain unverified; browser/ERP remains design-only.
- [x] Recorded positive controls: strict enum/exact-bool validation, immutable transition graph, exhaustive guard tests, irreversible DISENGAGING, and explicit fail-closed requirements.
- [ ] Complete static review of the full Windows process-supervision spike and full Claude Job Object harness plan.
- [ ] Build requirement-to-implementation-to-test traceability matrix.
- [ ] Review remaining repository configuration, CI and dependency/security posture.
- [x] Create three smaller pinned Gemini review batches and verify them in hosted Windows PowerShell 5.1 CI (runs 48117016999 and 48117410771).
- [ ] Owner runs the builder locally, uploads all three batches to Gemini, and obtains complete coverage findings.
- [ ] Validate all external findings before making fixes.
- [ ] Re-review the final changes and update the continuity set.

**Evidence limits:** This was a static review, not a runtime penetration test. No tests were run in this pass, no Windows process experiments were run, no ERP was accessed, and no confirmed exploit against a running JARVIS system is claimed. The review is preliminary until the remaining pinned files and repository configuration are inspected.

**Current audit report:** [docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md](docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md)


## Supplemental Windows supervision audit — 2026-12-08
- [x] Read complete `chatgpt-work:docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`.
- [x] Read complete `claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md`.
- [x] Add JARVIS-AUD-008 to `docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md`: §11 contains two distinct optional test definitions both labelled T07-5 (lines 572–573).
- [x] Confirm handle ownership requires retaining the original process handle through verification; the wording is internally consistent.
- [x] Confirm unknown process/descendant evidence remains INCONCLUSIVE and experimental code is marked illustrative/not run.
- [ ] Resolve duplicate T07-5 on the plan-owning branch, including all references, stage gates, approval lists and result identifiers.
- [ ] Inspect CI/workflows, dependency manifests, repository configuration and full tracked-file inventory.
- [ ] Complete repository-wide and reachable-history secret/privacy scan.
- [ ] Build the invariant-to-implementation-to-test evidence matrix.

No edits to claude-work were made. No Windows process experiment or harness execution was performed.


## Repository quality baseline — 2026-12-08
- [x] Enumerate current chatgpt-work tracked tree; no previous CI workflow or dependency/package manifest found.
- [x] Add `.github/workflows/guardian-policy-tests.yml` for Windows/Python 3.11, 3.12 and 3.13.
- [x] Add `docs/REQUIREMENTS_TRACEABILITY.md` with requirement-to-implementation-to-test evidence.
- [x] Update README with the standard-library test command and readiness boundaries.
- [x] Add audit findings for all four branches being unprotected and public commit metadata exposing a personal author email.
- [ ] Verify the latest hosted Actions run and all matrix jobs; fix any observed failures.
- [ ] Owner approval required before changing branch protection or repository settings.
- [ ] Owner to verify GitHub noreply identity for future local commits.
- [ ] Any history rewrite requires explicit owner approval and a coordinated collaborator migration.
- [ ] Complete full secret scan of all reachable branches and Git history.

The new CI workflow is a narrow pure-policy regression check, not a Guardian system-security certification. No tests are considered passed until the hosted run reports success.


## CI remediation and verification — 2026-12-08
- [x] Fix checkout failure by fetching branch refs with `fetch-depth: 0`.
- [x] Pin `actions/checkout` v7.0.1 and `actions/setup-python` v7.1.0 to immutable commit SHAs.
- [x] Add `tests/__init__.py` after hosted unittest discovery reported the start directory was not importable.
- [x] Verify run 48040597030: 17/17 tests pass on each of Python 3.11, 3.12 and 3.13 (51 total executions) on Windows Server 2025.
- [x] Record CI result and limits in audit, security review and traceability matrix.
- [x] Bounded regex scan of 24 current tracked text files found no selected common secret patterns; full history scan remains outstanding.
- [x] Sync owner-approved inscription content to chatgpt-work only; main untouched.
- [ ] Execute unit tests on actual Windows 11 laptop when locally convenient.
- [ ] Full-history secret/privacy scan.
- [ ] Review branch divergence and owner-gated repository protection.


## Guardian IPC design — 2026-12-08
- [x] Add transport-neutral `docs/GUARDIAN_IPC_THREAT_MODEL.md`.
- [x] Define trust roles, Guardian-only authorization, exact-action one-use capabilities, freshness/replay controls, state epochs and emergency race requirements.
- [x] Document Windows endpoint identity/ACL controls and same-user process-isolation limitations.
- [x] Clarify Guardian component supervision versus Executor user-requested computer actions in `ARCHITECTURE.md`.
- [ ] Compare candidate IPC transports and document trade-offs.
- [ ] Resolve same-user threat model, privilege model, identity proof and capability/key custody.
- [ ] Obtain independent design review before any IPC implementation.


## CI workflow efficiency
- [x] Add path filters for `guardian/**`, `tests/**` and the workflow file on pushes/PRs.
- [x] Keep manual dispatch enabled.
- [ ] Verify the latest hosted run for the path-filtered workflow definition.


## Review process guardrail
- [x] Add `.github/pull_request_template.md` with evidence-based tests, security impact, owner-gate and rollback sections.
- [ ] Apply it to future PRs and require independent review for Guardian/IPC/process/browser security changes.


## CI completion evidence
- [x] Verify run 48041670986 after path-filter changes: Windows Server 2025 with Python 3.11, 3.12 and 3.13 all succeeded; 17 tests per job.
- [x] Record exact workflow commit and run in audit, security review and traceability matrix.


## IPC design hardening
- [x] Add mutual endpoint identity requirements to the IPC draft.
- [x] Specify atomic one-use authorization consumption before protected side effects.
- [x] Specify duplicate-request non-reexecution and unresolved outcomes after disconnect/crash.
- [x] Add IPC-specific owner gates in `OWNER_REVIEW.md` §F.
- [ ] Complete technology-specific transport comparison and independent protocol review.


## Branch integration review
- [x] Record divergence at parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`: chatgpt-work 172 ahead / 5 behind main.
- [x] Confirm .gitignore content matches and owner-approved inscription text is synchronized.
- [ ] Before any integration, review the five main-only commits and current chatgpt-work governance changes; obtain explicit owner approval for the integration method.
- [ ] Do not merge to main, rebase, force-push or rewrite history without explicit approval.


## Gemini review batch handoff
- [x] Add pinned PowerShell batch builder and three-batch review instructions.
- [x] Add PowerShell syntax check to Windows CI for tools/ changes.
- [x] Confirm syntax check passes in run 48043203542.
- [ ] Owner runs the script locally; confirm three ZIPs and SHA-256 inventories before upload.
- [ ] Obtain full Gemini coverage report for all batch files and independently validate findings.


## Gemini batch tooling evidence
- [x] PowerShell syntax parser passed in run 48043203542 on hosted Windows Server 2025 / PowerShell 7.
- [x] Python 3.11, 3.12 and 3.13 jobs each passed all 17 Guardian policy tests.
- [x] Hosted Windows PowerShell 5.1 run 48117016999 verified all three archives after the latest path/empty-file/read-back fixes (9/7/6 source files); follow-up run 48117410771 passed after TLS 1.2-only hardening. The local owner run remains useful to create upload-ready ZIPs on the owner's Desktop.

## Gemini handoff runtime evidence
- [x] Hosted Windows PowerShell 5.1 run 48043681363 created and verified all three archives (9/7/6 source files) with SHA-256 manifests.
- [x] Same run passed all 17 Guardian tests on Python 3.11, 3.12 and 3.13.
- [ ] Owner runs the script locally to create the ZIPs on Desktop and uploads them to Gemini.
- [ ] Validate Gemini's coverage report and findings before accepting any proposed change.


## Antigravity security-audit remediation queue — 2026-12-08

- [x] Split deterministic Guardian policy tests from network-dependent Gemini review-batch tooling validation.
- [x] Keep the Gemini snapshot commit pin unchanged because the pinned revision is intentional and documented for reproducible review archives; correct the reported distance separately (10 commits behind the reviewed branch tip at the audit snapshot, not 9).
- [x] Add ZIP read-back length and SHA-256 verification; encode URL path segments; reject empty downloads except the explicitly allowlisted empty tests/__init__.py package marker.
- [x] Add decision-ready role-identity alternatives and an Executor path/process-input security specification.
- [x] Correct CI evidence wording and clarify that the security review is ChatGPT-coordinated, not an independent external audit.
- [ ] Owner resolves same-user attacker scope and chooses an OS-backed Core/Executor role boundary.
- [ ] Owner resolves in-flight FREEZE cancellation semantics before enabling actions.
- [ ] Owner resolves persistence, human authentication/confirmation and interrupted-DISENGAGING recovery before GuardianController implementation.
- [ ] Review and correct the duplicate T07-5 definition on claude-work with that branch's contributor; no edits made to that branch.
- [ ] Run each Windows Job Object harness stage only after its separate explicit owner approval.
- [ ] Complete synthetic-only browser/ERP adapter design and tests; no real ERP access.


## Guardian controller core implementation — 2026-12-08

- [x] Add typed controller, repository, verifier, action registry and shutdown evidence contracts.
- [x] Add fail-closed startup and recovery markers.
- [x] Add a bounded in-memory metadata queue; no action dispatch is exposed.
- [x] Add shutdown evidence verification and final state recheck.
- [x] Add fake-adapter unit tests for races, persistence failure, evidence failure and disabled default assembly.
- [x] Verify controller core run 48123111382: 59 tests per Python version (3.11/3.12/3.13), 177 total executions.
- [x] Verify the expanded 59-test suite after safe disabled assembly tests: run 48123111382 passed on all three Python versions.
- [ ] Implement production repository, authentication UI, IPC, action-capability and Windows process-supervision adapters only after their owner/security gates.

## Guardian storage and shutdown orchestration — 2026-12-08

- [x] Define the graceful-shutdown notification protocol and gate evidence finalization on its typed acceptance result.
- [x] Add retryable/idempotent notification handling; coordinator failure leaves Guardian DISENGAGING.
- [x] Add SQLite transactional repository candidate and repository/controller integration tests.
- [x] Document SQLite's limitations and owner acceptance gates in `docs/GUARDIAN_STORAGE_DESIGN.md`.
- [ ] Owner/security review: decide final database path, ACL, authenticated integrity/anti-rollback key strategy, backup and first-install/recovery workflow.
- [ ] Implement the actual process/component coordinator over the selected authenticated IPC boundary.

## Immediate FREEZE notification handoff — 2026-12-08

- [x] Define the `FreezeCoordinator` contract: nonblocking/idempotent gate closure notification to Core/Executor, preserving conversation/microphone and avoiding in-flight rollback claims.
- [x] Implement local gate closure and queue clearing before persistence or component notification.
- [x] Implement failure handling and `retry_freeze_notification()`; failed notification leaves Guardian FROZEN.
- [x] Add tests for delivery, failure, retry, startup-FROZEN notification and in-flight action non-cancellation.
- [x] Verify 92 tests per Python version in hosted Windows run 48126744008.
- [ ] Implement the actual authenticated IPC-based Core/Executor receivers only after owner-approved role identity and transport decisions.


## Guardian action capability and in-flight registry — 2026-12-08

- [x] Add bounded in-flight action reservation/completion registry.
- [x] Add one-use opaque action grants bound to executor principal/connection, exact request/action digest and epoch.
- [x] Serialize capability consumption with controller state transitions; stale FREEZE/DISENGAGE epochs deny consumption.
- [x] Connect completion to controller and shutdown verification; DISENGAGED is blocked while reservations remain.
- [x] Verify 134 tests on Python 3.11/3.12/3.13 in hosted run 48132271749.
- [ ] Implement actual authenticated Core/Executor IPC and OS-backed role identity before issuing any production grant.
- [ ] Implement operation-specific canonical action validation and a real Executor side-effect adapter.


## Guardian action lifecycle, resume handoff and resource hardening — 2026-12-08

- [x] Add bounded in-memory one-use capability ledger bound to Executor identity assertion, request ID, operation, canonical digest, state epoch, runtime ID and short monotonic expiry.
- [x] Add bounded in-flight action registry; consumption reserves work before returning success, and duplicate IDs/capacity exhaustion fail closed.
- [x] Serialize audit, capability consumption and in-flight reservation with the Guardian state lock so FREEZE/DISENGAGE cannot overtake an accepted action.
- [x] Require trusted completion to match the original Executor connection, action digest, state epoch and Guardian runtime ID; reject stale-runtime completion.
- [x] Keep reservations visible through FREEZE and DISENGAGING; final shutdown evidence cannot pass while actions remain in flight.
- [x] Add two-phase resume handoff: peer FREEZE acknowledgement before human resume verification; peer resume acknowledgement after persisted RUNNING and before local action gate opens.
- [x] Add retryable fail-closed resume notification and stale-ack race protection.
- [x] Hard-cap metadata queue capacity at 4,096 and reject bool-as-int configuration.
- [x] Verify run 48133375570: 136 tests per Python 3.11, 3.12 and 3.13 (408 executions) on hosted Windows Server 2025.
- [ ] Owner/security review of same-user attacker scope, Guardian privilege, IPC transport and Core/Executor role identity.
- [ ] Implement authenticated IPC and real peer notification receivers only after those decisions are recorded.
- [ ] Implement a production action canonicalizer and real Executor adapter; no action dispatcher currently exists.
- [ ] Decide authenticated storage integrity, anti-rollback, Windows DACLs and key custody before selecting/wiring a persistent repository into the default assembly.
- [ ] Complete real Windows process launch/Job Object supervision only after separately approved harness stages and creator-death blockers are addressed.


### Final Guardian lifecycle verification — 2026-12-08

- [x] Enforce the hard queue-capacity maximum of 4,096 and reject bool-as-int values.
- [x] Require the original runtime ID to complete an in-flight action; reject stale-runtime completion without clearing the reservation.
- [x] Verify the full 136-test suite on Python 3.11, 3.12 and 3.13 in hosted run 48133926962 (408 executions).
- [ ] Keep all operational use disabled until authenticated IPC/OS role identity, production authentication, authenticated persistence integrity, action canonicalization/dispatch and Windows process evidence are implemented and reviewed.


## Guardian status reconciliation — 2026-12-09

- [x] Add standalone Windows Job Object supervisor reference adapter at `guardian/windows_job.py`.
- [x] Add standalone adapter and failure-path harnesses under `tools/windows_job_harness/`.
- [x] Correct capability/FREEZE race test fixture and confirm hosted Windows matrix run 48135607442 passed.
- [x] Confirm hosted Windows matrix run 48139619345 passed after the supervisor adapter source change.
- [x] Add `docs/GUARDIAN_READINESS_MATRIX.md` and reconcile README, project status, owner review and traceability claims.
- [ ] Keep the adapter disconnected from operational Guardian assembly until complete launch/descendant evidence, authenticated identity, creator-death recovery and independent review are resolved.
- [ ] Continue only specified, platform-independent implementation and static review while owner decisions remain open.


## Windows supervisor cleanup follow-up — 2026-12-09

- [x] Retain unresolved failed-launch process handles.
- [x] Retry failed-launch termination and wait from supervisor close.
- [x] Add mocked regression coverage and verify 148 tests on all three hosted Windows/Python matrix jobs (run 48342178739).
- [ ] Resolve handle-pinned executable and working-directory validation.
- [ ] Define explicit environment and resource/argument bounds.
- [ ] Close creator-death and descendant-completeness blockers before integration.


## Core and Executor reference milestone — 2026-12-10

- [x] Add `core/task_graph.py` with bounded DAG validation, operation membership, dependency/cycle checks and deterministic ordering.
- [x] Add `executor/registry.py` with typed operation metadata, primitive parameter rules and empty-by-default registry.
- [x] Require human approval for all non-read-only specs and forbid automatic idempotent retry for mutations.
- [x] Snapshot caller-owned parameter dictionaries before validation.
- [x] Add architecture/build plan and static review documents.
- [x] Rename and widen the CI workflow to cover Guardian, Core, Executor, future protocol and test changes.
- [x] Hosted Windows run 48525858066 passed 202 tests on Python 3.11, 3.12 and 3.13.
- [ ] Define synthetic-fixture operation schemas and add no-side-effect end-to-end proposal tests.
- [ ] Keep default Executor registry empty until owner-approved policy, Guardian authorization and Windows validation exist.

## Executor red-team hardening milestone — 2026-12-10

- [x] Add deterministic Executor action canonicalization bound to request ID, Guardian runtime, epoch, operation/schema, budgets, risk/retry metadata and typed parameters.
- [x] Add independent Guardian action canonicalization without importing Executor code; verify byte-for-byte and digest equality across components.
- [x] Harden registry type checks and reject Unicode control/format/surrogate spoofing characters.
- [x] Include authorizer latency in the cooperative dispatcher deadline; reject malformed/pre-cancelled requests before authorization.
- [x] Add a bounded transport-neutral frame codec with strict envelope parsing, duplicate-key rejection, payload/depth/item/string/integer limits, no floats and exact length validation.
- [x] Add deterministic randomized protocol round-trip tests (200 generated envelopes).
- [x] Add a thread-safe per-dispatcher token bucket charged before validation and authorization; test burst, refill, clock failure/rollback and concurrent flood attempts.
- [x] Add immutable redacted execution receipts for status reporting; never include raw output, secrets or arbitrary exception messages.
- [x] Add synthetic end-to-end Guardian→Executor reference-flow tests for issue/consume/start/dispatch/complete, freeze and expiry.
- [x] Add static AST checks against process/network/dynamic-code primitives in the current Executor package.
- [x] Research/map risks against OWASP Agentic Top 10 2026, OWASP Excessive Agency, NIST agent identity guidance, ACSC secure AI testing guidance and MITRE ATLAS.
- [x] Hosted Windows run [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069) passed 339 tests per job across nine jobs (3,051 executions).
- [x] Wire independent Guardian digest recomputation into the in-memory capability ledger on both issue and consume, including runtime/epoch binding.
- [x] Add an independent Guardian-owned empty-by-default operation registry/policy validator; never rely on caller-supplied risk or approval metadata.
- [ ] Populate only owner-approved synthetic operation specs and implement a real Guardian-controlled human-approval adapter.
- [ ] Implement authenticated Guardian↔Executor IPC after OS role identity/transport decisions are approved.
- [ ] Build an isolated, killable worker and hard cancellation/resource controls.
- [ ] Keep default registry empty and real side effects disabled until owner decisions, local Windows tests and independent review pass.



### Credential-scan test follow-up

**Closed for the bounded CI scope in run 49246407277.** The scanner runs under Windows PowerShell 5.1 and the synthetic current-file/history detection plus value-redaction tests run under PowerShell 7. A prior global synthetic-value allowlist was removed after review. The only history exceptions are five reviewed immutable commit/path pairs containing old synthetic test fixtures; the same synthetic value is still detected in a different path/current tree and history. The scanner checks six selected credential patterns only and is not a complete secret/privacy audit.


### Latest Guardian validation — 2026-12-14

Run [49246407277](https://github.com/thupra0/JARVIS/actions/runs/49246407277) passed 14/14 hosted jobs. The 12 Python matrix jobs each passed 724 tests (8,688 full-suite executions total); standard-user AppContainer isolation passed; and the bounded credential scan plus isolated synthetic current/history detection and redaction tests passed. No selected-pattern matches were found in current tracked text files or reachable Git history after the five exact historical synthetic-fixture commit/path exceptions. This is not a full secret audit or owner Windows 11 acceptance. Production Guardian remains blocked.


### Python 3.15 / repository-wide compile CI — 2026-12-14

**Verified green:** GitHub Actions run [49248272984](https://github.com/thupra0/JARVIS/actions/runs/49248272984) completed **17/17 jobs successfully** on PR #11 head commit `598310675df5f655d44da5636e7a66a1a408b5a07b8ae00538fdc6fad4999cf0`. The 15-job matrix covers Python 3.11–3.15, three repetitions each. All three Python 3.15 jobs passed repository-wide `python -m compileall -q .`, the full unit suite, focused Guardian/IPC/Executor checks, Job Object tests and AppContainer probes; run 1/3 logs explicitly report 724 tests and OK. The standard-user AppContainer probe and bounded six-pattern credential sweep also passed.

This is hosted Windows runner evidence only, not owner Windows 11 acceptance or comprehensive secret/privacy scanning. Guardian remains NOT PRODUCTION-READY and protected actions remain disabled.


### Guardian descendant-drain and bypass red-team — 2026-12-14

- [x] Harden public `WindowsJobSupervisor.terminate_all()` to require Job Object `ActiveProcesses == 0`, after direct process handles are waited, exit codes captured and retained process/thread handles released.
- [x] Make supervisor shutdown one-way: reject new process launches/resumes after termination begins.
- [x] Add mocked timeout, accounting, handle-release and cached-exit-code tests.
- [x] Add a real Windows parent + four inherited children drain harness; confirm kernel accounting reaches zero.
- [x] Add Guardian gateway bypass tests for malformed messages, type confusion, channel direction/identity, principal binding and expired grants.
- [x] Verify hosted CI run [49301735888](https://github.com/thupra0/JARVIS/actions/runs/49301735888), 17/17 jobs; Python 3.15 full suite 747 tests and focused Guardian smoke 131 tests.
- [ ] Integrate the verified Job Object drain into GuardianController only after complete process-creation coverage and external-resource evidence are available.
- [ ] Resolve the CreateProcessW/JOB_LIST creator-death window; no full process-coverage claim until resolved.
- [ ] Complete actual restricted SCM service, Session 0 IPC, WebAuthn, authenticated persistence, emergency-control transport, independent red-team and owner Windows 11 acceptance.

This is a reference-adapter hardening milestone, not production Guardian completion. Protected actions remain disabled.


### Real AppContainer Guardian pipe E2E — 2026-12-14

- [x] Build a disposable AppContainer Python runtime/module bundle under LocalState and launch the Executor process suspended with Job Object membership before resume.
- [x] Exercise real GuardianExecutorPipeService, named pipe, authenticated session handshake, GuardianActionGateway, ExecutorGuardianClient and GuardianBoundExecutor across processes.
- [x] Verify actual AppContainer peer PID + creation FILETIME + user/session/package identity before accepting the channel.
- [x] Complete one synthetic READ_ONLY operation; handler called exactly once.
- [x] Deny unknown operation, no-grant ACTION_EXECUTE, consumed-capability replay and forged ACTION_COMPLETE.
- [x] Confirm no pending grants or in-flight actions after disconnect.
- [x] Verify [run 49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895): 17/17 jobs; Python 3.15 full suite 747, Guardian smoke 131, repository-wide compile and Job Object drain passed.
- [ ] Replace the standard-user service identity test substitution with real restricted SCM service identity and service-object DACL acceptance.
- [ ] Run Session 0 to interactive-session E2E with production service identity and real durable repository.
- [ ] Complete launch coverage, persistence anti-rollback, WebAuthn, cross-process emergency controls, independent red-team and owner Windows 11 acceptance.

Test boundary: service SID verification is intentionally bypassed in this standard-user harness; the client binds to the expected server PID and same user SID. The server-side AppContainer peer authentication is real. This is not production service acceptance. Protected actions remain disabled.


## 2026-12-14 — Extended same-user IPC red-team passed

The real AppContainer pipe E2E now also proves:
- [x] Same-user endpoint squatting: an attacker creates the exact pipe name first; Guardian's first-instance pipe creation fails closed before any authenticated session.
- [x] Same-package process impersonation: a second AppContainer process has the same user SID, package SID and session as the provisioned Executor but a different PID and creation FILETIME. Guardian rejects its HELLO before session bootstrap.
- [x] One-use capability replay while the original action is already in-flight is denied.
- [x] Replay after completion remains denied; execute without a grant and forged completion without a started action remain denied.
- [x] Only the single authorized read-only handler invocation occurs; pending grants and in-flight action state are empty after disconnect.

Latest PR-head run [49309691999](https://github.com/thupra0/JARVIS/actions/runs/49309691999) passed **17/17 jobs**. This remains a hosted standard-user harness with service-SID verification deliberately substituted; it is not SCM service or owner Windows 11 acceptance.


## 2026-12-14 — Canonical authenticated persistence codec/verifier prototype

- [x] Add `guardian/authenticated_records.py` with domain-separated canonical binary formats for audit events, state records and monotonic anchors.
- [x] Add strict bounded decoders that reject unsupported schema versions, unknown state/event values, invalid optional flags, non-ASCII identifiers, truncation, overlong fields and trailing bytes.
- [x] Add SHA-256 record digests and an ordered audit-chain verifier that checks sequence continuity, previous-digest links, event digests and per-record signatures.
- [x] Bind the signed state record to the exact audit sequence, previous audit digest and current audit head.
- [x] Add a monotonic-anchor verifier that requires exact revision, runtime ID, state digest, audit sequence/head and key ID equality. Missing or mismatched anchors fail closed; there is no repair or rollback path.
- [x] Add tests for key rotation across audit events, tampering, signature failure, sequence gaps/duplicates/reordering, broken digest links, anchor rollback/advance, unknown keys, malformed encodings and empty first-install audit state.
- [x] Latest code-head run [49312046112](https://github.com/thupra0/JARVIS/actions/runs/49312046112): **17/17 jobs passed**; Python 3.15 full suite **769 tests**, repository-wide compile passed, and the real standard-user AppContainer Guardian/Executor E2E red-team remained green.

### Explicit limits
The test signer is an HMAC test double only. No production CNG ECDSA-P256 key provider, key ACL/provisioning/rotation, protected HKLM monotonic-anchor DACL, SQLite transaction integration, crash-consistency recovery or Windows 11 acceptance is implemented by this codec. It is a pure canonical-format and verification foundation; it must not be used as authoritative production persistence until those adapters and acceptance tests exist.


### Guardian process containment follow-up — 2026-12-14

- [x] Move generic supervisor launch to PROC_THREAD_ATTRIBUTE_JOB_LIST creation-time Job Object assignment.
- [x] Register retained process/thread handles before resume and verify membership from the retained process handle.
- [x] Preserve and report unresolved launch cleanup rather than dropping the process handle.
- [x] Add mocked JOB_LIST/ordering regression coverage and update native failure injection to the creation-time membership verification boundary.
- [ ] Resolve the still-uncertain creator-death-while-inside-CreateProcessW case from authoritative API contract/recovery evidence.
- [ ] Integrate the reference supervisor into the actual Guardian process/service lifecycle with complete process and non-process resource evidence.

No local Windows 11 test or service installation was performed. Hosted CI must pass before treating this checkpoint as validated; Guardian remains NOT PRODUCTION-READY.


### Creation-time Job Object launch hardening — hosted validation complete

- [x] Generic supervisor launch now uses PROC_THREAD_ATTRIBUTE_JOB_LIST and verifies membership before resume.
- [x] Retained process/thread handles are registered before resume; failed cleanup remains tracked and reported.
- [x] Mocked contract tests and native Windows failure-path harness updated.
- [x] Hosted Windows run [49327878641](https://github.com/thupra0/JARVIS/actions/runs/49327878641) passed 17/17 jobs; Python 3.15 run 1/3 reports 132 smoke tests and 777 full-suite tests.
- [ ] Creator death inside CreateProcessW remains unresolved; no production readiness claim.
- [ ] Actual restricted SCM service integration, complete process/resource evidence and owner Windows 11 acceptance remain open.


### F5 WebAuthn challenge lifecycle prototype — 2026-12-14

- [x] Add in-memory one-use challenge ledger with transition/runtime/epoch/revision/state/request/digest binding.
- [x] Add expiry, one-outstanding-per-purpose, concurrent verification reservation, snapshot recheck, cancellation and invalid-attempt cooldown.
- [x] Add 21 synthetic tests and include them in Guardian smoke.
- [ ] Native Windows WebAuthn, credential enrollment/storage, signature/UP/UV/RP-ID/origin verification, trusted display, durable lockout and controller integration remain open.
- [ ] Do not enable protected transitions from this prototype.


### WebAuthn challenge lifecycle — hosted validation complete

- [x] In-memory one-use transition challenge ledger with runtime/epoch/revision/state/request/digest binding.
- [x] Expiry, replay, concurrency, stale snapshot, cancellation and five-attempt cooldown coverage.
- [x] 21 synthetic tests included in focused Guardian smoke.
- [x] Run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438) passed 17/17 jobs; smoke 152 tests; Python 3.15 full suite 797 tests.
- [ ] Native Windows WebAuthn, credential provisioning, trusted UI, durable lockout and GuardianController integration remain open.


### F5 concurrent cooldown race fix — 2026-12-14

- [x] Recheck cooldown atomically at final challenge consumption; an in-flight successful assertion cannot clear a lockout triggered by concurrent invalid assertions.
- [x] Add deterministic concurrency regression; 21 WebAuthn challenge-ledger tests.
- [x] Hosted Windows run [49331947011](https://github.com/thupra0/JARVIS/actions/runs/49331947011) passed 17/17 jobs across Python 3.11–3.15, three repetitions each; Python 3.15 smoke 153, full suite 798.
- [ ] Native WebAuthn, credential lifecycle, trusted display, durable lockout and GuardianController integration remain open.


### CNG key ACL principal-policy hardening — 2026-12-14

- [x] Require explicit Guardian and maintenance SIDs; remove implicit SYSTEM principal.
- [x] Require protected DACL, exact two-principal allow-list and trusted owner.
- [x] Label result principal-only; do not claim access-mask verification.
- [x] Add 11 pure tests to Guardian smoke.
- [x] Hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17; smoke 164 tests; Python 3.15 full suite 810 tests.
- [ ] Establish provider-specific ACE access-mask semantics and validate on Windows 11.
- [ ] Implement CNG key provisioning, authenticated SQLite repository and protected HKLM monotonic anchor.


### CNG key ACL principal-policy foundation — 2026-12-14

- [x] Require explicit Guardian service and maintenance SIDs; exact protected DACL principal set and owner allow-list.
- [x] Remove implicit SYSTEM trust and rename result to key_acl_principals_verified.
- [x] Add 11 pure policy tests; focused smoke includes them.
- [x] Hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17 jobs; Python 3.15 smoke 164, full suite 810.
- [ ] Validate ACE access masks/provider-specific KSP semantics and real Windows 11 service/maintenance tokens before production key custody.


### Authenticated SQLite repository reference adapter — 2026-12-14

- [x] Add signed state/audit SQLite repository and external anchor CAS protocol.
- [x] Explicit FROZEN first install, full verification, bounded audit history, strict row types and write-lock re-verification.
- [x] SQLite-first/anchor-second ordering, poisoned failure state and in-transaction readback before SQLite COMMIT.
- [x] Test trigger tampering, malformed storage types, history bounds and concurrent writers; 23 repository tests.
- [ ] Concrete protected HKLM anchor, production CNG key provisioning/ACL, crash recovery, backup/restore and Windows 11 acceptance.
- [ ] GuardianController integration remains blocked; no production persistence claim.


### Authenticated SQLite prototype hosted validation complete

- [x] Run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937) passed 17/17 jobs.
- [x] Focused Guardian smoke passed 187 tests; Python 3.15 full suite passed 833 tests.
- [x] All 15 Python matrix jobs, repository-wide compile, native Job Object harness, AppContainer/IPC E2E and bounded scanner passed.
- [ ] Concrete protected HKLM anchor with cross-process CAS, CNG key provisioning/access-mask policy, protected DB ACL and Windows 11 crash/recovery acceptance remain open.
- [ ] Keep authenticated repository out of GuardianController until production gates pass.


### HKLM monotonic-anchor adapter prototype — 2026-12-14

- [x] Pre-provisioned HKLM adapter with random Global mutex, cross-process CAS, RegFlushKey and readback.
- [x] Fail-closed handling for malformed registry values, mutex timeout/abandon/release, flush/readback and handle cleanup.
- [x] Dedicated maintenance NT SERVICE SID; interactive user SID is rejected.
- [x] Fake API tests and authenticated SQLite repository integration test.
- [ ] Validate registry and mutex ACE access masks; current descriptor inspector is principal-only.
- [ ] Owner-approved key/DACL provisioning and actual Windows 11 service-token, crash/recovery and power-loss acceptance.
