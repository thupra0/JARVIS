# JARVIS — AI Collaboration Task Board

## Project Status

Phase: Guardian implementation planning — owner-decision gate  
Budget: ₹0  
Main branch: main  
Active development branch for ChatGPT: chatgpt-work  
Latest hosted Windows CI verification: run 48043681363 passed all 17 Guardian transition-policy tests on Python 3.11, 3.12 and 3.13 (51 executions total) on GitHub-hosted Windows Server 2025. This verifies only the pure transition-policy suite on the hosted runner, not the owner's laptop, a running GuardianController, IPC, persistence or Windows process supervision. No Job Object integration experiment is approved or recorded as run.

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

**Security boundary note:** The predicate's Boolean arguments are assertions, not proof. The future GuardianController must independently authenticate/confirm/verify and be the only production caller. No controller or Windows process enforcement is implemented in Milestone 1A.

**Latest test-suite status:** Hosted run 48043681363 passed all 17 test methods on Python 3.11, 3.12 and 3.13 on Windows Server 2025. This is CI evidence for the pure policy suite only; it is not evidence of local Windows 11 behaviour or production Guardian enforcement.

## Milestone 1B — Guardian Controller and Human Authorization

**Status:** Implementation is intentionally on hold until the owner resolves the required design decisions. Do not invent confirmation, authentication, timeout or interrupted-startup behaviour.

Dependencies: Milestone 1A; defined confirmation and authentication flows; an approved fail-closed approach for interrupted startup.

- [ ] Implement a single GuardianController that owns state and serializes transitions.
  - Acceptance: concurrent FREEZE/DISENGAGE/resume requests cannot produce an invalid state or bypass a guard.
- [ ] Implement Guardian-owned DISENGAGE confirmation.
  - Acceptance: Core/AI cannot synthesize confirmation; empty, malformed, stale, timed-out and accidental buffered input are rejected; no state change occurs before valid confirmation.
- [ ] Implement FREEZE resume authentication.
  - Acceptance: Guardian verifies the human before allowing FROZEN-to-RUNNING; failures are rate-limited and logged without exposing secrets.
- [ ] Ensure emergency triggers do not depend on Core health.
  - Acceptance: FREEZE can be activated while Core is stopped or unresponsive.

## Milestone 1C — Persistence and Audit

Dependencies: GuardianController design and startup/recovery decision.

- [ ] Add crash-safe state persistence.
  - Acceptance: interrupted/torn writes never cause startup in RUNNING; missing/corrupt/ambiguous state fails closed.
- [ ] Add local secret-redacted audit logging.
  - Acceptance: request, confirmation result, transitions, shutdown progress, failures and completion are distinguishable; no secrets appear in logs.
- [ ] Define startup after DISENGAGED and interrupted DISENGAGING.
  - Acceptance: manual startup and required authentication are enforced; incomplete shutdown is never silently treated as completed or automatically reset to RUNNING.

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

1. Guardian-owned DISENGAGE confirmation interaction and its pre-shutdown timeout/cancellation behaviour.
2. Graceful worker shutdown timeout, escalation/retry policy and stalled-shutdown presentation.
3. Human-led startup procedure after interrupted DISENGAGING; it must remain fail-closed and must not reverse the original runtime's state.
4. Persistence format, atomic-write strategy and corruption-recovery procedure.
5. FREEZE resume authentication method and failed-attempt lockout/recovery policy.
6. Whether to appoint an independent reviewer, and whom/tool to use.

Any proposed monotonic epoch/lease mechanism remains an engineering detail to document and review if introduced; it is not currently a separate owner decision.


## Owner Review Queue — Separate From Engineering Work

The full decision brief is in [`OWNER_REVIEW.md`](OWNER_REVIEW.md). On 2026-12-08, the owner approved the four harness setup defaults: `spikes/windows_job_object/`, raw results outside Git under `%LOCALAPPDATA%\\JarvisJobHarness\\<run-id>\\`, base Python by default, and Windows 11 as the initial target. Optional/race tests and every execution stage remain unapproved. Guardian product-policy decisions remain open. Browser/ERP pilot decisions E1–E6 are also open; the browser contract is design-only and does not authorize a real ERP pilot.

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
