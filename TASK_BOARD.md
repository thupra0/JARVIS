# JARVIS — AI Collaboration Task Board

## Project Status

Phase: Guardian implementation planning — owner-decision gate  
Budget: ₹0  
Main branch: main  
Active development branch for ChatGPT: chatgpt-work  
Latest owner-run Windows verification: the owner reports that the expanded 17-test Guardian transition suite passed. This is owner-supplied evidence; the exact fresh terminal output was not reproduced in this review. It verifies only the pure transition-policy suite on the owner's Windows environment, not a running Guardian controller or Windows process supervision. No Windows Job Object integration test has been run.

## Collaboration Rules

- Every AI reads PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md before contributing.
- Each AI works only on its assigned branch; independent reviews are read-only unless explicitly assigned otherwise.
- Never edit the same task simultaneously without coordination.
- Submit changes and test evidence for review before merging.
- Human approval is mandatory for merging into main.
- Clearly separate approved requirements, recommendations and unresolved decisions.
- Every review must identify the exact branch/commit or uploaded snapshot inspected.
- No formal independent reviewer has been selected. The owner supplied a one-off Gemini red-team review of the Windows Job Object plan; that review is recorded in SECURITY_REVIEW.md but does not appoint Gemini to an ongoing reviewer role.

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
  - Evidence: the owner reports that all 17 tests passed on Windows. This is owner-supplied evidence; the exact fresh terminal output was not reproduced in this review.

**Security boundary note:** The predicate's Boolean arguments are assertions, not proof. The future GuardianController must independently authenticate/confirm/verify and be the only production caller. No controller or Windows process enforcement is implemented in Milestone 1A.

**Latest test-suite status:** The owner reports that all 17 test methods passed on Windows. This is owner-supplied evidence; the exact fresh terminal output was not reproduced in this review. The earlier captured terminal output in the handoff was 15/15 at `3dc09de`; the 17-test report is newer but has not been independently re-executed here.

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

## Remaining Owner Decisions

1. Exact Guardian-owned DISENGAGE confirmation interaction and its pre-shutdown timeout/cancellation behaviour.
2. Graceful worker shutdown timeout and escalation/retry policy.
3. Exact FREEZE resume authentication method and failed-attempt lockout policy.
4. Human-led startup procedure after interrupted DISENGAGING; it must remain fail-closed and must not reverse the original runtime's state.
5. Approval of any proposed monotonic epoch/lease details if those become part of the implementation contract.
6. Whether to assign an independent reviewer, and whom/tool to use.


## Owner Review Queue — Separate From Engineering Work

These decisions require the human owner's judgement. They are not prerequisites for documentation-only work and have not been silently selected by an AI contributor.

### Windows harness choices

- [ ] Choose the harness folder location (the plan proposes `spikes/windows_job_object/`).
- [ ] Choose whether runtime reports/results remain outside Git (the plan proposes `%LOCALAPPDATA%\\JarvisJobHarness\\<run-id>\\`).
- [ ] Choose the default interpreter (the plan recommends the base interpreter and compares it with the venv in T07-4).
- [ ] Choose supported Windows scope (Windows 10 and 11, or Windows 11 only).
- [ ] Decide individually whether to approve optional/race tests. None is pre-approved.
- [ ] After reviewing the plan and recovery notes, explicitly approve or decline each harness implementation/run stage. Stage 1 creates bounded dummy processes; later stages perform Job Object operations and/or controlled failure injection.

### Guardian policy decisions

- [ ] DISENGAGE confirmation interaction and pre-entry timeout/cancellation behaviour.
- [ ] Graceful worker-shutdown timeout, escalation policy and stalled-shutdown presentation.
- [ ] Human-led startup procedure after interrupted DISENGAGING.
- [ ] Persistence format, atomic-write strategy and corruption recovery.
- [ ] FREEZE resume authentication and lockout/recovery details.
- [ ] Whether to appoint an independent reviewer, and whom/tool to assign.

**No response is needed while the owner is away.** Documentation and static review may continue without resolving these choices; controller implementation and process experiments remain gated.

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

The plan remains documentation only. Gemini's review and ChatGPT's revisions did not execute the harness or perform Windows experiments. No Windows Job Object integration test has been run. ChatGPT's follow-up static red-team pass and cross-document consistency pass are complete; owner review remains before any implementation stage. Owner decisions remain open for harness location, results storage, interpreter default, optional tests, and Windows 10/11 scope. Stage 0 requires the owner's local machine; any later stage that creates jobs, assigns/terminates processes, injects failures, or kills a runner requires separate explicit approval.
