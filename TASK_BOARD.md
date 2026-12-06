# JARVIS — AI Collaboration Task Board

## Project Status

Phase: Guardian state-machine hardening  
Budget: ₹0  
Main branch: main  
Active development branch for ChatGPT: chatgpt-work

## Collaboration Rules

- Every AI reads PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md before contributing.
- Each AI works only on its assigned branch; independent reviews are read-only unless explicitly assigned otherwise.
- Never edit the same task simultaneously without coordination.
- Submit changes and test evidence for review before merging.
- Human approval is mandatory for merging into main.
- Clearly separate approved requirements, recommendations and unresolved decisions.
- Every review must identify the exact branch/commit or uploaded snapshot inspected.

## AI Roles

### ChatGPT
Role: Architect, coordinator and reviewer.

Responsibilities:
- Maintain architecture and decision consistency.
- Coordinate milestones and handoffs.
- Review security and implementation.
- Prepare test plans and evaluate evidence.

### Claude
Role: Planned primary implementation engineer (currently unavailable).

Responsibilities:
- Implement approved tasks.
- Write maintainable code and tests.
- Document changes, actual test results and limitations.

### Google AI Studio (Gemini models)
Role: Independent researcher, security reviewer and test designer.

Responsibilities:
- Independently challenge Guardian designs.
- Identify security flaws and edge cases.
- Design concrete tests with expected outcomes.
- Review implementation evidence when the exact files/commit are supplied or repository access is verified.
- State clearly when its review is limited to uploaded files rather than the live repository.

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

**Status:** Implemented on chatgpt-work; 11 unit tests passed in an isolated local validation run. Target Windows/Python 3.13 execution and independent Google AI Studio review of the actual current branch are still pending.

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
- [x] Add exhaustive default 4x4 state-pair coverage, guarded-transition tests, invalid-input tests and immutability tests.
  - Acceptance: python -m unittest discover -s tests -v passes all 11 tests.

**Security boundary note:** The predicate's Boolean arguments are assertions, not proof. The future GuardianController must independently authenticate/confirm/verify and be the only production caller. No controller or Windows process enforcement is implemented in Milestone 1A.

## Milestone 1B — Guardian Controller and Human Authorization

**Status:** Pending design reconciliation and independent Google AI Studio review of the actual current branch.

Dependencies: Milestone 1A; approved confirmation and recovery requirements.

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
- [ ] Define restart after DISENGAGED and interrupted DISENGAGING.
  - Acceptance: manual startup and required authentication are enforced; incomplete shutdown is never silently treated as completed.

## Milestone 1D — Process Supervision and Executor Gate

Dependencies: state controller, persistence contract and Windows-specific spike tests.

- [ ] Track Guardian-managed workers and child processes.
  - Acceptance: every launched process is tracked; tests verify whether descendants remain contained when parents exit.
- [ ] Evaluate Windows Job Objects and termination verification.
  - Acceptance: a Windows test demonstrates normal termination, child cleanup, hung-worker handling and failure reporting; no false DISENGAGED state.
- [ ] Implement direct Guardian-to-Executor authorization.
  - Acceptance: Executor denies protected actions on FREEZE/DISENGAGING/DISENGAGED, Guardian disconnect/timeout, malformed request or stale authorization; Core approval alone is rejected.
- [ ] Bound IPC payloads, queues and request rates.
  - Acceptance: flood tests do not cause unbounded queue growth or memory exhaustion.

## Remaining Owner Decisions

1. Exact Guardian-owned DISENGAGE confirmation interaction and its pre-shutdown timeout/cancellation behaviour.
2. Graceful worker shutdown timeout and escalation/retry policy.
3. Exact FREEZE resume authentication method and failed-attempt lockout policy.
4. Manual startup/authentication procedure after interrupted DISENGAGING.
5. Approval of any proposed monotonic epoch/lease details if those become part of the implementation contract.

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
- [x] Complete initial independent DISENGAGE security review.
- [x] Record revised emergency-control decisions in DECISIONS.md.
- [x] Align ARCHITECTURE.md with the revised Guardian invariants.
- [x] Harden the state model and add initial transition unit tests.
