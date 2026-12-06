# JARVIS — AI Collaboration Task Board

## Project Status

Phase: Guardian design finalization  
Budget: ₹0  
Main branch: main  
Active development branch for ChatGPT: chatgpt-work

## Collaboration Rules

- Every AI reads PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md before contributing.
- Each AI works only on its assigned branch.
- Never edit the same task simultaneously without coordination.
- Submit changes and test evidence for review before merging.
- Human approval is mandatory for merging into main.
- Clearly separate approved requirements, recommendations and unresolved decisions.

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

### Gemini
Role: Active independent researcher, security reviewer and test designer.

Responsibilities:
- Independently challenge Guardian designs.
- Identify security flaws and edge cases.
- Design concrete tests with expected outcomes.
- Review implementation evidence when available.

## Current Guardian Milestone

### Design decisions approved by the owner

- [x] FREEZE is immediate and requires no pre-activation confirmation.
- [x] FREEZE blocks automation while keeping conversation and microphone available.
- [x] FREEZE resume requires explicit human authorization.
- [x] DISENGAGE requires deliberate human confirmation before shutdown.
- [x] DISENGAGING is irreversible; no recovery to RUNNING or FROZEN.
- [x] Guardian must verify tracked worker/child-process termination before DISENGAGED.
- [x] Failed or unverifiable shutdown remains DISENGAGING and is logged.
- [x] DISENGAGED requires manual restart and authentication.

### Pending design review

- [ ] Ask Gemini to review the revised DECISIONS.md and ARCHITECTURE.md for consistency with Assignment 01.
- [ ] Resolve exact Guardian-controlled DISENGAGE confirmation interaction.
- [ ] Define graceful shutdown timeout and escalation behaviour.
- [ ] Define startup handling after interrupted DISENGAGING.
- [ ] Define Windows Job Object/process-containment test spike.
- [ ] Define persistence and corruption-recovery details.

### Implementation — blocked pending design review

- [ ] Harden GuardianState values and transition rules.
- [ ] Add exhaustive state-machine tests.
- [ ] Implement GuardianController with serialized state ownership.
- [ ] Implement human authorization flows.
- [ ] Add crash-safe persistence and redacted audit logging.
- [ ] Implement authenticated Guardian-to-Executor authorization.
- [ ] Test worker and child-process shutdown on Windows.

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
- [x] Create ARCHITECTURE.md.
- [x] Create initial Guardian state enum and transition predicate.
- [x] Complete Claude's initial Guardian engineering proposal.
- [x] Complete Gemini's independent DISENGAGE security review.
- [x] Record revised emergency-control decisions in DECISIONS.md.
