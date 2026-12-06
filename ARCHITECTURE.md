# JARVIS — System Architecture

## 1. Overview

JARVIS is a lightweight, voice-first Windows desktop AI assistant.

The system uses three independent local processes:

- Guardian: emergency authority, state ownership and policy enforcement.
- Core: voice, conversation and AI-provider integration.
- Executor: performs approved computer actions.

The architecture is designed for a ₹0 budget and an 8 GB RAM Windows laptop. Keep dependencies and background resource use lightweight.

## 2. Guardian Process

Guardian responsibilities:

- Own RUNNING, FROZEN, DISENGAGING and DISENGAGED state.
- Control FREEZE and DISENGAGE independently of Core and external AI.
- Authenticate human recovery/authorization where required.
- Reject protected actions whenever state or policy does not permit them.
- Authorize Executor actions directly.
- Supervise Core, Executor and tracked worker processes.
- Persist emergency state safely and maintain local emergency audit logs.

Guardian must not depend on Core to activate or enforce emergency controls.

### Emergency-state invariants

**FREEZE**
- Immediate, one-step activation; no pre-activation confirmation.
- Stop automation, cancel queued work and block new computer actions.
- Keep conversation and microphone available.
- Resume only after explicit human authorization.

**DISENGAGE**
- Requires deliberate human confirmation through a Guardian-controlled path before shutdown begins.
- Once confirmed, Guardian enters DISENGAGING and blocks new actions.
- DISENGAGING is irreversible for the current runtime; no recovery to RUNNING or FROZEN.
- Guardian stops AI sessions, microphone/voice activation, workers and tracked child processes.
- Guardian verifies termination and resource release before declaring DISENGAGED.
- If shutdown cannot be verified, remain DISENGAGING (possibly surfaced as stalled), log the failure and never claim successful disengagement.

**DISENGAGED**
- Terminal for the current runtime.
- Restart requires manual launch and authentication.

### Crash behaviour

A persisted DISENGAGING or DISENGAGED state must never cause automatic entry into RUNNING on restart. Missing, corrupt or ambiguous state must fail closed. The exact interrupted-shutdown recovery workflow remains an implementation decision.

## 3. Core Process

Responsibilities:

- Handle voice input and output.
- Manage conversations.
- Communicate with AI providers.
- Maintain conversation context.
- Request actions from Executor.
- Respect Guardian state and permissions.

Core cannot authorize its own actions or override Guardian.

## 4. Executor Process

Responsibilities:

- Launch approved applications.
- Perform permitted file operations.
- Execute approved terminal commands.
- Interact with Windows.
- Return verified results.

Executor is the only process permitted to perform computer actions.

Before each protected action, Executor must obtain a fresh authorization directly from Guardian. It must fail closed if Guardian is unavailable, denies the action, or the authorization is stale. Core-supplied approval data is not a substitute for Guardian authorization.

Executor-created child processes must be tracked and contained where possible. Windows Job Objects are a candidate mechanism; their exact configuration and escape behaviour require testing on the target Windows environment.

## 5. AI Provider System

Use a provider-independent interface.

Potential providers:
- ChatGPT
- Claude
- Gemini
- Local models where practical

Never assume paid API access is available.

## 6. Collaboration System

All AI contributors share:
- PROJECT_RULES.md
- ARCHITECTURE.md
- DECISIONS.md
- TASK_BOARD.md

Each AI works on its assigned Git branch. Reviews and tests are required before changes are merged. The human owner approves all merges into main.

Current collaboration:
- ChatGPT: architecture, coordination and review.
- Gemini: active independent security reviewer and test designer for the current Guardian milestone.
- Claude: planned primary implementation engineer when available.

## 7. Logging

Record locally:
- Commands requested.
- Actions performed.
- Files changed.
- AI provider used.
- Errors and test results.
- Permission decisions.
- Emergency requests, confirmations, state transitions and shutdown outcomes.

Redact secrets. Logs must distinguish a DISENGAGE request, DISENGAGING progress, stalled/failed shutdown and verified DISENGAGED completion.

## 8. Development Priority

1. Finalize and independently review Guardian invariants.
2. Harden and test the Guardian state machine.
3. Build the state-owning Guardian controller and authorization flow.
4. Add crash-safe persistence and audit logging.
5. Spike-test Windows process supervision and authenticated IPC.
6. Build Core.
7. Build Executor integration.
8. Add voice and desktop capabilities.
9. Add AI collaboration features.

## 9. Safety Principle

No AI model may override Guardian, authentication, permission enforcement or emergency controls. Safety-critical enforcement must be local, explicit, testable and fail closed.
