# JARVIS — System Architecture

> Early overview. The current architecture is in [`ARCHITECTURE.md` on `work`](https://github.com/thupra0/JARVIS/blob/work/ARCHITECTURE.md).

## 1. Overview

JARVIS is a lightweight, voice-first Windows desktop AI assistant.

The system uses three independent local processes.

## 2. Guardian Process

Responsibilities:
- Control FREEZE and DISENGAGE.
- Manage system-wide automation state.
- Reject actions when frozen or disengaged.
- Remain independent of AI models.
- Maintain emergency event logs.

The guardian must not depend on the AI core to stop automation.

## 3. Core Process

Responsibilities:
- Handle voice input and output.
- Manage conversations.
- Communicate with AI providers.
- Maintain conversation context.
- Request actions from the executor.
- Respect guardian state and permissions.

## 4. Executor Process

Responsibilities:
- Launch approved applications.
- Perform permitted file operations.
- Execute approved terminal commands.
- Interact with Windows.
- Return verified results.

The executor is the only process permitted to perform computer actions.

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

Each AI works on a separate Git branch.

All changes require review and human approval before merging.

## 7. Emergency States

RUNNING:
Normal operation.

FROZEN:
Automation stopped. Conversation remains available.

DISENGAGING:
Shutdown in progress.

DISENGAGED:
All JARVIS processes have stopped.

## 8. Logging

Record:
- Commands requested.
- Actions performed.
- Files changed.
- AI provider used.
- Errors and test results.
- Permission decisions.
- Emergency events.

Store logs locally and redact secrets.

## 9. Development Priority

1. Establish safe process communication.
2. Build and test guardian.
3. Build the core.
4. Build the executor.
5. Add voice.
6. Add AI collaboration.
7. Add desktop capabilities.

## 10. Safety Principle

No AI model may override the guardian, authentication system, permission enforcement or emergency controls.


## 11. Future HUD (not yet designed)

JARVIS may include a HUD as a future user-interface layer. Its purpose, appearance, interaction model, platform, and technical boundaries have not been decided.

For now, the HUD is only an architectural placeholder:
- It may eventually present JARVIS status and information to the human operator.
- It does not receive Guardian authority or bypass permission checks.
- It must not independently authorize actions, mint capabilities, or weaken FREEZE/DISENGAGE.
- Its data access, controls, and communication path must be designed and reviewed before implementation.

No HUD process, package, API, or implementation is approved by this placeholder. The owner will define the HUD separately before development begins.
