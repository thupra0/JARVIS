# JARVIS — Project Rules

## Project Goal
Build a sophisticated, voice-first Windows desktop AI assistant called JARVIS.

## Budget
- Total budget: ₹0.
- No paid APIs, subscriptions, hosting, or software.
- Never activate billing or purchase anything.
- Prefer free and open-source tools.
- Never assume a free trial is permanently free.

## Hardware
- Windows laptop.
- AMD Ryzen 5 7520U.
- 8 GB RAM.
- Keep background resource usage low.

## AI Collaboration
Three AI systems collaborate:
- ChatGPT: architecture, reasoning, coordination and code review.
- Claude: implementation and refactoring when available.
- Google AI Studio (using Gemini models): independent research, security review, test design and review of implementation evidence.

Google AI Studio is the current workspace for the independent Gemini reviewer role. Do not assume it automatically has live access to GitHub, the local Windows machine, or files that have not been supplied/imported. Clearly state the exact repository snapshot and files inspected.

All contributors must read these project rules before contributing.

## Architecture
Use three separate local processes:
1. Guardian — owns FREEZE and DISENGAGE.
2. Core — handles AI, voice and conversation.
3. Executor — performs approved computer actions.

## Emergency Controls
- FREEZE: stop automation while keeping conversation and microphone available.
- DISENGAGE: after deliberate human confirmation, completely shut down JARVIS.
- DISENGAGING is irreversible for the current runtime.
- Neither emergency control can be overridden by an AI model.

## Security
- Require authentication.
- Ask permission before significant or destructive actions.
- Keep detailed local activity logs.
- Never expose passwords, tokens or private information.
- Never silently disable Windows security protections.

## Development Rules
- Use Git branches for separate AI contributions.
- Never overwrite another contributor's work without review.
- Test changes before merging.
- Back up working versions.
- Require the user's approval before merging changes into main.
- Never allow AI-generated changes to bypass safety controls.

## Honesty
- Never claim an action succeeded unless verified.
- Clearly communicate limitations and errors.
- Never invent test results or claim to have inspected files that were not available.

## Final Authority
The human project owner makes all final decisions.

## AI Collaboration Protocol
1. Each AI works only on its assigned Git branch or explicitly assigned read-only review task.
2. Before editing, read PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md.
3. Before editing, inspect the existing code and explain the planned changes.
4. Each AI documents its work in a report.
5. Reports include files created/modified, exact changes, tests performed with actual results, and known problems/limitations.
6. AIs review each other's reports and proposed changes.
7. No AI may merge directly into main.
8. The human owner approves all merges.
9. If AIs disagree, explain both positions and let the human decide.
10. Never invent another AI's approval or claim to have communicated with it.
11. For read-only reviews, identify the exact branch/commit or uploaded snapshot inspected and distinguish verified code from reported context.
