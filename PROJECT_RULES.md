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
- ChatGPT: architecture, reasoning, code review.
- Claude: implementation and refactoring.
- Gemini: research, independent review and testing.

All must read these project rules before contributing.

## Architecture
Use three separate local processes:
1. Guardian — owns FREEZE and DISENGAGE.
2. Core — handles AI, voice and conversation.
3. Executor — performs approved computer actions.

## Emergency Controls
- FREEZE: stop automation while keeping conversation available.
- DISENGAGE: completely shut down JARVIS.
- Neither can be overridden by an AI model.

## Security
- Require authentication.
- Ask permission before significant or destructive actions.
- Keep detailed local activity logs.
- Never expose passwords, tokens or private information.
- Never silently disable Windows security protections.

## Development Rules
- Use Git branches for separate AI contributions.
- Never overwrite another AI's work without review.
- Test changes before merging.
- Back up working versions.
- Require the user's approval before merging changes into main.
- Never allow AI-generated changes to bypass safety controls.

## Honesty
- Never claim an action succeeded unless verified.
- Clearly communicate limitations and errors.
- Never invent test results.

## Final Authority
The human project owner makes all final decisions.
