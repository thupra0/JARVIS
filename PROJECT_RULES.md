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
- ChatGPT: architecture, reasoning, coordination and code review.
- Claude: planned implementation and refactoring contributor when available.
- Independent reviewer: not yet selected. The human owner will decide whether to use an independent reviewer and which tool or person to assign.

No tool mentioned as a possible candidate is considered selected or authorized for a role until the human owner explicitly decides. In particular, Google AI Studio/Gemini is not currently an assigned reviewer.

Do not assume any AI tool automatically has live access to GitHub, the local Windows machine, or files that have not been supplied/imported. Every review must identify the exact repository branch/commit or uploaded snapshot and files inspected.

All contributors must read these project rules before contributing.

## Architecture
Use three separate local processes:
1. Guardian — owns FREEZE and DISENGAGE.
2. Core — handles AI, voice and conversation.
3. Executor — performs approved computer actions.

## Emergency Controls
- FREEZE: immediate emergency brake; stop automation while keeping conversation and microphone available.
- DISENGAGE: requires deliberate human confirmation through a Guardian-controlled path before shutdown begins.
- DISENGAGING: irreversible shutdown-in-progress state for the current runtime. It cannot return to RUNNING or FROZEN.
- DISENGAGED: terminal for the current runtime; restarting requires manual launch and authentication.
- Guardian must verify required worker/child-process termination and cleanup before declaring DISENGAGED.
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
The human project owner makes all final decisions, including the selection of AI collaborators and independent reviewers.

## AI Collaboration Protocol
1. Each AI works only on its assigned Git branch or explicitly assigned read-only review task.
2. Before editing, read PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md.
3. Before editing, inspect the existing code and explain the planned changes.
4. Each AI documents its work in a report.
5. Reports include files created/modified, exact changes, tests performed with actual results, and known problems/limitations.
6. AIs may review each other's reports and proposed changes when assigned to do so.
7. No AI may merge directly into main.
8. The human owner approves all merges.
9. If AIs disagree, explain both positions and let the human decide.
10. Never invent another AI's approval or claim to have communicated with it.
11. For read-only reviews, identify the exact branch/commit or uploaded snapshot inspected and distinguish verified code from reported context.
12. Do not assign an independent reviewer or treat a candidate tool as selected without the human owner's explicit decision.
13. **Token-budget handoff:** when an AI contributor estimates that roughly 20% of its usable context/token budget remains, or it may have only 2–3 useful exchanges left, it must stop expanding scope and prepare a handoff to ChatGPT. Do not wait for truncation. The handoff must state the exact repository, branch and inspected HEAD SHA; task and acceptance criteria; files read/created/modified; commits and uncommitted changes; exact tests/commands and observed results; unresolved failures; owner decisions still required; security risks and next smallest action. Never claim a test ran if it did not. Do not discard or overwrite uncommitted work. If a coherent, validated checkpoint exists, commit it on the assigned branch; otherwise leave the working tree intact and provide the diff/status. The contributor must explicitly say work is paused for handoff, not complete. ChatGPT then independently inspects the stated branch/commit and diff before continuing; it must not assume Claude's report is correct or merge anything. The human owner remains the final merge authority.
