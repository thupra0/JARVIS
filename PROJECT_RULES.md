# JARVIS — Project Rules

## Project Goal
Build a sophisticated, voice-first Windows desktop AI assistant called JARVIS.

## Working Branch
- The working branch is `work`. It was called `chatgpt-work` until 2026-12-31.
- Do not push to `chatgpt-work`. Where older records name it, read `work`. See `AGENTS.md`.

## Budget
- Total budget: ₹0.
- No paid APIs, subscriptions, hosting, or software.
- Never activate billing or purchase anything.
- Prefer free and open-source tools.
- Never assume a free trial is permanently free.
- Any new CI action, dependency, service, or tool must be checked for licensing, account-tier limits and future billing before adoption.

## Hardware
- Windows laptop.
- AMD Ryzen 5 7520U.
- 8 GB RAM.
- Keep background resource use low.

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

## Security and Threat Model
- The approved threat model includes malicious software already running as the same standard Windows user.
- The initial threat-model exclusions are local-administrator compromise, kernel compromise and arbitrary code execution inside Guardian itself. These exclusions must remain explicit in security documentation and release claims.
- A shared user SID, session ID, PID, executable path, command line, role string or shared secret is not proof of a trusted process role.
- Guardian must remain independent of external AI and fail closed.
- Do not enable protected actions until the OS-enforced role boundary, IPC, key custody, persistence and process-containment requirements have passed adversarial acceptance tests with zero unauthorized side effects.
- Require authentication. Ask permission before significant or destructive actions.
- Keep detailed local activity logs, but never log passwords, tokens, cookies, raw confirmation secrets or unnecessary personal data.
- Never expose passwords, tokens or private information in prompts, source files, test fixtures, CI output or ordinary debug logs.
- Never silently disable Windows security protections.
- School/ERP documents, credentials and private student data must not be committed or written to ordinary debug logs.

## Git, Governance and Release Controls
- Use Git branches for separate AI contributions. Preserve all existing Git history.
- Work only on the assigned/approved feature or review branch.
- Never force-push, rewrite history, delete branches, or overwrite another contributor's work without explicit owner approval.
- Never merge into `main` without explicit human-owner approval.
- Before production release, `main` must be protected by repository rules requiring pull requests, required CI checks, no force pushes/deletion, and review controls consistent with the owner-approved reviewer arrangement.
- Required CI checks must actually run for the relevant pull requests; path filters must not silently leave a required check pending or skipped.
- Run a full-history secret scan before release and continuously scan pushes/pull requests. Findings must be investigated; confirmed credentials must be revoked/rotated before any history-cleanup decision. Never rewrite public Git history without explicit owner approval.
- Keep a requirements-to-evidence traceability map linking each security requirement to implementation, tests and retained evidence.
- For each release candidate, record exact branch, commit SHA, dependency/tool versions, workflow results, target Windows build and unresolved risks.
- Maintain a rollback/recovery plan and a verified backup of release configuration before production deployment.
- Keep all development and CI tooling within the ₹0 budget. Never activate billing or purchase anything.

## Development Rules
- Never overwrite another contributor's work without review.
- Inspect existing code and documentation before editing.
- Test changes before proposing a merge.
- Back up working versions and preserve Git history.
- Require the user's approval before merging changes into main.
- Never allow AI-generated changes to bypass safety controls.

## Honesty
- Never claim an action succeeded unless verified.
- Clearly communicate limitations and errors.
- Never invent test results or claim to have inspected files that were not available.
- Distinguish code implementation, hosted CI, owner-reported local tests, installed-system acceptance and independent review.

## Final Authority
The human project owner makes all final decisions, including the selection of AI collaborators and independent reviewers, branch-protection policy, production deployment and protected-action enablement.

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


## Scoped owner delegation — 2026-12-20

The owner explicitly delegated selection of the best technical design defaults for unresolved JARVIS decisions to ChatGPT on 2026-12-20. The resulting decisions are recorded in DECISIONS.md §13 and docs/JARVIS_COMPLETE_OWNER_DECISION_CATALOGUE_2026-12-20.md.

This is a scoped design-decision delegation, not a transfer of final project authority. It does not authorize an AI contributor to:
- merge into main, rewrite history, force-push or change branch protection;
- install services, elevate, change machine security settings or provision production secrets;
- run individually gated native Windows test stages;
- enable protected operations or access real browser/ERP accounts or data;
- appoint a named external reviewer without the owner's appointment;
- claim production readiness without the specified independent and owner-machine evidence.

All existing owner-approved security invariants and approval gates remain controlling.
