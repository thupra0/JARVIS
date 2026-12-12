# Claude Task — AppContainer Feasibility Review

- Repository: `thupra0/JARVIS`
- Assigned branch: `claude/appcontainer-feasibility-review` (already created from `chatgpt/ipc-doc-reconciliation`; continue on this branch, do not create or switch branches)
- Scope: **small, read-only architecture review plus one concise report**. Do not implement production code.
- Priority: assess whether the current Guardian service identity + distinct Core/Executor AppContainer prototype direction is feasible for JARVIS's actual requirements without weakening the owner-approved same-user-malware threat model.

## Read first

1. `PROJECT_RULES.md`
2. `ARCHITECTURE.md`
3. `DECISIONS.md` §§9–10
4. `OWNER_REVIEW.md` §F2
5. `docs/GUARDIAN_IPC_THREAT_MODEL.md`
6. `docs/IPC_ROLE_IDENTITY_OPTIONS.md`
7. `docs/EXECUTOR_INPUT_BOUNDARY.md`
8. Relevant existing Guardian/Executor launch and Windows supervisor code. Cite exact paths and symbols.

## Deliverable

Create only `docs/reviews/CLAUDE_APPCONTAINER_FEASIBILITY_REVIEW.md` on your assigned branch.

Keep it concise (target 2–4 pages) and answer:

1. **Threat boundary:** what the service identity protects, what distinct AppContainer SIDs protect, and what they do not protect. Identify any same-user process-open/debug/injection/handle-duplication gaps that remain.
2. **Compatibility risks:** evaluate the likely blockers for desktop UI automation, browser control, file dialogs/user-selected files, network access, child-process launch and access to user data. Separate documented Windows behaviour from assumptions requiring a prototype.
3. **Broker boundary:** propose at most 5 narrowly typed broker operations. Explicitly reject generic shell/command, arbitrary path, arbitrary process-handle and unrestricted filesystem proxy designs.
4. **IPC protocol:** give a short transport-neutral message lifecycle covering mutual peer authentication, role binding, canonical action validation, action digest, one-use authorization, atomic consume-before-side-effect, runtime/epoch/expiry binding, replay rejection, idempotent duplicate request handling, lost-response/unknown-outcome handling, FREEZE invalidation and DISENGAGE. Do not invent a wire format or shared secret. Mark unresolved cryptographic/key-custody decisions.
5. **Prototype plan:** propose the smallest harmless Windows 11 probe sequence and pass/fail evidence. No service installation, AppContainer creation, process experiments, credential use or local-machine changes are authorized by this task.
6. **Recommendation:** state whether to continue with the proposed direction, revise it, or split the prototype into narrower spikes. List exact blockers and owner approvals.

Use primary Microsoft documentation for Windows API claims. Link sources and identify the API/build assumptions. Do not claim API availability proves JARVIS compatibility.

## Strict boundaries

- Read-only review. Do not edit application code, tests, project decisions, owner decisions or the threat model.
- Do not install software, Windows services, drivers, extensions or packages.
- Do not enable remote debugging, connect a real ERP, use credentials, or access private user data.
- Do not weaken the same-user-malware requirement to make AppContainer compatibility easier.
- Do not treat the engineering direction in `DECISIONS.md` §10 as owner approval. `OWNER_REVIEW.md` §F2 remains open.
- Do not merge to `main` or another contributor's branch.
- Clearly distinguish verified repository facts, Microsoft-documented facts, inference and unanswered questions.

## Required report footer

Include:
- Repository branch and exact HEAD SHA inspected.
- Files inspected.
- Files created/modified (only the report should be modified/created).
- Commands/tests actually run and their exact outcomes; write “not run” where applicable.
- Known limitations and unanswered questions.
- Next recommended action for ChatGPT.
- A concise **HANDOFF TO CHATGPT** section with the current branch/commit, report path, findings, remaining work and any uncommitted diff.

## Token-budget and handoff protocol

Follow `PROJECT_RULES.md` §AI Collaboration Protocol, item 13. When approximately 20% of your usable token/context budget remains, or you expect only 2–3 useful exchanges remain, stop expanding scope and prepare the handoff immediately. Do not wait until context truncation.

Before handing off:
1. Stop starting new work.
2. Preserve all work; never discard an uncommitted diff.
3. If the report is coherent and checked, commit it on `claude/appcontainer-feasibility-review`. Otherwise leave it uncommitted and report the exact diff/status.
4. Provide the exact HEAD SHA, commit SHA if any, changed-file list, actual checks, open issues and next smallest action.
5. State plainly: **“Paused for handoff to ChatGPT; not claiming the task is complete.”**

ChatGPT will independently inspect your branch and report before continuing. The human owner approves any merge.
