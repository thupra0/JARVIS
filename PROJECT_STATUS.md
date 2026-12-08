# JARVIS — Current Project Status

Last updated: 2026-12-08
Maintained on: chatgpt-work

## Purpose
JARVIS is a broad personal AI assistant project. Browser/ERP document workflows are one possible capability, not the product's entire purpose.

## Collaboration rules
- ChatGPT development changes go on chatgpt-work.
- Fetch the latest branch head before every write.
- main remains untouched unless the owner explicitly approves a merge.
- Claude/Gemini work only on explicitly assigned branches or read-only review tasks.
- Record major changes, approvals, reviews, tests and blockers in this continuity set.
- Never present a design as implemented, a plan as executed, or owner-reported evidence as independently verified.

## Current snapshot
Known chatgpt-work tip before this continuity update: c6e563a86cc905f750dfdc7513200409ca13f3983fd8d2990b2c9397f86e1f7f. Its commit was fetched successfully. It corrects the Gemini brief to review primary design snapshot d28cbac2844cb3b9f70d6e5aa1dc9ecf87562a353260db84bb9c68e759690ad7. TASK_BOARD.md and DECISIONS.md were fetched and inspected before this update.

## Workstream status

### Guardian state model
- Pure transition policy exists in guardian/state.py and guardian/transitions.py.
- Project records 17 test methods. Owner reports all 17 passed on Windows; this is owner-supplied evidence, not freshly rerun here.
- No production GuardianController, authentication flow, persistence layer or Windows process enforcement is established by this record.

### Windows process supervision
- Research: docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md.
- Design draft: docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md.
- Staged harness plan: claude-work branch, docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md.
- Owner approved planning defaults only: spikes/windows_job_object/, runtime results outside Git under %LOCALAPPDATA%\JarvisJobHarness\<run-id>\, base Python default, Windows 11 initial target.
- No harness implementation or Job Object experiment is recorded as authorized or run. Creator-death windows, containment and termination proof remain blockers.

### Browser and school ERP
- Design contract: docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md.
- Design-only. No browser adapter, ERP login, credential handling, real school-data processing or live pilot is implemented or authorized.

### Gemini red-team handoff
- Owner ran the package builder. PowerShell reported a verified ZIP inventory: 12 chatgpt-work source files, 1 claude-work harness plan, 1 supplemental brief and 1 provenance README.
- Expected owner-local path: C:\Users\hp\Desktop\JARVIS-Gemini-RedTeam-Package.zip.
- ChatGPT has not inspected the archive. Gemini's upload, provenance check and full report are pending. Do not claim review has started or completed until the report arrives.

### Public repository audit
- Repository visibility was confirmed public.
- Earlier selected-file scans found no credential-pattern matches in the selected files, but did not cover every file, historical object or deleted blob.
- Existing commit metadata exposes the owner's personal email.
- Branch protection was reported disabled on all four branches at the time of the earlier audit; recheck before relying on that status.
- No history rewrite, branch protection change or visibility change was performed.

## Open gates
- Guardian confirmation, shutdown timeout/escalation, interrupted-startup, persistence and resume-authentication decisions.
- Explicit approval for every Windows harness execution stage and optional/race test.
- Browser technology selection, synthetic adapter approval and any real ERP pilot approval.
- Any merge to main.

## Continuity index
- PROJECT_STATUS.md: current snapshot.
- SESSION_LOG.md: major chronological events.
- NEXT_ACTIONS.md: prioritized queue and gates.
- DECISIONS.md: authoritative owner decisions.
- TASK_BOARD.md: milestone tracking.

Update these records after every major project change, review result, approval, blocker or verification result.