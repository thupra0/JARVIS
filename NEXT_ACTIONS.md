# JARVIS — Next Actions

Last updated: 2026-12-08
Working branch: chatgpt-work

This is the execution queue, not approval to perform gated actions. Continue safe documentation, static analysis and non-invasive tests proactively. Pause at genuine owner, external-reviewer or local-machine approval gates.

## P0 — Gemini handoff
- [ ] Owner uploads JARVIS-Gemini-RedTeam-Package.zip to Gemini.
- [ ] Gemini verifies all 15 archive entries and pinned commit provenance before reviewing.
- [ ] Gemini completes the read-only review in docs/GEMINI_RED_TEAM_BRIEF_2026-12-08.md.
- [ ] Owner brings back the complete report.
- [ ] Independently validate and rank each finding; record accepted, rejected and uncertain findings.
- [ ] Fix confirmed safe issues on chatgpt-work, add regression tests, repeat review and update continuity/security records.
Gate: Do not claim the review has started or completed before receiving evidence/report. Gemini's assignment is read-only.

## P1 — Repository privacy/security
- [ ] Perform reproducible secret and sensitive-data scanning across tracked files and reachable history.
- [ ] Recheck branch heads and protection settings.
- [ ] Decide future commit author email policy (GitHub noreply is an option).
- [ ] If history cleanup is desired, prepare coordinated plan for all branches, tags, clones and active reviewers.
Gate: No history rewrite, force-push, branch-protection change, visibility change or deletion without explicit owner approval.

## P2 — Safe design/static review
- [ ] Reconcile Windows Job Object harness plan with approved defaults and duplicate test-ID findings; work on chatgpt-work review notes unless separately authorized to edit claude-work.
- [ ] Compare process-supervision contract and harness plan against Gemini findings when available.
- [ ] Continue cross-document consistency review across project rules, architecture, decisions, owner review, task board and security review.
- [ ] Identify safe tests that do not start processes, access ERP systems or weaken Guardian invariants.

## P3 — Owner decision gates
- [ ] Guardian-owned DISENGAGE confirmation and timeout/cancellation.
- [ ] Graceful shutdown timeout, escalation/retry and stalled-shutdown presentation.
- [ ] Startup after interrupted DISENGAGING.
- [ ] Persistence format, atomic writes and corruption recovery.
- [ ] FREEZE resume authentication and lockout/recovery.
- [ ] Explicit local approval for Windows harness Stage 0; every later stage and optional/race test separately.
- [ ] Browser technology and synthetic adapter approval.
- [ ] Any real ERP pilot: exact origin, school-policy/terms permission, profile isolation, retention, remote AI processing and strictly bounded read-only scope.

## P4 — Product foundation
- [ ] Define Core conversation/provider interface.
- [ ] Define Guardian-to-Executor authorization protocol and threat model.
- [ ] Design permission-scoped application launch, file operations and terminal execution.
- [ ] Plan voice I/O and local privacy boundaries.
- [ ] Preserve the broad personal-assistant vision; ERP is one workflow, not the product.

## Operating loop
1. Fetch latest chatgpt-work head before every write.
2. Read relevant rules, architecture and decisions.
3. Implement safe, sufficiently specified work.
4. Add/update tests and run checks when available; record exact evidence.
5. Red-team changes and fix confirmed findings.
6. Update continuity files after each major change.
7. Never merge to main without explicit owner approval.