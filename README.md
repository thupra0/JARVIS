# JARVIS

A security-first, voice-first Windows desktop AI automation platform built as a three-process system.

## Current status — 2026-12-31

**Development is ACTIVE — GUARDIAN COMPLETION ONLY.** General Core/Executor feature work remains paused. Only narrowly necessary Executor peer-boundary work needed for Guardian security is in scope.

- Active branch: `work`.
- Latest verified source/test snapshot: `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f` (documentation-only audit updates follow on `work`).
- Default branch: `main`, unchanged at `af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b`.
- Budget: **₹0**. No paid APIs, subscriptions, hosting, or purchases.
- Guardian: **NOT PRODUCTION-READY**. Protected actions remain disabled.
- The remote refs `chatgpt-work` and `chatgpt-resume-2026-12-30` return 404 through the GitHub API. Keep issue #14 open until the owner-clone `git ls-remote` check is complete.

## Architecture

| Process | Responsibility | Current implementation |
|---|---|---|
| Guardian | Emergency authority, state ownership, authentication, policy and authorization | Serialized controller, emergency state machine, capability/action gateway, authenticated SQLite candidate, Windows named-pipe/HMAC prototype, service-host bridge and fake SCM lifecycle model |
| Core | Conversation, voice, planning and AI providers | Bounded text conversation port and task-graph validator; no integrated provider or voice pipeline |
| Executor | Approved computer actions | Typed empty-by-default registry, canonicalization, bounded dispatcher/output, cooperative safe points and Guardian-bound synthetic reference runtime |

The three components have useful reference implementations and tests, but are not yet a production desktop automation system. The Guardian SCM service is not installed; production key custody, anti-rollback storage, real Session 0 ↔ interactive-session acceptance, trusted human controls, complete process containment and independent acceptance remain open. No real desktop, browser, ERP or mutating operation is enabled.

## Latest verification

- [Safety-core workflow 52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765): **12/12 Windows jobs passed**, Python 3.11–3.14 with three repetitions each; **940 full-suite tests per job**.
- [Full-history secret scan 52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722): passed.
- The workflow also ran compileall, focused Guardian/IPC/Executor tests, Windows Job Object harnesses, AppContainer probes and a native AppContainer pipe peer probe.
- These are hosted Windows results, not owner-laptop Windows 11 acceptance or proof of production security.

## Run tests locally

Requires Python 3.11 or newer. The test suite uses the standard library.

```powershell
python -m unittest discover -s tests -t . -v
python -m compileall -q guardian core executor ipc tests tools
```

The standalone Windows harnesses under `tools/windows_job_harness/` and `tools/windows_identity_harness/` are separate from ordinary unittest discovery. Follow their owner-approval gates before running any gated native stage.

## Security and contribution rules

- Read [PROJECT_RULES.md](PROJECT_RULES.md), [ARCHITECTURE.md](ARCHITECTURE.md) and [DECISIONS.md](DECISIONS.md) before implementation.
- Work on `work`; fetch before every GitHub write.
- Preserve Git history. No force-push, rebase, reset, branch deletion or overwriting another contributor's work without explicit owner approval.
- Never merge into `main` without explicit owner approval.
- Guardian must remain independent of external AI and fail closed.
- Do not enable protected actions until the OS-enforced role boundary, IPC, key custody, persistence and process-containment requirements pass adversarial acceptance with zero unauthorized side effects.
- Preserve logs, test evidence, owner decisions and handoffs. Never commit credentials, private school data or raw sensitive documents.
- Distinguish reference code, hosted CI, owner-reported local tests, installed-system acceptance and independent review.

## Project documents

- [Project rules](PROJECT_RULES.md)
- [Architecture](ARCHITECTURE.md)
- [Owner decisions](DECISIONS.md)
- [Owner review gates](OWNER_REVIEW.md)
- [Current project status](PROJECT_STATUS.md)
- [Next actions](NEXT_ACTIONS.md)
- [Task board](TASK_BOARD.md)
- [Session log](SESSION_LOG.md)
- [Security review](SECURITY_REVIEW.md)
- [Repository audit and hygiene report — 2026-12-31](docs/REPOSITORY_AUDIT_2026-12-31.md)
- [Guardian completion worklist](docs/GUARDIAN_COMPLETION_WORKLIST.md)
- [Guardian readiness matrix](docs/GUARDIAN_READINESS_MATRIX.md)
- [Requirements-to-evidence traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Guardian IPC threat model](docs/GUARDIAN_IPC_THREAT_MODEL.md)
- [Guardian human-control channel design](docs/GUARDIAN_HUMAN_CONTROL_CHANNEL_DESIGN.md)
- [Guardian storage design](docs/GUARDIAN_STORAGE_DESIGN.md)
- [Guardian service lifecycle design](docs/GUARDIAN_SERVICE_LIFECYCLE_DESIGN.md)
- [Core/Executor architecture and build plan](docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md)
- [Executor red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md)
