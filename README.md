# JARVIS

A security-first, voice-first Windows desktop AI automation platform built as a three-process system.

## Current status — 2027-01-01

**Development is ACTIVE — GUARDIAN COMPLETION ONLY.** General Core/Executor feature work remains paused. Only narrowly necessary Executor peer-boundary work needed for Guardian security is in scope.

- Active branch: `work`.
- Latest verified source/test snapshot: `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`; audit report commit: `15f856c929d9c3e9ff8fe32c3257a0690cf1f128da7e2e8bc29aaf00c6fd9832`.
- Default branch: `main`, unchanged at `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf`.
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

- [Safety-core workflow 53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182): **12/12 Windows jobs passed**, Python 3.11–3.14 with three repetitions each. The inspected Python 3.13 job passed **982 full-suite tests**, including the named-pipe aggregate admission regression.
- [Full-history secret scan 53017922246](https://github.com/thupra0/JARVIS/actions/runs/53017922246): passed on source/test commit `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`.
- The safety workflow also ran compileall, focused Guardian/IPC/Executor tests, Windows Job Object harnesses, AppContainer identity/process-access probes, native SCM callback self-tests, and the integrated AppContainer launch probe.
- These are hosted Windows results, not owner-laptop Windows 11 acceptance or proof of production security. The audit report and subsequent continuity commits add documentation only; the code/test snapshot above is the one CI validated.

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
- [Guardian independent red-team audit — 2027-01-01](docs/GUARDIAN_INDEPENDENT_RED_TEAM_AUDIT_2027-01-01.md)
- [Guardian completion worklist](docs/GUARDIAN_COMPLETION_WORKLIST.md)
- [Guardian readiness matrix](docs/GUARDIAN_READINESS_MATRIX.md)
- [Requirements-to-evidence traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Guardian IPC threat model](docs/GUARDIAN_IPC_THREAT_MODEL.md)
- [Guardian human-control channel design](docs/GUARDIAN_HUMAN_CONTROL_CHANNEL_DESIGN.md)
- [Guardian storage design](docs/GUARDIAN_STORAGE_DESIGN.md)
- [Guardian service lifecycle design](docs/GUARDIAN_SERVICE_LIFECYCLE_DESIGN.md)
- [Core/Executor architecture and build plan](docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md)
- [Executor red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md)
