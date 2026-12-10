# JARVIS

Personal AI desktop assistant — human-led collaborative development project.

## Current development status

JARVIS is in its safety-foundation stage. The repository contains a pure Guardian state policy, serialized in-process controller, bounded one-use capability and in-flight action reference components, typed FREEZE/RESUME/DISENGAGE handoff contracts, a transactional SQLite candidate repository, a fail-closed disabled assembly, a standalone Windows Job Object supervisor reference adapter, a pure Core task-graph validator, an empty-by-default Executor registry, bounded output capture, a cooperative in-process reference dispatcher, a deterministic Executor action digest builder with an independent Guardian-side recomputation helper, a bounded transport-neutral IPC frame codec, an HMAC-authenticated replay-resistant session-frame wrapper (without transport or key provisioning), a per-dispatcher rate limiter, redacted execution receipts for status reporting, and an empty-by-default Guardian-owned operation policy.

These components are **not a production security boundary**. The Windows supervisor is not integrated into GuardianController and does not establish complete descendant accounting or creator-death recovery. A real IPC transport, trusted session-key provisioning, OS-authenticated Core/Executor role separation, human authentication/confirmation UI, authenticated anti-rollback storage, Windows handle-based target canonicalization, wiring Guardian policy into authenticated IPC, a real human-approval adapter, and an isolated Executor worker remain unimplemented. The in-process dispatcher is only for explicitly trusted test handlers: its authorizer is a same-process callback, its timeouts/cancellation are cooperative, and handlers can ignore them. The default registry is empty; no real-world action adapter is registered.

See [Guardian Readiness Matrix](docs/GUARDIAN_READINESS_MATRIX.md) for the current implemented/not-implemented inventory, verification evidence and remaining gates. The [Core/Executor Architecture and Build Plan](docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md) defines the target process boundaries, action flow, adapter contract, test strategy and staged implementation plan. The [Executor red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md) records current research mappings and attack cases.

## Run the unit tests

Requires Python 3.11 or newer. The current standard-library test suite has no third-party package dependency.

From the repository root:

```powershell
python -m unittest discover -s tests -t . -v
```

GitHub Actions runs this suite on Windows for Python 3.11, 3.12 and 3.13. Latest full Executor/Guardian red-team matrix: [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069), with 339 tests per job across nine jobs (three repetitions on each Python version), 3,051 successful test executions total. This includes protocol parser, canonicalization, Guardian digest and admission-control tests. This is hosted Windows CI, not a local Windows 11 or production-integration test. Earlier successful runs include:
- [Run 48135607442](https://github.com/thupra0/JARVIS/actions/runs/48135607442): all three Windows/Python matrix jobs passed after the capability-race test correction.
- [Run 48139619345](https://github.com/thupra0/JARVIS/actions/runs/48139619345): all three matrix jobs passed after the standalone Windows supervisor adapter change.

The standalone Windows supervisor harnesses are intentionally outside ordinary unittest discovery. They are not run by the Guardian policy workflow. See `tools/windows_job_harness/` and the readiness matrix for the distinction between owner-reported local evidence and hosted CI evidence.

## Safety and contribution boundaries

- Follow [PROJECT_RULES.md](PROJECT_RULES.md) and work on the assigned branch.
- Do not merge to `main`, rewrite history, or change repository governance without explicit owner approval.
- Never treat transition-policy booleans, typed identity records, fake adapters or caller-provided process metadata as authentication or proof.
- The default Guardian assembly is deliberately disabled and cannot authorize protected actions.
- The capability ledger and in-flight registry are in-memory reference primitives, not an authenticated IPC protocol or durable replay/recovery system.
- The SQLite repository is a candidate adapter, not approved production storage.
- The Windows Job Object supervisor is a standalone reference adapter, not a complete process-containment guarantee.
- FREEZE closes the authorization gate but does not prove that already-started side effects were cancelled or rolled back.
- Real school ERP access, credentials and school-data processing are not authorized.
- Distinguish implemented code, documented design, owner-reported test results, hosted CI results and independently verified evidence.

## Project documents

- [Project rules](PROJECT_RULES.md)
- [Architecture](ARCHITECTURE.md)
- [Owner decisions](DECISIONS.md)
- [Owner review gates](OWNER_REVIEW.md)
- [Current project status](PROJECT_STATUS.md)
- [Next actions](NEXT_ACTIONS.md)
- [Security review](SECURITY_REVIEW.md)
- [Independent static audit](docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md)
- [Guardian readiness matrix](docs/GUARDIAN_READINESS_MATRIX.md)
- [Core/Executor architecture and build plan](docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md)
- [Core/Executor static review](docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md)
- [Windows supervisor adapter static review](docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md)
- [Requirements-to-evidence traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Guardian IPC threat model](docs/GUARDIAN_IPC_THREAT_MODEL.md)
- [Guardian controller implementation](docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md)
- [Guardian storage design](docs/GUARDIAN_STORAGE_DESIGN.md)
- [Executor input/path security boundary](docs/EXECUTOR_INPUT_BOUNDARY.md)
- [Core/Executor role identity options](docs/IPC_ROLE_IDENTITY_OPTIONS.md)
- [Gemini three-batch red-team handoff](docs/GEMINI_REVIEW_BATCHES.md)

## Executor status

- Reference dispatcher, output buffer, typed proposal registry, deterministic action digest builder, independent Guardian digest helper, bounded transport-neutral frame codec, authenticated replay-resistant session framing, per-dispatcher rate limiter, redacted receipt contract and empty-by-default Guardian operation policy are present.
- Red-team regression tests cover canonical binding, Unicode spoofing, cancellation/authorization ordering, request deadlines and static API boundaries.
- Default registry remains empty. No production action adapters or authenticated Guardian IPC are enabled.
- Read [Executor reference implementation](docs/EXECUTOR_REFERENCE_IMPLEMENTATION_2026-12-10.md), [red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md),.


## Latest Executor hardening update

The Executor registry and in-process dispatcher now reject hostile Python subclasses at trust boundaries. Deterministic protocol fuzz regressions cover malformed frames, authenticated-frame mutations, receive-sequence preservation and valid-frame recovery. The current regression test commit is [8b5598d](https://github.com/thupra0/JARVIS/commit/8b5598de6d1f2774e907648f307c3d5f87bc933d576d28323eb6ffeb60d708ef), with hosted Windows CI run [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) pending final completion. Earlier hosted verification passed 356 tests per job, but the final count for the latest commit must be taken from its completed run.


## Verification addendum: latest Executor hardening

- Hosted Windows workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) completed successfully across all nine jobs. Each job ran 360 tests (3,240 successful test executions total), including the strict-type registry and dispatcher regression cases.
- Latest code/test commit: [66ffc4b](https://github.com/thupra0/JARVIS/commit/66ffc4b333c80c6329f6e63b6dcc677c8ed10a1b5aaec98b39ac0ba1b6293811). It additionally makes bounded output capture thread-safe and adds a concurrent aggregate-budget regression test.
- Workflow [48596832027](https://github.com/thupra0/JARVIS/actions/runs/48596832027) checked the 361-test suite on all nine Windows/Python matrix jobs. All nine test steps report success; the workflow was still completing runner cleanup when this note was written. A full terminal workflow conclusion is not claimed here.
- The test suite is hosted Windows CI, not execution on the owner's Windows 11 laptop. No real IPC, OS identity separation, key provisioning, worker isolation, hard cancellation, path/handle security or production action adapter has been validated.
