# JARVIS

## Latest Guardian CI checkpoint — 2026-12-14

Draft PR [#11](https://github.com/thupra0/JARVIS/pull/11) latest code/workflow validation: [run 49229861365](https://github.com/thupra0/JARVIS/actions/runs/49229861365) passed **14/14 hosted Windows jobs**. The 12 Python 3.11–3.14 matrix jobs each passed **724 full-suite tests** (8,688 full-suite executions total); the standard-user AppContainer/process-object/pipe probe passed; and the Windows PowerShell 5.1 credential sweep plus PowerShell 7 synthetic current-file/history detection and redaction checks passed. The six-pattern scan found no matches in tracked text files or reachable Git history. This is limited regex coverage, not a complete secret audit. Hosted Windows Server 2025 is not the owner's Windows 11 acceptance. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.

## Guardian hardening status — 2026-12-14

Draft PR [#11](https://github.com/thupra0/JARVIS/pull/11) contains Guardian IPC teardown hardening, explicit FREEZE policy classification, WebAuthn and authenticated-persistence design contracts, a bounded credential sweep, and red-team/documentation updates. Hosted Windows run [49227168549](https://github.com/thupra0/JARVIS/actions/runs/49227168549) passed **14/14 jobs**: 12 Python 3.11–3.14 matrix jobs (three repetitions per version), the standard-user AppContainer probe and the repository credential sweep. Each Python job passed **724 full-suite tests**. The credential sweep found no matches for its six selected patterns in tracked files or reachable Git history. This is hosted CI evidence only, not Windows 11 owner acceptance or production service integration. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


Personal AI desktop assistant — human-led collaborative development project.

## Current development status

JARVIS is in its safety-foundation and security-prototype stage. The repository contains the Guardian state policy and serialized controller; bounded one-use capabilities and in-flight action tracking; typed FREEZE/RESUME/DISENGAGE handoffs; a transactional SQLite candidate repository and backup helpers; a fail-closed disabled assembly; a standalone Windows Job Object supervisor reference adapter; a pure Core task-graph validator; an empty-by-default Executor operation registry; bounded output capture and a constrained Executor reference dispatcher; deterministic action canonicalization; bounded IPC framing and HMAC-authenticated replay-resistant sessions; Windows named-pipe creation, peer-token inspection, a Guardian IPC service/client prototype, an authenticated Guardian action gateway, and a phased Executor-to-Guardian read-only lifecycle prototype; plus disposable AppContainer launch, process-object and pipe probes.

These components are **not a production security boundary**. The Guardian service is not installed or started through the Windows Service Control Manager; production service/process DACLs, a narrowly scoped maintenance principal, protected SID/key provisioning and rotation, real Session 0 to interactive-session service IPC, and cross-process FREEZE/RESUME are unresolved. The IPC prototype now binds the pipe namespace to the target Executor session and verifies the connected client's session, but this has not been validated with an installed Session 0 service on the owner's laptop. The Windows supervisor is not integrated into a production Guardian service and does not establish complete descendant accounting or creator-death recovery. SQLite is not authenticated or anti-rollback protected. Human authentication/confirmation and complete crash/recovery providers are not deployable. The default Guardian and Executor operation registries remain empty, and only synthetic read-only operations are used in reference tests. Executor completion receipts are attestations, not independent proof that arbitrary work stopped. No real desktop, browser or ERP action is enabled.

See the [Guardian Completion Worklist](docs/GUARDIAN_COMPLETION_WORKLIST.md) for the ordered engineering checklist and owner gates, and the [Guardian Readiness Matrix](docs/GUARDIAN_READINESS_MATRIX.md) for implementation inventory and verification evidence. The [Core/Executor Architecture and Build Plan](docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md) defines the target process boundaries, action flow, adapter contract, test strategy and staged implementation plan. The [Executor red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md) records current research mappings and attack cases.

## Run the unit tests

Requires Python 3.11 or newer. The current standard-library test suite has no third-party package dependency.

From the repository root:

```powershell
python -m unittest discover -s tests -t . -v
```

GitHub Actions runs the safety suite on Windows for Python 3.11, 3.12, 3.13 and 3.14. Latest verified branch snapshot `56f740a33cd53d1496be6da111f703479e1cc49e35a6f48e4eae0e5ababb9ca2`: [48964900906](https://github.com/thupra0/JARVIS/actions/runs/48964900906), **12/12 jobs successful**, three repetitions per Python version, with **688 full-suite tests per job** plus focused Windows identity, named-pipe, same-user pre-HELLO rejection, IPC, Guardian/Executor lifecycle, Job Object and AppContainer probes. This is hosted Windows evidence, not a local Windows 11 rerun or production-integration proof. Earlier successful runs include:
- [Run 48135607442](https://github.com/thupra0/JARVIS/actions/runs/48135607442): all three Windows/Python matrix jobs passed after the capability-race test correction.
- [Run 48139619345](https://github.com/thupra0/JARVIS/actions/runs/48139619345): all three matrix jobs passed after the standalone Windows supervisor adapter change.

The standalone Windows supervisor and AppContainer harnesses are intentionally outside ordinary unittest discovery, but the Guardian policy workflow invokes them explicitly. See `tools/windows_job_harness/` and `tools/windows_identity_harness/` for the harnesses and the readiness matrix for evidence limits.

## Safety and contribution boundaries

- Follow [PROJECT_RULES.md](PROJECT_RULES.md) and work on the assigned branch.
- Do not merge to `main`, rewrite history, or change repository governance without explicit owner approval.
- Never treat transition-policy booleans, typed identity records, fake adapters or caller-provided process metadata as authentication or proof.
- The default Guardian assembly is deliberately disabled and cannot authorize protected actions.
- The capability ledger and in-flight registry are reference primitives; the current named-pipe/HMAC path is a prototype, not production key provisioning or a fully deployed service boundary.
- The SQLite repository is a candidate adapter, not approved production storage.
- The Windows Job Object supervisor is a standalone reference adapter, not a complete process-containment guarantee; creator-death and complete descendant accounting remain open.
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
- Default registry remains empty. Authenticated Guardian IPC and the phased read-only Executor lifecycle exist as prototypes only; no production action adapters or real desktop operations are enabled.
- Read [Executor reference implementation](docs/EXECUTOR_REFERENCE_IMPLEMENTATION_2026-12-10.md) and [red-team review](docs/EXECUTOR_RED_TEAM_2026-12-10.md).


## Latest Executor hardening update

The Executor registry and in-process dispatcher now reject hostile Python subclasses at trust boundaries. Deterministic protocol fuzz regressions cover malformed frames, authenticated-frame mutations, receive-sequence preservation and valid-frame recovery. The current regression test commit is [8b5598d](https://github.com/thupra0/JARVIS/commit/8b5598de6d1f2774e907648f307c3d5f87bc933d576d28323eb6ffeb60d708ef), with hosted Windows CI run [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) pending final completion. Earlier hosted verification passed 356 tests per job, but the final count for the latest commit must be taken from its completed run.


## Verification addendum: latest Executor hardening

- Hosted Windows workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) completed successfully across all nine jobs. Each job ran 360 tests (3,240 successful test executions total), including the strict-type registry and dispatcher regression cases.
- Latest code/test commit: [66ffc4b](https://github.com/thupra0/JARVIS/commit/66ffc4b333c80c6329f6e63b6dcc677c8ed10a1b5aaec98b39ac0ba1b6293811). It additionally makes bounded output capture thread-safe and adds a concurrent aggregate-budget regression test.
- Workflow [48596832027](https://github.com/thupra0/JARVIS/actions/runs/48596832027) checked the 361-test suite on all nine Windows/Python matrix jobs. All nine test steps report success; the workflow was still completing runner cleanup when this note was written. A full terminal workflow conclusion is not claimed here.
- The test suite is hosted Windows CI, not execution on the owner's Windows 11 laptop. No real IPC, OS identity separation, key provisioning, worker isolation, hard cancellation, path/handle security or production action adapter has been validated.
