# JARVIS

Personal AI desktop assistant — human-led collaborative development project.

## Current development status

JARVIS is in its safety-foundation stage. It now has a pure transition policy, serialized in-process Guardian controller, transactional SQLite reference repository, fail-closed default assembly, one-use action-capability ledger, bounded in-flight action registry, and typed FREEZE/resume/DISENGAGE peer-handoff ports. These are reference components, **not** a production security boundary. Real authentication, authenticated IPC/OS role identity, action canonicalization and dispatch, authenticated storage integrity/anti-rollback, and Windows process supervision are not implemented.

See:
- [Project rules](PROJECT_RULES.md)
- [Architecture](ARCHITECTURE.md)
- [Owner-approved decisions](DECISIONS.md)
- [Current project status](PROJECT_STATUS.md)
- [Security review](SECURITY_REVIEW.md)
- [Independent static audit](docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md)
- [Requirements-to-evidence matrix](docs/REQUIREMENTS_TRACEABILITY.md)
- [Guardian IPC threat model](docs/GUARDIAN_IPC_THREAT_MODEL.md)
- [Guardian controller implementation record](docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md)
- [Guardian storage design and SQLite candidate](docs/GUARDIAN_STORAGE_DESIGN.md)
- [Executor input/path security boundary](docs/EXECUTOR_INPUT_BOUNDARY.md)
- [Core/Executor role identity options](docs/IPC_ROLE_IDENTITY_OPTIONS.md)

## Run the current unit tests

Requires Python 3.11 or newer. No third-party packages are required for the current test suite.

From the repository root:

```powershell
python -m unittest discover -s tests -t . -v
```

GitHub Actions runs the policy and controller unit tests on Windows for Python 3.11, 3.12 and 3.13. Run 48132271749 passed 134 tests per version (402 executions total) on hosted Windows Server 2025. Tests use fake adapters and do not certify real authentication, durable persistence, IPC identity, Windows process containment or ERP/browser safety.

## Safety and contribution boundaries

- All AI changes must follow [PROJECT_RULES.md](PROJECT_RULES.md).
- Work on assigned branches; do not merge to `main` without the owner's explicit approval.
- Never treat the transition predicate's Boolean guards as authentication or proof.
- The controller's typed ports and in-memory action capability/registry components are reference contracts; do not treat them as production authentication, persistence, component notification or process evidence. FREEZE, resume and DISENGAGE have typed coordinator interfaces, but no real authenticated IPC delivery adapter exists. The default assembly remains disabled and cannot notify operational peers.
- A consumed action grant reserves in-flight work until a trusted Executor adapter reports the operation stopped using the original connection, request, epoch and runtime ID. No Executor adapter or action dispatcher exists.
- Windows Job Object experiments remain separately gated by explicit owner approval for each stage.
- Real school ERP access and credentials are not authorized by the current design.
- Distinguish implemented code, documented design, owner-reported test results and independently verified results.

- [Gemini three-batch red-team handoff](docs/GEMINI_REVIEW_BATCHES.md) — pinned, checksummed review-batch instructions.

Guardian lifecycle coverage now includes freeze/resume/disengage notification gates, bounded in-flight reservations, one-use capability issue/consume, authenticated-identity assertions, completion tracking and shutdown refusal while work remains in flight. Run 48132271749 passed 134 tests on each hosted Python version (3.11, 3.12 and 3.13). These are unit/integration tests using fake platform adapters, not a complete operating-system security certification.
