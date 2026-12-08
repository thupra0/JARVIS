# JARVIS

Personal AI desktop assistant — human-led collaborative development project.

## Current development status

JARVIS is in its architecture, safety-contract and Guardian policy-foundation stage. The current Guardian code is a pure transition-policy model; it is **not** a production process supervisor or authenticated security boundary.

See:
- [Project rules](PROJECT_RULES.md)
- [Architecture](ARCHITECTURE.md)
- [Owner-approved decisions](DECISIONS.md)
- [Current project status](PROJECT_STATUS.md)
- [Security review](SECURITY_REVIEW.md)
- [Independent static audit](docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md)
- [Requirements-to-evidence matrix](docs/REQUIREMENTS_TRACEABILITY.md)
- [Guardian IPC threat model](docs/GUARDIAN_IPC_THREAT_MODEL.md)

## Run the current unit tests

Requires Python 3.11 or newer. No third-party packages are required for the current test suite.

From the repository root:

```powershell
python -m unittest discover -s tests -t . -v
```

GitHub Actions runs this pure policy suite on Windows for Python 3.11, 3.12 and 3.13. A green policy-test workflow does not certify Guardian authentication, persistence, process containment or ERP/browser safety.

## Safety and contribution boundaries

- All AI changes must follow [PROJECT_RULES.md](PROJECT_RULES.md).
- Work on assigned branches; do not merge to `main` without the owner's explicit approval.
- Never treat the transition predicate's Boolean guards as authentication or proof.
- Windows Job Object experiments remain separately gated by explicit owner approval for each stage.
- Real school ERP access and credentials are not authorized by the current design.
- Distinguish implemented code, documented design, owner-reported test results and independently verified results.

- [Gemini three-batch red-team handoff](docs/GEMINI_REVIEW_BATCHES.md) — pinned, checksummed review-batch instructions.