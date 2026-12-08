# JARVIS — Requirements-to-Evidence Traceability

Last reviewed: 2026-12-08
Branch: `chatgpt-work`
Scope: current tracked source tree at the audit baseline, plus the Guardian policy CI workflow added on this branch.

This matrix prevents a design statement, a unit test, or a successful CI run from being mistaken for proof of a complete running Guardian. Status terms:

- **Implemented + unit-tested:** code and a focused test exist; this does not imply system-level enforcement.
- **Designed only:** documented contract exists; implementation and runtime evidence do not.
- **Not implemented:** no implementation was found in the inspected tree.
- **Owner gate:** work requires a decision or explicit approval already recorded in project governance.

| ID | Requirement / invariant | Current implementation | Existing evidence | Status / gap |
|---|---|---|---|---|
| G-01 | Explicit finite Guardian state set | `guardian/state.py` | Enum-value and graph-coverage tests | Implemented + unit-tested |
| G-02 | RUNNING → FROZEN is immediate | `guardian/transitions.py` | Immediate-freeze and exhaustive policy tests | Implemented + unit-tested as pure policy |
| G-03 | FROZEN → RUNNING requires human authorization | Pure transition predicate accepts `human_authorized` | Resume-guard and exhaustive matrix tests | Policy implemented; human authentication not implemented |
| G-04 | RUNNING/FROZEN → DISENGAGING requires deliberate confirmation | Pure predicate accepts `disengage_confirmed` | Confirmation-guard and exhaustive matrix tests | Policy implemented; Guardian-controlled confirmation not implemented |
| G-05 | DISENGAGING cannot recover in the same runtime; DISENGAGED is terminal | Transition graph | Irreversibility and terminal-state tests | Implemented + unit-tested as pure policy |
| G-06 | DISENGAGED requires independently verified shutdown | Predicate accepts `shutdown_verified` | Transition guard tests only | Verification mechanism and typed evidence are not implemented |
| G-07 | One Guardian state owner serializes concurrent transitions | Architecture specifies future GuardianController | No controller/concurrency tests | Not implemented |
| G-08 | Interrupted DISENGAGING, missing/corrupt state and restart fail closed | Architecture/DECISIONS specify requirement | No persistence/recovery implementation or tests | Designed only; storage and recovery are owner/design gates |
| G-09 | All child execution is contained before it can run | Process-supervision contract and Windows spike | No production launcher or runtime experiment | Designed only; Windows harness stages remain separately gated |
| G-10 | Shutdown accounts for all accepted launches and tracked descendants | Process-supervision contract | No controller/launch-gate implementation or process evidence | Designed only; critical implementation blocker |
| G-11 | Executor receives fresh Guardian authorization for protected actions | Architecture and browser contract | No IPC/Executor implementation or authorization tests | Not implemented |
| G-12 | Guardian/Core/Executor IPC authenticates roles, binds one-use authorization to exact action, rejects replay and fails closed | New `docs/GUARDIAN_IPC_THREAT_MODEL.md` | Static design requirements and abuse-case matrix; no transport/controller code | Designed only; transport and identity decisions remain open |
| B-01 | Browser navigation is constrained to approved HTTPS origins and redirects | Browser/ERP contract | Static design and abuse-case list | Designed only |
| B-02 | Page/document content is untrusted and cannot authorize actions | Browser/ERP contract | Static design; no browser adapter | Designed only |
| B-03 | Initial ERP workflow is passive/read-only and synthetic/offline | Browser/ERP contract | Explicit scope statement; no ERP adapter | Design boundary only; no integration |
| P-01 | Credentials, cookies and tokens never enter prompts/logs/project files | Project rules, architecture, browser contract | Documentation only; no secret-handling implementation | Policy documented; implementation not present |
| T-01 | Pure transition policy runs automatically on Windows across supported Python versions | `.github/workflows/guardian-policy-tests.yml` | GitHub Actions run 48040597030: 17 tests passed on each of Python 3.11, 3.12 and 3.13 | CI verified on hosted Windows Server 2025; not a validation of the owner's Windows 11 laptop |

## Test coverage boundary

The existing `tests/test_guardian_transitions.py` exercises the finite policy graph, all eight Boolean-guard combinations, invalid state/guard types, graph immutability, and terminal/irreversible edges. It does **not** test authentication, IPC, concurrency, persistence, crash recovery, Windows process identity, Job Objects, descendant containment, browser actions, or ERP privacy.

## CI boundary

`.github/workflows/guardian-policy-tests.yml` runs the pure transition-policy unit tests on GitHub-hosted Windows runners for Python 3.11, 3.12 and 3.13. This is a narrow regression check, not a Guardian security certification. The first workflow run must complete before CI can be called verified.

## Exit criteria before production Guardian work

1. Owner decisions in `DECISIONS.md` and `OWNER_REVIEW.md` resolved where required.
2. Guardian controller and authenticated IPC threat model reviewed.
3. Durable state and interrupted-startup protocol specified.
4. Typed shutdown evidence and launch-gate reconciliation specified.
5. Windows containment protocol independently reviewed.
6. Each invariant mapped to a concrete implementation and adversarial test.
7. Tests run on the actual target Windows environment under separately approved stages.
8. Residual risks and failure modes explicitly accepted by the owner.

No row marked designed-only or not-implemented may be represented as production-ready.


## CI validation update — 2026-12-08

- First attempt found two infrastructure defects: checkout by event SHA failed, and unittest discovery required `tests/__init__.py`.
- Fixed checkout by fetching branch refs (`fetch-depth: 0`) and pinned both GitHub Actions to immutable commit SHAs.
- Added empty `tests/__init__.py` to make the test directory importable.
- Successful run: [48040597030](https://github.com/thupra0/JARVIS/actions/runs/48040597030).
- Result: 17/17 passed on Python 3.11, 3.12 and 3.13 (51 total test executions).
- Hosted environment was Windows Server 2025. Actual Windows 11 laptop behaviour remains unverified.


## IPC design update — 2026-12-08

Added `docs/GUARDIAN_IPC_THREAT_MODEL.md` as a transport-neutral design draft. It defines Guardian authority, Core/Executor roles, action-bound one-time authorization, freshness/replay requirements, FREEZE/DISENGAGE race handling, Windows identity caveats, abuse cases and required tests. No IPC transport was selected and no server/client/controller code was implemented.


## Workflow efficiency update

The CI workflow now triggers on changes to `guardian/**`, `tests/**`, or the workflow file itself, plus manual dispatch. Documentation-only commits no longer start/cancel redundant policy-test runs. Pull requests to `main` use the same path filter.


### Path-filtered workflow validation
- Workflow definition commit: `ec4acd62e9ca1e3a23c7892a5274a3a96cf698b4fdb19142736f27fa8ce59543`.
- Hosted run: [48041670986](https://github.com/thupra0/JARVIS/actions/runs/48041670986).
- Result: all three Windows Server 2025 jobs succeeded; Python 3.11, 3.12 and 3.13 each ran the 17-test suite successfully.
- The workflow's branch-ref checkout, immutable action pins and path filters are now verified.


| T-02 | Reproducible Gemini review handoff archives | `tools/Create-JARVIS-Gemini-Review-Batches.ps1` | Run 48043681363 executed under Windows PowerShell 5.1; three ZIPs created, SHA-256 manifests and inventories verified (9/7/6 source files) | Verified on hosted Windows Server 2025; local Desktop copies still require owner execution |
