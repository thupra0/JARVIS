# JARVIS — Requirements-to-Evidence Traceability

Last reviewed: 2026-12-08
Branch: `chatgpt-work`
Scope: current tracked source tree on chatgpt-work, including the serialized in-process Guardian controller core and hosted policy/controller CI.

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
| G-06 | DISENGAGED requires independently verified shutdown | Controller requires typed `ShutdownEvidence` from a configured verifier and validates epoch, process identities, launch reconciliation, resource releases and unresolved work | Controller tests reject stale, incomplete, malformed and racing evidence | Controller enforcement implemented + unit-tested; trusted Windows evidence provider is not implemented |
| G-07 | One Guardian state owner serializes concurrent transitions | `guardian/controller.py` uses one lock, epoch checks and compare-and-swap repository commits | Controller lifecycle and stale-verification race tests | In-process controller implemented + unit-tested; no cross-process/IPC serialization adapter |
| G-08 | Interrupted DISENGAGING, missing/corrupt state and restart fail closed | Controller fails closed on absent/unreadable state; RUNNING/FROZEN restart enters FROZEN; interrupted DISENGAGING stays blocked | Startup, missing-state, read-failure and interrupted-shutdown tests | Controller logic implemented + unit-tested; durable repository, first-install path and human-led interrupted-shutdown recovery are not implemented |
| G-09 | All child execution is contained before it can run | Process-supervision contract and Windows spike | No production launcher or runtime experiment | Designed only; Windows harness stages remain separately gated |
| G-10 | Shutdown accounts for all accepted launches and tracked descendants | Controller requires a trusted registry and typed shutdown evidence including launch reconciliation and complete creation coverage | Evidence completeness, stale evidence and final recheck race tests | Evidence gate implemented + unit-tested; actual launch registry, Windows supervisor and descendant proof are not implemented |
| G-11 | Executor receives fresh Guardian authorization for protected actions | Architecture and browser contract | No IPC/Executor implementation or authorization tests | Not implemented |
| G-12 | Guardian/Core/Executor IPC authenticates roles, binds one-use authorization to exact action, rejects replay and fails closed | New `docs/GUARDIAN_IPC_THREAT_MODEL.md` | Static design requirements and abuse-case matrix; no transport/controller code | Designed only; transport and identity decisions remain open |
| G-13 | FREEZE/DISENGAGE close action gate and cancel queued work | `GuardianController.freeze()`, `request_disengage()`, bounded metadata-only queue | Idempotent FREEZE, queue cancellation, queue bound and persistence failure tests | Controller policy implemented + unit-tested; in-flight cancellation and Executor dispatch remain owner/platform gates |
| G-14 | State changes and security events are committed atomically | `GuardianRepository` protocol requires CAS state commit plus audit append in one transaction | Fake-repository commit failure and ordering tests | Contract enforced by controller; no production durable repository adapter |
| G-15 | Guardian startup never restores active state automatically | Controller startup logic forces active persisted state into FROZEN with epoch increment; terminal/interrupted states remain blocked | Startup recovery tests | Controller logic implemented + unit-tested; authentication provider and persistent adapter not implemented |
| B-01 | Browser navigation is constrained to approved HTTPS origins and redirects | Browser/ERP contract | Static design and abuse-case list | Designed only |
| B-02 | Page/document content is untrusted and cannot authorize actions | Browser/ERP contract | Static design; no browser adapter | Designed only |
| B-03 | Initial ERP workflow is passive/read-only and synthetic/offline | Browser/ERP contract | Explicit scope statement; no ERP adapter | Design boundary only; no integration |
| P-01 | Credentials, cookies and tokens never enter prompts/logs/project files | Project rules, architecture, browser contract | Documentation only; no secret-handling implementation | Policy documented; implementation not present |
| T-01 | Pure transition policy runs automatically on Windows across supported Python versions | `.github/workflows/guardian-policy-tests.yml` | Runs 48040597030, 48041670986, 48116070541, 48122022432 and 48123111382 | Hosted Windows Server 2025 CI verified; not a validation of the owner's Windows 11 laptop |
| T-03 | Guardian controller lifecycle and fail-closed guards are regression-tested | `tests/test_guardian_controller.py` | Run 48123111382: 59 tests passed on each of Python 3.11, 3.12 and 3.13 (177 executions total) | Hosted Windows Server 2025 CI verified; fake repository/auth/evidence adapters only, no live Windows integration |

## Test coverage boundary

The tests exercise the finite policy graph and the new in-process controller: serialized state transitions, startup fail-closed behaviour, queue bounds, denied/accepted authorization-port decisions, stale authorization races, persistence failures, interrupted shutdown, typed evidence completeness and finalization races. Test adapters are fakes. They do **not** verify a real human-authentication UI, IPC identity, a concrete durable repository, Windows process handles, Job Objects, descendant containment, browser actions or ERP privacy.

## CI boundary

`.github/workflows/guardian-policy-tests.yml` runs the pure transition-policy unit tests on GitHub-hosted Windows runners for Python 3.11, 3.12 and 3.13. This is a narrow regression check, not a Guardian security certification. The first workflow run must complete before CI can be called verified.

## Exit criteria before production Guardian work

1. Owner decisions in `DECISIONS.md` and `OWNER_REVIEW.md` resolved where required.
2. Guardian in-process controller core exists; authenticated IPC and OS-backed role identity remain to be implemented and reviewed.
3. A concrete durable repository and interrupted-startup protocol are specified, implemented and tested.
4. Typed shutdown evidence and launch-gate reconciliation are connected to a real trusted supervisor.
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

## Guardian controller core implementation update — 2026-12-08

- Added `guardian/contracts.py` with immutable state/audit/action/evidence records and typed repository, human-authorization, action-registry and shutdown-evidence interfaces.
- Added `guardian/controller.py` with serialized transitions, monotonic epochs, fail-closed startup, immediate/idempotent FREEZE, verifier-gated resume and DISENGAGE, bounded metadata-only queue intake, atomic repository event requirements and strict shutdown evidence finalization.
- Added `tests/test_guardian_controller.py` covering lifecycle, concurrency/stale-verifier races, repository failures, queue cancellation, interrupted shutdown, evidence completeness and finalization races.
- Hosted run [48123111382](https://github.com/thupra0/JARVIS/actions/runs/48123111382): 59 tests passed on Python 3.11, 3.12 and 3.13 on Windows Server 2025 (153 executions).
- The controller has no concrete persistence, human-authentication, IPC, Executor dispatch, Windows process-supervision or shutdown-evidence adapters. No protected desktop action can be executed through this code.
