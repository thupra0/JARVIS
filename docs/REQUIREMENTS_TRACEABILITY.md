# JARVIS — Requirements-to-Evidence Traceability

Last reviewed: 2026-12-31
Branch: `work` (renamed from `chatgpt-work` on 2026-12-31)
Scope: current tracked source tree on work at 10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f, including the duplex Guardian/Executor prototype, action reconciliation reference, authenticated SQLite schema-v3 action identity, fake SCM lifecycle model, and latest hosted Windows CI.

This matrix prevents a design statement, a unit test, or a successful CI run from being mistaken for proof of a complete running Guardian. Status terms:

- **Implemented + unit-tested:** code and a focused test exist; this does not imply system-level enforcement.
- **Designed only:** documented contract exists; implementation and runtime evidence do not.
- **Not implemented:** no implementation was found in the inspected tree.
- **Owner gate:** work requires a decision or explicit approval already recorded in project governance.

| ID | Requirement / invariant | Current implementation | Existing evidence | Status / gap |
|---|---|---|---|---|
| G-01 | Explicit finite Guardian state set | `guardian/state.py` | Enum-value and graph-coverage tests | Implemented + unit-tested |
| G-02 | RUNNING → FROZEN is immediate | `GuardianController.freeze()` closes the local gate before I/O, clears its queue, then queues authenticated `CONTROL_FREEZE` through `GuardianIpcControlCoordinator` without waiting for the peer | 130 Guardian smoke tests; 19 coordinator-adapter tests; nonblocking/pending ACK and stale-ACK regressions | Guardian local freeze is immediate; authenticated cross-process prototype returns PENDING until exact peer ACK; separate-process Windows service acceptance remains open |
| G-03 | FROZEN → RUNNING requires human authorization | GuardianController requires its typed authorization verifier and exact epoch/challenge before RESUME; peer coordinator requires FREEZE ACK and exact authenticated RESUME ACK | Controller lifecycle and coordinator adapter tests; 130 Guardian smoke suite | Controller/peer policy gates implemented; production master-recovery-password enrollment, protected credential storage and recovery UI remain open |
| G-04 | RUNNING/FROZEN → DISENGAGING requires deliberate confirmation | Controller obtains typed approval from Guardian-owned verifier, checks challenge freshness and routes the transition through the policy graph | Denial, exception, stale-confirmation and state-race tests | In-process enforcement implemented; no production human-confirmation UI or authenticator |
| G-05 | DISENGAGING cannot recover in the same runtime; DISENGAGED is terminal | Transition graph | Irreversibility and terminal-state tests | Implemented + unit-tested as pure policy |
| G-06 | DISENGAGED requires independently verified shutdown | Controller requires typed `ShutdownEvidence`; standalone `WindowsJobSupervisor` now provides Job Object active-process accounting and bounded termination evidence primitives | Controller tests plus hosted Windows run 50590961010: 12/12 jobs, 796 full-suite tests per job, real Job Object adapter/failure-path harnesses | Controller enforcement and reference supervisor are implemented + hosted-tested; production evidence provider/service wiring, creator-death and owner Windows 11 acceptance remain open |
| G-07 | One Guardian state owner serializes concurrent transitions | `guardian/controller.py` remains the sole Guardian state owner; duplex coordinator correlates peer requests and uses runtime/epoch/generation checks to invalidate stale FREEZE/RESUME/SHUTDOWN ACKs | Controller race tests, 17 coordinator-adapter tests and 46 end-to-end tests | Guardian state ownership remains in-process by design; cross-process handoff is prototype-integrated, with installed service/real IPC acceptance open |
| G-08 | Interrupted DISENGAGING, missing/corrupt state and restart fail closed | Controller fails closed on absent/unreadable state; RUNNING/FROZEN restart enters FROZEN; interrupted DISENGAGING stays recovery-only until `recover_interrupted_shutdown()` verifies human auth and complete evidence, then commits a new FROZEN runtime | Startup, missing-state, read-failure and `tests/test_interrupted_shutdown_recovery.py`; run 50594175934 passed 12/12 Windows jobs and 812 full-suite tests/job | Reference recovery state machine implemented + hosted-tested; production Windows Hello authorizer, trusted evidence provider, anti-rollback/key custody and owner Windows 11 acceptance remain open |
| G-09 | All child execution is contained before it can run | `guardian/windows_job.py` reference supervisor; suspended launch, creation-time Job Object assignment, process/thread DACL and token checks | Hosted Windows run 50590961010: real Job Object adapter, failure-path and AppContainer creation-time Job Object/DACL probes passed | Reference supervisor + hosted tests implemented; not wired into production Guardian service; creator-death, handle theft/inheritance, breakaway/alternate creation routes and owner-laptop proof remain open |
| G-10 | Shutdown accounts for all accepted launches and tracked descendants | Controller typed shutdown evidence plus reference Job Object active-process query after direct process/thread handles are reaped | Untracked-descendant regression, query-failure/timeout/retry tests and hosted Windows failure-path harness in run 50590961010 | Reference supervisor verifies Job Object emptiness including untracked descendants; production launch registry, independent evidence provider, creator-death and alternate creation routes remain open |
| G-11 | Executor receives fresh Guardian authorization for protected actions | `guardian/action_gateway.py`, `executor/windows_client.py`, `executor/guardian_runtime.py` | 46 Guardian↔Executor end-to-end tests plus Executor client/runtime tests; handler requires authenticated ACTION_STARTED and current local control gate | Synthetic read-only authorization path integrated + hosted-tested; production operation registries remain empty |
| G-12 | Guardian/Core/Executor IPC authenticates roles, binds one-use authorization to exact action and OS process instance, enforces absolute session lifetime, rejects replay and fails closed | `guardian/windows_ipc.py`, `guardian/windows_ipc_service.py`, `guardian/windows_ipc_control.py`, `ipc/authenticated_protocol.py`, `ipc/multiplexer.py`, `executor/windows_client.py` | Runs 50591946174 and 50594521845: 12/12 Windows jobs; latest 813 full-suite tests/job; principal-digest binding, one-hour absolute expiry/non-refresh, sequential fresh-session accept and disconnect grant revocation tests | Integrated duplex prototype + hosted-tested; installed-service/Session 0 deployment, logon-SID, protected key provisioning/rotation, client-process recreation, started-action reconciliation, handle duplication/inheritance review and independent review remain open |
| G-13 | FREEZE/DISENGAGE close action gate and cancel queued work | GuardianController gate/queue, `guardian/windows_ipc_control.py`, `guardian/windows_ipc_service.py`, `executor/guardian_runtime.py` | Run 1160: 17 Executor runtime, 21 service-host and 19 coordinator-adapter tests; FREEZE/SHUTDOWN budget and race regressions | Authenticated prototype closes Guardian and Executor admission gates and rejects queued/new work; already-entered handlers are not forcibly cancelled and remain in-flight for reconciliation |
| G-14 | State changes and security events are committed atomically | `GuardianRepository` protocol plus `SQLiteGuardianRepository` candidate use revision CAS and one state+audit transaction | Fake-repository failure tests and SQLite commit/CAS/controller integration tests | SQLite candidate implemented + unit-tested; authenticated integrity/anti-rollback and Windows ACLs remain open |
| G-15 | Guardian startup never restores active state automatically | Controller startup forces persisted RUNNING/FROZEN into FROZEN with epoch increment; SQLite candidate offers explicit FROZEN first-install only | Startup recovery and SQLite explicit-initialization tests | Controller logic implemented; first-install/recovery workflow and storage authenticity remain owner/security gates |
| G-16 | DISENGAGE sends a graceful component-stop request before shutdown verification | `GuardianIpcControlCoordinator`, Executor runtime and reference `WindowsJobSupervisor.wait_for_graceful_exit()` / `terminate_all()` | Hosted Windows run 50590961010: 15-second graceful-drain, shared five-second termination-deadline and Job Object descendant tests | Authenticated stop request/ACK and reference wait/escalation primitives are hosted-tested; production coordinator/service wiring and independent terminal evidence remain open |
| G-17 | SQLite storage uses CAS, schema checks and atomic state+audit commits | `guardian/sqlite_repository.py` | SQLite stale revision, epoch, event match, schema and controller integration tests | Reference candidate implemented + tested; not production-authenticated or ACL-hardened |
| G-18 | FREEZE notifies Core/Executor of the closed action gate without claiming in-flight rollback | `GuardianIpcControlCoordinator`, `guardian/windows_ipc_service.py`, `executor/guardian_runtime.py` | Run 1160: nonblocking PENDING ACK, stale-epoch FREEZE, Executor gate and end-to-end duplex tests | Authenticated CONTROL_FREEZE is queued asynchronously; Guardian does not wait for the peer; peer readiness remains closed until exact ACK; in-flight work is not claimed cancelled |
| G-19 | Consumed one-use action grants remain visible to shutdown until terminal completion | `guardian/capabilities.py`, `guardian/runtime.py`, `guardian/action_gateway.py`, `executor/windows_client.py`, `executor/guardian_runtime.py` | Reservation-before-consumption, duplicate request, capacity, FREEZE/DISENGAGE race, exact Executor/action/epoch/runtime completion and 46 end-to-end tests | In-memory reference plus authenticated action IPC/Executor adapter implemented; durable replay/in-flight recovery and production crash reconciliation remain open |
| G-20 | Resume cannot reopen action intake until peer gates have acknowledged both FREEZE and the authenticated resume handoff | `GuardianIpcControlCoordinator`, `GuardianController`, `guardian/windows_ipc_service.py`, `executor/guardian_runtime.py` | Run 1160: exact prior-epoch RESUME, pending FREEZE retry, stale RESUME invalidation by newer FREEZE/SHUTDOWN, service gate and end-to-end tests | Two-phase authenticated prototype handoff integrated; Guardian opens only after peer ACK and audit persistence; actual OS cross-process acceptance remains open |
| G-21 | Queue limits are bounded by an implementation-defined hard maximum | GuardianController rejects queue capacities above 4,096 and rejects bool-as-int | Negative/boolean/over-limit configuration tests | Implemented + unit-tested; production tuning remains to be justified against deployment resource budget |
| G-22 | Repeated pre-auth pipe attempts are bounded before HELLO/token inspection | `GuardianExecutorPipeService._PeerProcessAttemptLimiter` keys per-process attempts by PID, creation FILETIME and session; a 64-attempt aggregate untrusted-process budget caps process churn; exact supervised Executor instance is exempt; failed PID/session lookups and exited peers are counted with bounded sentinels | Run 1160 passed: per-process/global budgets, aggregate expiry, bounded-key churn, exact-Executor exemption, exited-peer accounting and pre-token callback tests | Hosted-tested partial mitigation (16 per process / 64 aggregate per 60s); sustained service-level flood/availability remains open |
| G-23 | Guardian never proceeds against an endpoint that already owns the first-instance pipe name | `create_guardian_executor_pipe()` uses first-instance creation; `GuardianExecutorPipeService.serve_next_connection()` stops before handshake if creation fails | Run 1158/1160: service test simulates an existing pipe instance and confirms accept/handshake is never called | Fail-closed collision detection implemented + hosted-tested; pre-creation endpoint squatting can still deny service; random endpoint naming/ownership and native Windows race tests remain open |
| B-01 | Browser navigation is constrained to approved HTTPS origins and redirects | Browser/ERP contract | Static design and abuse-case list | Designed only |
| B-02 | Page/document content is untrusted and cannot authorize actions | Browser/ERP contract | Static design; no browser adapter | Designed only |
| B-03 | Initial ERP workflow is passive/read-only and synthetic/offline | Browser/ERP contract | Explicit scope statement; no ERP adapter | Design boundary only; no integration |
| P-01 | Credentials, cookies and tokens never enter prompts/logs/project files | Project rules, architecture, browser contract | Documentation only; no secret-handling implementation | Policy documented; implementation not present |
| T-01 | Pure transition policy runs automatically on Windows across supported Python versions | `.github/workflows/guardian-policy-tests.yml` | Runs 48040597030, 48041670986, 48116070541, 48122022432 and 48123111382 | Hosted Windows Server 2025 CI verified; not a validation of the owner's Windows 11 laptop |
| T-04 | Duplex authenticated Guardian↔Executor IPC control and action lifecycle are regression-tested | `.github/workflows/guardian-policy-tests.yml` | Run 1082 on `e32a0d9b9d517dea699f6ff7186941ff7198177916926ea3fadc5b54f83cce4a`: all 12 Windows/Python matrix jobs passed; 751 full-suite tests and 130 Guardian smoke tests per job; focused multiplexer 15, coordinator 6, service 13, client 17, runtime 15 and end-to-end 46 tests passed. Secret scan run 212 scanned 2,197 commits and found no leaks. | Hosted prototype CI verified; tests use in-memory/fake channel callbacks and do not prove installed cross-process IPC |
| T-09 | Authenticated IPC sessions expire after one hour and require a fresh OS-authenticated/HMAC reconnect | `ipc/multiplexer.py`, `guardian/windows_ipc_service.py`, `executor/windows_client.py`, `guardian/action_gateway.py`, `tests/test_ipc_multiplexer.py`, `tests/test_guardian_windows_ipc_service.py` | Run 50594521845: 12/12 Windows jobs, 813 full-suite tests/job; tests cover absolute expiry, no deadline refresh, service accept loop and session teardown | Reference implementation hosted-tested; production client recreation, SCM hosting, HMAC key custody/rotation, native pipe availability and owner Windows 11 acceptance remain open |
| T-08 | Interrupted DISENGAGING can recover only to a new FROZEN runtime after complete evidence and human authorization | `guardian/controller.py`, `guardian/contracts.py`, `tests/test_interrupted_shutdown_recovery.py` | Run 50594175934: 12/12 Windows jobs, 812 full-suite tests/job; covers authorization denial, missing ports, unresolved/in-flight actions, incomplete evidence, provider failure, serialization and new runtime/epoch | Reference state machine implemented and hosted-tested; production authorizer/evidence provider and owner Windows 11 acceptance remain open |
| T-07 | Every registered Executor operation declares and observes a bounded per-operation FREEZE cancellation contract, and ambiguous started outcomes remain unresolved | `executor/registry.py`, `executor/dispatcher.py`, `executor/guardian_runtime.py`, `guardian/action_gateway.py`, matching tests | Registry run 50593150456; safe-point run 50596176971: 12/12 Windows jobs, 851 full-suite tests/job; outcome-unknown run 50596600715: 12/12 jobs, 853 tests/job; Guardian-side enforcement run 50596690787: 12/12 jobs, 856 tests/job and 48 Guardian gate tests | All declared SAFE_POINT IDs and cooperative intervals are enforced. After STARTED, only SUCCEEDED can complete; client and Guardian both leave non-success outcomes unresolved. This is not hard preemption; independent terminal evidence, trusted reconciliation and production acceptance remain open |\n| T-06 | One-use action capabilities bind to the OS-verified Executor process instance and role | `guardian/windows_ipc.py`, `tests/test_guardian_windows_ipc.py`, `guardian/capabilities.py`, `guardian/action_gateway.py` | Run 50591946174: authenticated Windows IPC handshake and 797 full-suite tests per job; principal-digest mutation tests cover SID, integrity, AppContainer flag, PID, creation time and session | Reference binding implemented and hosted-tested; production service identity provisioning and handle-duplication/inheritance acceptance remain open |
| T-05 | Windows Job Object supervisor proves descendant exit before shutdown success | `guardian/windows_job.py`, `tests/test_guardian_windows_job_reference.py`, `tools/windows_job_harness/` | Run 50590961010: 12/12 Windows jobs; 796 full-suite tests per job; real adapter, failure-path and AppContainer creation-time Job Object/DACL probes pass | Hosted-tested reference supervisor; production service wiring, creator-death, external handle and owner Windows 11 acceptance remain open |
| T-03 | Guardian controller lifecycle and fail-closed guards are regression-tested | `tests/test_guardian_controller.py` | Run 48123111382: 59 tests passed on each of Python 3.11, 3.12 and 3.13 (177 executions total) | Hosted Windows Server 2025 CI verified; fake repository/auth/evidence adapters only, no live Windows integration |

## Test coverage boundary

The tests exercise the finite policy graph, in-process controller, SQLite repository candidate and controller/repository integration: serialized transitions, fail-closed startup, queue bounds, stale verifier races, coordinator notification/retry, state/audit atomicity, revision CAS, audit ordering, schema/corruption checks and typed shutdown-evidence gates. Hosted Windows tests now also exercise the standalone Job Object supervisor, active-process accounting, untracked-descendant handling, failure/retry paths and AppContainer creation-time Job Object/DACL launch. Fake adapters remain in use for human authentication, component notification, action registry and production shutdown evidence. Tests do **not** verify a real human-authentication UI, installed SCM service, Session 0 production IPC, database HMAC/DPAPI integrity, Windows ACLs, power-loss behaviour on the owner's laptop, creator-death/handle-theft/alternate process-creation attacks, production operation cancellation, browser actions or ERP privacy.

## CI boundary

`.github/workflows/guardian-policy-tests.yml` runs the policy, controller, SQLite repository, IPC, process-supervision and integration tests on GitHub-hosted Windows runners for Python 3.11–3.14. Latest safety-core run [50590961010](https://github.com/thupra0/JARVIS/actions/runs/50590961010) passed 12/12 jobs with 796 full-suite tests per job, including the real Job Object adapter/failure-path and AppContainer creation-time launch probes. Full-history secret scan [50590961049](https://github.com/thupra0/JARVIS/actions/runs/50590961049) passed. This is a regression suite, not a Guardian security certification or local Windows 11 integration test.

## Exit criteria before production Guardian work

1. Owner decisions in `DECISIONS.md` and `OWNER_REVIEW.md` resolved where required.
2. Guardian in-process controller core exists; authenticated IPC and OS-backed role identity remain to be implemented and reviewed.
3. A production-accepted durable repository includes authenticated integrity, anti-rollback, hardened Windows ACLs and a tested interrupted-startup protocol. The current SQLite implementation is only a transactional reference candidate.
4. Typed shutdown evidence and launch-gate reconciliation are connected to the production Guardian service; the standalone Job Object reference supervisor is hosted-tested but not yet wired into the service.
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

## Guardian graceful shutdown and SQLite candidate update — 2026-12-08

- Added `ShutdownCoordinator` and a typed notification result. The controller requests graceful component stop only after entering DISENGAGING and closes verification until notification is accepted.
- Coordinator failure leaves the controller DISENGAGING and allows an idempotent retry. Acceptance is not process-termination evidence.
- Added `guardian/sqlite_repository.py`: explicit FROZEN initialization, SQLite schema/application checks, `BEGIN IMMEDIATE`, revision CAS, epoch fencing, atomic state-plus-audit commit, quick-check and bounded audit reads.
- Added SQLite repository and real controller/repository integration tests. No automatic first-install state is created by repository construction.
- SQLite is a reference candidate, not a production-selected repository: cryptographic integrity, anti-rollback, DPAPI/key custody, hardened Windows ACLs, backup and startup recovery remain open.
- Hosted run [48125217096](https://github.com/thupra0/JARVIS/actions/runs/48125217096): 81 tests passed on Python 3.11, 3.12 and 3.13 (243 executions total) on Windows Server 2025.

## FREEZE coordinator follow-up — 2026-12-08

- Added `FreezeCoordinator` and `FreezeNotificationDecision` contracts. Controller closes its local gate and clears local queued requests first, then sends a nonblocking/idempotent notification tied to runtime ID and state epoch.
- The notifier contract requires peer components to close their own action gates and discard their queued work while keeping conversation/microphone service available.
- Notification delivery is not proof that an in-flight side effect was cancelled or rolled back. OWNER_REVIEW.md §F6 remains open for operation-specific semantics.
- Failed notification leaves Guardian FROZEN; the same epoch can be retried. The disabled assembly deliberately has no working notification channel.
- Hosted run [48126744008](https://github.com/thupra0/JARVIS/actions/runs/48126744008) passed 92 tests on Python 3.11, 3.12 and 3.13 (276 executions).


## In-flight action lifecycle and capability ledger update — 2026-12-08

- Added a bounded in-memory action reservation registry; reservations remain visible to shutdown until the trusted adapter completes them.
- Added one-use epoch-bound grants tied to Executor principal/connection, request ID, operation ID, canonical action digest and monotonic expiry.
- Controller serializes capability consumption/reservation with state transitions through `run_if_current`; a concurrent FREEZE invalidates stale issuance/consumption.
- Added controller integration for capability issue, consume and completion. DISENGAGE cannot finalize while reserved/executing work remains.
- Hosted run 48132271749 passed 134 tests per Python 3.11/3.12/3.13 (402 executions). The real IPC identity, action canonicalizer, Windows executor and process evidence adapter remain unimplemented.


## Guardian action lifecycle and resume handoff — 2026-12-08

- The one-use capability ledger hashes bearer tokens at rest in memory, enforces bounded issuance/expiry and binds each grant to the exact Executor connection assertion, request, operation, canonical digest, state epoch and runtime ID.
- Capability consumption creates a bounded in-flight reservation before returning CONSUMED. The controller holds the state transition lock across the audit event, capability consumption and reservation, so FREEZE/DISENGAGE cannot pass an already-accepted action unnoticed.
- A trusted Executor adapter must later complete the reservation using the same connection, request, original epoch and original Guardian runtime ID. A stale-runtime completion is rejected.
- A reserved action remains visible during FREEZE and DISENGAGING. Shutdown evidence cannot finalize DISENGAGED while reservations remain.
- Resume first confirms the peer FREEZE gate, then verifies human authorization and commits RUNNING while keeping the local gate closed. The local gate opens only after the current peer resume acknowledgement and successful audit persistence.
- These are in-process reference implementations. There is no real authenticated IPC, canonicalizer, Executor dispatcher, durable replay/in-flight ledger or OS process evidence.
- Hosted run 48133375570 passed 136 tests per Python version on Windows Server 2025 (408 executions total).


## Latest Guardian lifecycle verification — 2026-12-08

- Queue capacity is now hard-limited to 4,096 metadata requests; Boolean-as-integer and over-limit constructor values are rejected.
- The in-flight completion contract requires the original Guardian runtime ID in addition to Executor connection, request/action digest and state epoch.
- Added controller-level regression coverage that rejects a stale runtime completion while retaining the active reservation.
- Latest full hosted run after queue-cap hardening: [48133375570](https://github.com/thupra0/JARVIS/actions/runs/48133375570), 136 tests each on Python 3.11, 3.12 and 3.13 (408 executions total).
- A follow-up test for controller-level stale-runtime completion is running/awaiting CI; do not treat the 136-test result as evidence for that new test until its run completes.


## 2026-12-09 implementation reconciliation

| Requirement | Current source | Current evidence | Status |
|---|---|---|---|
| G-22 | `guardian/windows_job.py`; `tools/windows_job_harness/test_supervisor_adapter.py`; `tools/windows_job_harness/test_supervisor_failure_paths.py` | Owner-reported local pass of both standalone harnesses; hosted Windows matrix run 48139619345 passed after the adapter source change | Standalone reference adapter and harnesses exist; not integrated, not complete containment proof, not production-ready |

The standalone Windows harnesses are intentionally excluded from `python -m unittest discover -s tests -t .` and from the automatic Guardian policy workflow. The owner-reported local runs must not be conflated with hosted CI. G-22 does not close the process-creation coverage, creator-death, descendant escape, same-user identity or shutdown evidence requirements.

For current implementation inventory and the full operational verdict, see `docs/GUARDIAN_READINESS_MATRIX.md`.


---

## Governance and release-control reconciliation — 2026-12-19

This section supersedes the older governance status notes above where they conflict. The older requirement inventory is retained as historical evidence; it must not be used as a current implementation inventory without rechecking the current source tree.

**Repository snapshot at start of this reconciliation:** `chatgpt-work` at `3bc40c14193d6f813bb28aa5785c7abf2ee720e29b1209ab2efd4c579500b030`.

| ID | Governance requirement | Current evidence | Status |
|---|---|---|---|
| GOV-01 | Project rules, architecture and owner decisions agree | Re-read `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`; project rules and `ARCHITECTURE.md` §11 now explicitly state the same-user threat model and exclusions already recorded in DECISIONS §9 and OWNER_REVIEW §F1. Architecture continues to describe AppContainer and IPC as prototypes, not production proof. | Policy/document alignment updated; recheck after future owner decisions. |
| GOV-02 | Same-user standard-user malware is in scope | `DECISIONS.md` §9 and `OWNER_REVIEW.md` §F1; restated in `PROJECT_RULES.md`. | Confirmed and documented. |
| GOV-03 | Local administrator/kernel compromise and arbitrary code execution inside Guardian are explicit exclusions | `DECISIONS.md` §9; restated in `PROJECT_RULES.md`. | Confirmed and documented. |
| GOV-04 | Requirements map to implementation, tests and evidence | This traceability document plus `docs/GUARDIAN_READINESS_MATRIX.md` and `docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md`. This addendum refreshes the governance/release-control rows; detailed implementation rows still require ongoing source-level reconciliation. | Maintained; not a claim that every row is production-proven. |
| GOV-05 | Work occurs on an approved feature/review branch; history is preserved | Changes in this checkpoint are committed only to `chatgpt-work`; no merge, rebase or force-push. | Confirmed for this checkpoint. |
| GOV-06 | Owner approval precedes any merge to `main` | `PROJECT_RULES.md`, `DECISIONS.md` §6 and repository README contribution policy. No merge was performed. | Policy confirmed; no merge requested or performed. |
| GOV-07 | Main protection and required review/CI policies are active before production | GitHub branch API: main protected; active ruleset `JARVIS-main-protection` blocks deletion/non-fast-forward and requires PRs. However, it currently requires **0 approving reviews**, has no required reviewers and no required status checks. `work` is unprotected. | **PARTIAL / OPEN.** Main has a protection ruleset, but required human review and CI gates are not enforced. Owner must decide and configure appropriate approvals/checks; do not treat current settings as production release protection. |
| GOV-08 | Full-history secret scan is completed and findings resolved | Full-history scan [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722) passed on `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`. | **LATEST RUN PASSED.** Continue scanning pushes/PRs; investigate findings and revoke/rotate any confirmed live credential. |
| GOV-09 | No secrets/private or school/ERP data in source or ordinary logs | `.gitignore` excludes environment files and logs; project rules and architecture prohibit secrets and school/ERP data in prompts, source, project files and ordinary logs. Gitleaks will scan Git history for detectable secret patterns. A scanner cannot prove absence of all personal/private data or inspect unprovided local runtime logs. | **PARTIAL.** Requires clean full-history scan plus manual review of any data/log sources used for release. |
| GOV-10 | Exact release commit and dependency versions are recorded | CI workflows pin GitHub Actions by immutable commit SHA; `PROJECT_RULES.md` now requires release-candidate commit and dependency/tool version records. No production release candidate currently exists. | Policy in place; release record is not yet applicable. |
| GOV-11 | Rollback plan and verified release-configuration backup exist | No production installer, production service configuration or release candidate currently exists. | **NOT YET APPLICABLE / OPEN BEFORE DEPLOYMENT.** Must be completed and restore-tested before production installation. |
| GOV-12 | All tooling remains within ₹0 budget | `PROJECT_RULES.md` states ₹0 and prohibits paid APIs, subscriptions, hosting, software and billing. The secret scanner is a free action for a personal-account repository; no license or paid service is configured. | Confirmed for this change; recheck future tools and account-tier limits. |

### Required owner action before production

1. Configure a `main` branch ruleset/protection requiring pull requests, required passing CI and secret-scan checks, no force pushes/deletion, and review settings compatible with the owner-selected reviewer arrangement.
2. Resolve the fact that no independent reviewer has been appointed before setting a non-zero required-approval count; the owner must select a reviewer or explicitly decide the review policy.
3. Verify the protection/ruleset settings from GitHub after saving them. The connected GitHub integration used for this review could read branch metadata but its branch-protection endpoint returned HTTP 403, so no protection settings were changed.
4. The latest full-history Gitleaks scan passed on run 50517255474 (2,012 commits, no leaks found). Continue to review any future findings without copying secret values into issues, chat, logs or commits. Revoke/rotate any confirmed live credential immediately; do not rewrite history without explicit owner approval.
5. Before any production deployment, create and restore-test the release-configuration backup and rollback procedure.

### Secret-scan workflow contract

- Workflow: `.github/workflows/secret-scan.yml`.
- Triggers: every branch push, pull requests, weekly schedule and manual dispatch.
- Checkout: full history (`fetch-depth: 0`), immutable action revision.
- Permissions: repository contents read-only.
- Output handling: PR comments and SARIF artifact upload disabled to reduce accidental exposure.
- Scope: Git history available to the checkout; this is not a scanner for local untracked files, external logs, private data semantics, or credentials held only in connected services.

A successful workflow run is evidence of a scan only for the refs and commit graph fetched by that run. It does not by itself prove the absence of all sensitive data.


### Full-history scan verification — 2026-12-19

- First implementation used Gitleaks Action. Its successful run [50516756888](https://github.com/thupra0/JARVIS/actions/runs/50516756888) showed `--log-opts=-1` and **1 commit scanned** on a push event. That was a latest-commit scan, not full-history evidence; it is not counted as the required full-history scan.
- Corrected the workflow to download the pinned Gitleaks CLI v8.30.1 from the official release, verify the Linux binary against the published SHA-256 checksum manifest, and run `gitleaks git --redact --verbose --log-opts="--full-history --all"`.
- Final run [50516846006](https://github.com/thupra0/JARVIS/actions/runs/50516846006) completed successfully. The logs show **1,996 commits scanned** and **no leaks found**.
- The checkout fetched all remote branches and tags with `fetch-depth: 0` and `fetch-tags: true`; Gitleaks scanned commits reachable through the fetched refs.
- This is not a semantic privacy review and cannot prove that no personal/school data exists in local untracked files, external logs or connected services. GOV-09 therefore remains partial.


### Latest full-history re-run — 2026-12-19

After the final architecture/governance documentation updates, run [50517003676](https://github.com/thupra0/JARVIS/actions/runs/50517003676) completed successfully. Gitleaks reported **2,004 commits scanned** and **no leaks found**. This supersedes the earlier 1,996-commit result for the latest branch snapshot.


Latest follow-up run [50517255474](https://github.com/thupra0/JARVIS/actions/runs/50517255474) scanned 2,012 commits and reported no leaks. This run covered the branch snapshot immediately before the final evidence-refresh documentation commit.


## Authenticated Guardian IPC — 2026-12-19 follow-up

| Requirement | Evidence | Status |
|---|---|---|
| Authenticated Executor action-channel prototype | `guardian/windows_ipc.py`, `guardian/windows_ipc_service.py`, `executor/windows_client.py`, `guardian/action_gateway.py`; OS peer checks, HMAC framing and one-use action lifecycle tests. | Prototype implemented; production acceptance open. |
| Emergency-control message contract | `guardian/ipc_control.py` and `tests/test_guardian_ipc_control.py`; strict FREEZE/RESUME/SHUTDOWN envelopes, runtime/epoch binding and acknowledgement correlation. | Reference contract implemented; a mirrored isolated 12-case test harness passed; exact repository test and CI not yet verified. |
| Production transport selection | `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`; named pipes recommended after comparison with AF_UNIX and RPC. | OWNER DECISION REQUIRED under `OWNER_REVIEW.md` §F3. |
| Cross-process emergency controls | `GuardianIpcControlCoordinator` is wired to the Guardian FREEZE/RESUME/SHUTDOWN ports, service host and Executor runtime; service denies actions until the current peer acknowledges RESUME. | Integrated duplex prototype + hosted-tested; actual separate-process named-pipe acceptance remains open. |
| Production Windows IPC boundary | SCM service, logon-SID DACL, protected key/role provisioning, availability stress, Session 0 integration and owner-laptop acceptance. | OPEN; no production-readiness claim. |


### Duplex Guardian IPC integration — 2026-12-20

| Requirement | Evidence | Status |
|---|---|---|
| Concurrent request/response correlation | `ipc/multiplexer.py` correlates by request ID and expected response type; supports peer-initiated requests while local action requests are pending. | Integrated into Guardian service and Executor client; 15 focused multiplexer tests pass in hosted CI. |
| Bounded and fail-closed dispatch | Serialized writes, four inbound workers, bounded queue/pending requests, total message/request budgets, response allowlists, terminal timeout and explicit service-stop handling. | Hosted-tested; queue saturation, message limits, malformed messages and ambiguous timeouts covered. |
| Live Guardian emergency controls | `guardian/windows_ipc_control.py`, `guardian/windows_ipc_service.py`, `guardian/controller.py`, `executor/windows_client.py`, `executor/guardian_runtime.py`. | FREEZE/RESUME/SHUTDOWN prototype integrated; peer readiness resets on reconnect and actions are denied until the exact peer resumes. |
| Executor state gate | Executor starts FROZEN; validates runtime/epoch, duplicate request IDs, exact prior epoch and terminal DISENGAGED; denies queued/new handler entry after FREEZE. | 15 runtime tests and 46 end-to-end tests pass in hosted CI; in-flight handlers are not forcibly cancelled. |
| Production Windows IPC boundary | Installed SCM service, real cross-process named-pipe acceptance, logon-SID DACL, protected key/role provisioning, flood/endpoint-squatting stress, Session 0 and owner-laptop acceptance. | OPEN; no production-readiness claim. |


## Windows Job Object supervisor evidence — 2026-12-20

- Reference supervisor adds `wait_for_graceful_exit()` with a shared maximum 15-second deadline. It closes launch admission but does not send the cooperative stop; the Guardian coordinator must send that first.
- `request_termination()` serializes with process launch and requests termination once. `terminate_all()` verifies process and descendant exit within a maximum five-second window. `close()` shares the same termination deadline and cannot extend it.
- The supervisor closes its own direct process/thread handles before using `QueryInformationJobObject` active-process accounting. Independent observer handles must also be released by their owner before the count can reach zero. Failed queries, timeouts and nonzero counts never count as success.
- Run [50590961010](https://github.com/thupra0/JARVIS/actions/runs/50590961010) passed 12/12 Windows/Python jobs (3.11–3.14 × 3), 796 full-suite tests per job, and the real Job Object adapter/failure-path/AppContainer creation-time probes. Secret scan [50590961049](https://github.com/thupra0/JARVIS/actions/runs/50590961049) passed.
- This does not close G-09/G-10 production acceptance. The supervisor is not wired to the installed SCM service; creator-death, external handle theft/inheritance, alternate creation routes, operation-specific cancellation and owner Windows 11 acceptance remain open.


## OS-bound Executor capability principal update — 2026-12-20

- The Windows IPC handshake derives a versioned `executor:v1:<sha256>` principal from the verified peer role and OS identity (user SID, AppContainer SID, integrity, AppContainer flag, PID, process-creation FILETIME and session ID).
- The per-session random connection ID remains independently bound by the one-use capability ledger. Grants also bind request ID, operation/schema, canonical action digest, Guardian runtime, state epoch, expiry and unique one-use token.
- Existing ordering remains: Guardian atomically reserves/consumes before STARTED; the Executor consumes its local grant before sending and never retries an ambiguous send.
- Hosted run [50591946174](https://github.com/thupra0/JARVIS/actions/runs/50591946174) passed 12/12 Windows jobs and 797 full-suite tests per job.
- This is reference binding after OS peer verification, not proof against handle theft/inheritance or installed-service impersonation. Production Session 0 identity provisioning, protected key custody and the complete same-user attacker matrix remain open.


## Per-operation cancellation contract update — 2026-12-20

- `OperationSpec` now carries a mandatory `CancellationContract` for registration. Missing and unsupported policies are rejected.
- The contract records cancellation mode, named safe-point IDs, maximum safe-point interval, and whether contained-job escalation is permitted.
- The registry requires terminal evidence, outcome-unknown on timeout and no rollback claim. Forced termination escalation is restricted to operations declared `CONTAINED_PROCESS`.
- Hosted Windows run [50593150456](https://github.com/thupra0/JARVIS/actions/runs/50593150456) passed 12/12 jobs and 803 full-suite tests per job.
- The contract is metadata and registration validation only. The Executor runtime still needs named safe-point enforcement, measured latency, cancellation-result semantics and independent terminal evidence. No production operation is registered.


## Absolute IPC session lifetime update — 2026-12-20

The authenticated multiplexer and both Windows IPC endpoints use a one-hour absolute session lifetime in addition to idle/message/request bounds. Expiry closes the connection and fails pending requests; the sequential Guardian service accepts a fresh OS-authenticated/HMAC session. The gateway removes pending pre-STARTED requests and revokes unused grants for the exact connection. STARTED actions remain in-flight for trusted reconciliation; no automatic retry is performed. Run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed 12/12 Windows jobs and 813 full-suite tests per job.

## Core conversation foundation — 2026-12-20

- `core/conversation.py` provides a provider-neutral, synchronous text-only conversation port with immutable user/assistant messages, bounded message/character budgets, complete-turn trimming, serialized turns, volatile in-memory history and sanitized provider exceptions.
- `tests/test_core_conversation.py` covers input/output bounds, malformed provider output, failed-call rollback, context trimming, clearing and concurrency.
- Hosted Windows run [50595227102](https://github.com/thupra0/JARVIS/actions/runs/50595227102) passed 12/12 jobs and 824 full-suite tests per job; full-history secret scan [50595227136](https://github.com/thupra0/JARVIS/actions/runs/50595227136) passed.
- No provider SDK, API credentials, network, system/tool role, tool calling, persistent memory, voice or Guardian/Executor authority is included. Provider selection and privacy/budget policy remain separate work.

## Executor named safe-point runtime enforcement — 2026-12-20

- `CancellationMode.SAFE_POINT` is now consumed by `InProcessDispatcher`; trusted handlers must call `ExecutionContext.safe_point()` using a declared ID, at least once, and within the declared interval. Invalid/missing/suppressed violations are rejected; late intervals produce timeout.
- Hosted Windows run [50595551588](https://github.com/thupra0/JARVIS/actions/runs/50595551588) passed 12/12 jobs, Python 3.11–3.14 × 3, **832 full-suite tests per job**, including the five new safe-point runtime tests and compileall.
- This is cooperative instrumentation, not hard preemption. It cannot interrupt a blocked or malicious handler and does not prove rollback or zero side effects. The default registry remains empty; no real operation is enabled.

## 2026-12-31 — Current branch, SCM model and CI reconciliation

- Audited branch/commit: `work` at `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`.
- Hosted safety-core run [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765) passed **12/12 Windows jobs**, Python 3.11–3.14 × 3, with **940 full-suite tests per job**. Compileall, focused Guardian/IPC/Executor tests, Job Object harnesses and AppContainer probes passed.
- Full-history secret scan [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722) passed on the same commit.
- The fake SCM lifecycle model now requires the controller's current closed-state durability check plus a fake cleanup-success input before reporting SCM STOPPED. This is a test model, not native SCM or trusted process-cleanup evidence.
- New schema-v3 action-start identity (runtime ID and canonical action digest) is authenticated by the audit MAC; legacy v1/v2 rows remain preserved. The in-memory reconciliation journal is still not integrated into authenticated SQLite/controller recovery.
- Current production gaps remain: native installed SCM service, production identity/key provisioning, protected human-control channel, Session 0 ↔ interactive-session acceptance, complete process containment, durable terminal reconciliation, anti-rollback provider, independent human review and owner Windows 11 acceptance.
- Main has an active protection ruleset but currently requires zero approvals and no status checks; `work` is unprotected. See `docs/REPOSITORY_AUDIT_2026-12-31.md`.


## Durable action reconciliation audit metadata — 2027-01-02

| Requirement | Implementation | Tests/evidence | Status |
|---|---|---|---|
| Reconciliation events bind to the exact original action identity | guardian/contracts.py, guardian/sqlite_repository.py | tests/test_guardian_reconciliation_storage.py: exact start identity, mismatched digest and duplicate disposition | SQLite reference implementation; final hosted CI passed |
| Reconciliation audit metadata is tamper-evident in authenticated mode | guardian/authenticated_sqlite.py | test_authenticated_audit_chain_covers_reconciliation_metadata mutates authorization ID and requires HMAC failure | Reference HMAC/anchor adapter only; production key/anchor unavailable |
| Unknown action outcomes remain operationally unresolved, but later independent terminal evidence can resolve them | guardian/sqlite_repository.py, guardian/action_reconciliation.py | unknown-pending and later-terminal-evidence regressions | Implemented in reference repository/controller path; production evidence provider pending |
| Human authorization denial never clears an unresolved action | guardian/controller.py, guardian/sqlite_repository.py | controller denial and durable denial regressions | Controller API implemented; production Windows Hello authorizer pending |

The schema-v4 work does not establish a production human-control path or independent terminal evidence. No protected action is enabled.

| Reconciliation cannot overwrite a terminal lifecycle record or duplicate an approved disposition | guardian/sqlite_repository.py | test_terminal_lifecycle_event_prevents_later_reconciliation and test_duplicate_approved_disposition_is_rejected | Implemented in SQLite reference adapter; final hosted CI passed |

### Final hosted verification — 2027-01-02

The schema-v4 reconciliation audit implementation at code/test head 9f7b2f09e7331a6c323fe30dd417ed78b58fde2b1f1dab450921794566ad5e41 passed safety-core [53293612865](https://github.com/thupra0/JARVIS/actions/runs/53293612865), **13/13 jobs** across Python 3.11–3.14 × 3 plus hosted inventory. Inspected full-suite logs report 999 tests for each Python version. Full-history Gitleaks [53293612867](https://github.com/thupra0/JARVIS/actions/runs/53293612867) scanned 3,462 commits and found no leaks. Hosted CI does not close GuardianController integration, trusted UI, independent terminal evidence, production key/anchor or owner Windows 11 acceptance.


## Guardian controller reconciliation integration — 2027-01-02

| Requirement | Implementation | Tests | Status |
|---|---|---|---|
| Recover exact unresolved action identity from durable audit history | guardian/contracts.py, guardian/sqlite_repository.py | tests/test_guardian_reconciliation_storage.py exact identity assertions | Reference repository implemented; legacy incomplete starts remain unresolved and non-reconcilable |
| Reconcile only after independent terminal evidence and Guardian-owned human approval | guardian/controller.py, typed evidence/authorization ports in guardian/contracts.py | tests/test_guardian_controller_reconciliation.py | Controller path implemented; production providers/UI absent |
| Bind approval to current runtime/revision, exact action, outcome and evidence; reject stale/expired approval | guardian/controller.py, guardian/contracts.py | stale revision, expired authorization, mismatched evidence tests | Reference contract and controller checks implemented |
| Never clear unknown, denied, in-flight, ambiguous or unverified actions | guardian/controller.py, guardian/sqlite_repository.py | unknown outcome, denial, in-flight and ambiguous identity tests | Fail-closed reference integration |
| Append reconciliation and update in-memory recovery state atomically | guardian/controller.py, guardian/sqlite_repository.py, guardian/authenticated_sqlite.py | storage audit/HMAC tests and controller success/failure tests | Atomic reference append; production key custody and anti-rollback remain open |

Hosted safety-core [53297358212](https://github.com/thupra0/JARVIS/actions/runs/53297358212) passed 16/16 jobs across Python 3.11–3.15 × 3; every matrix job reports 1,019 full-suite tests passed. Full-history Gitleaks [53297358194](https://github.com/thupra0/JARVIS/actions/runs/53297358194) scanned 3,538 commits with no leaks. The controller ports still do not implement trusted Windows Hello UI or operation-specific independent evidence; no production readiness is implied.
