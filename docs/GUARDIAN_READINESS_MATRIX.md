## 2026-12-12 — Current implementation snapshot: AppContainer launch, authenticated IPC and read-only Guardian gate

- Code baseline: `chatgpt-work` commit `0df04f87ddc7385dc3a5769de27e1f5b6b65f696c91a03c3f30c635dcfb01c9a`.
- Hosted Windows Actions run [48952171382](https://github.com/thupra0/JARVIS/actions/runs/48952171382) passed 12/12 jobs: Python 3.11–3.14, three repetitions each. Every job ran the full suite (596 tests) plus focused Guardian/IPC tests, Windows process/pipe harnesses and the AppContainer launch attack probe.
- `guardian/windows_job.py` now has a bounded AppContainer worker launch path using explicit process/thread DACLs, AppContainer security capabilities, `PROC_THREAD_ATTRIBUTE_JOB_LIST` for creation-time Job Object assignment, a suspended initial thread, retained process/thread handles, profile-local environment paths, and token/job verification before resume.
- The tested process/thread DACL grants the exact AppContainer package SID and OWNER RIGHTS only query/synchronize/read-control rights; SYSTEM retains recovery access. It does not grant the package SID termination, thread creation, VM access, handle duplication, DACL or owner-change rights.
- Hosted attack coverage: (1) a separate standard-user harness attempts the individually listed sensitive process/thread rights, with `SeDebugPrivilege` disabled; (2) a second same-package AppContainer worker supplies its actual token, which the harness duplicates and impersonates while attempting those same object-access opens against its peer. Each tested sensitive open must fail specifically with `ERROR_ACCESS_DENIED`. This is a focused DACL/access-check result, not a proof against every same-user attack, inherited/duplicated handle path, kernel/admin actor, or malicious code already executing inside Guardian.
- `guardian/windows_identity.py` now captures the AppContainer peer token after a fixed HELLO, reverts impersonation, queries the client PID from the connected pipe handle and binds it to the process creation FILETIME. The production handshake rejects an expectation without both PID and creation time. This closes a PID-claim and PID-reuse ambiguity; it does not replace code-integrity verification.
- `ipc/protocol.py` and `ipc/authenticated_protocol.py` are now shared Guardian/Executor modules. The protected local named pipe uses the AppContainer-required `LOCAL\\` namespace, first-instance creation, remote-client rejection, explicit role DACL, fixed HELLO, mutual Windows service/AppContainer token verification, fresh per-connection HMAC key/session ID, intended-recipient binding and ordered replay-resistant framing.
- `guardian/action_gateway.py` routes authenticated proposals through Guardian-owned schema/risk/parameter validation, one-use epoch/runtime/action/connection-bound capability issue/consume, the serialized STARTED boundary and connection-drop revocation. The initial gateway permits only explicitly registered READ_ONLY/IDEMPOTENT operations. The default operation registry remains empty and no mutating/external-side-effect operation is enabled.
- `guardian/windows_ipc_service.py` now supplies a bounded single-session pipe host. Its constructor verifies the current process has the expected restricted `NT SERVICE\\JARVISGuardian` identity. Its managed-process factory obtains the Executor's expected identity from the supervisor's retained process handle and a provisioned AppContainer SID, not from a client message.
- Important architecture limitation: the initial action gateway's handler map is owned by Guardian and invokes those read-only handlers in the Guardian process. It is a constrained authorization/broker prototype, not a production Executor-side side-effect dispatcher. No real Core or Executor application runtime has yet been wired end-to-end through this host.
- Not implemented/verified: SCM installation/startup of the real Guardian service; owner-approved maintenance installer and service-control DACL; real machine provisioning and protected storage for service/AppContainer role configuration; actual Core/Executor binary launch and client loop; protected long-term key custody/rotation; authenticated cross-process FREEZE/RESUME handling; operation-specific completion evidence and lost-response reconciliation; creator-death during `CreateProcessW`; inherited/duplicated-handle red team; local owner Windows 11 rerun; zero-side-effect proof against all unauthorized execution paths.
- Therefore the two main Guardian acceptance items remain **OPEN**: validate all Guardian rules against real running production components, and prove no unauthorized action can bypass Guardian. The current 12/12 hosted matrix is prototype/test evidence only.
- Operational verdict remains **NOT READY** for desktop automation or real ERP access. The owner-approved Guardian service identity/restart/maintenance decisions are preserved; no production service was installed or started by this change.

---

## 2026-12-12 — Explicit AppContainer process/thread DACL probe passed hosted Windows CI

- Hosted run [48946467523](https://github.com/thupra0/JARVIS/actions/runs/48946467523) passed all 12/12 Windows jobs across Python 3.11–3.14, three repetitions each.
- In each job, the harness disabled `SeDebugPrivilege`, launched harmless suspended Core/Executor AppContainer children with explicit process and thread security descriptors, assigned them to a kill-on-job-close cleanup Job Object, and closed the original full-access creation handles before attack checks.
- The harness then attempted each sensitive process right separately (`PROCESS_TERMINATE`, `PROCESS_CREATE_THREAD`, VM read/write/operation, `PROCESS_DUP_HANDLE`, process creation, quota/information/query, suspend/resume, `WRITE_DAC`, `WRITE_OWNER`) and sensitive primary-thread rights (termination, suspend/resume, context, information, token, impersonation, DACL/owner changes). Windows denied every tested open for both roles.
- This is a positive prototype result for direct same-user process/thread-object reopen attempts under the tested standard-token context. It does not prove handle theft from the real Guardian service, cross-role code execution, all injection paths, production process launch, Guardian service-SID access, IPC authentication or action authorization. The production bypass-proof checkbox remains OPEN.
- Local Windows 11 rerun is required. The DACL prototype still needs integration into the Guardian-controlled production launcher with the provisioned Guardian service SID and review of handle inheritance/duplication.

## 2026-12-12 — AppContainer same-user access test found a real bypass

- Hosted run [48946114227](https://github.com/thupra0/JARVIS/actions/runs/48946114227) failed: a standard-user process could reopen a Core AppContainer child with sensitive process rights. The follow-up run [48946176548](https://github.com/thupra0/JARVIS/actions/runs/48946176548) independently reproduced this for `PROCESS_CREATE_THREAD`.
- Root cause: the probe used the default process/thread security descriptors. Microsoft documents that default process DACLs are derived from the creator's primary token; same-user processes therefore cannot be assumed to be excluded merely because the child has an AppContainer token.
- Reworked the probe to supply explicit process and thread security descriptors: the AppContainer package SID and SYSTEM receive full access; an OWNER RIGHTS ACE limits the creator/owner to query/synchronize/read-control rights. The probe closes the full-access creation handles before attempting individual process and thread rights, and assigns the suspended children to a kill-on-job-close cleanup job.
- The hardened DACL probe is an experiment, not production approval. It does not yet include Guardian's service SID in the process DACL and does not test whether a hostile same-user process can steal handles from the real Guardian service. Hosted and local Windows 11 evidence are still required.

## 2026-12-12 — Same-user process-object access probe added

- Added `tools/windows_identity_harness/appcontainer_access_probe.py`. It launches suspended harmless Core/Executor AppContainer children, confirms package SIDs and Low integrity, then has the separate standard-user harness attempt a fresh `OpenProcess` with memory, thread-creation, handle-duplication, termination, suspend/resume and set-information rights.
- Only Windows `ERROR_ACCESS_DENIED` counts as a denial. Unexpected errors are inconclusive and fail the probe. The original creation handles are retained only to resume/terminate and clean up the suspended children.
- This is a focused process-object DACL test, not complete same-user malware isolation. It does not test cross-role attacker code, inherited/duplicated handles, pre-existing handles, Guardian IPC, injection chains or a production launcher. Local Windows 11 evidence remains required.

## 2026-12-12 — AppContainer prototype hosted validation

- The AppContainer probe is now included in workflow path filtering for `tools/windows_identity_harness/**`, ensuring changes to that harness trigger CI.
- Hosted run [48945724410](https://github.com/thupra0/JARVIS/actions/runs/48945724410) passed all 12 Windows jobs across Python 3.11–3.14, each repeated three times. Every matrix job ran the disposable identity probe successfully.
- The probe demonstrated distinct AppContainer SIDs and Low integrity for harmless Core/Executor child processes. It does not test process DACLs, cross-role process/handle denial, same-user malware resistance, Guardian service identity, authenticated IPC or broker security.
- This remains prototype evidence only. No production security claim or desktop automation readiness is implied.

# Guardian Readiness Matrix

- Branch: `chatgpt-work`
- Updated: 2026-12-12
- Purpose: distinguish implemented reference code from production security boundaries and owner-controlled gates.
- This is an engineering status record, not a certification or authorization to run JARVIS automation.

## 1. Implemented reference components

| Area | Current implementation | Evidence and limitation |
|---|---|---|
| State policy | Pure state model and transition graph | Unit-tested; policy predicates are not authentication |
| Controller | Serialized in-process `GuardianController`, epochs, fail-closed startup, lock-independent emergency FREEZE latch, freeze-generation invalidation of pending RESUME, verifier-gated RESUME/DISENGAGE, bounded queue | Regression-tested for lock contention and RESUME races; FREEZE call completion and peer notification can still wait on controller/persistence locks; not an OS isolation boundary |
| Capabilities | Bounded, one-use, short-lived, epoch/runtime/action/connection-bound in-memory grants | Unit-tested; not durable, not a wire protocol, and depends on a trusted IPC adapter that does not exist |
| Guardian action canonicalizer | `guardian/action_canonical.py` independently rebuilds the versioned action digest without importing Executor code; cross-component tests compare bytes/digests | Integrated into the in-memory capability ledger for issue/consume digest recomputation and epoch/runtime binding; no trusted operation registry/policy adapter or authenticated IPC |
| Guardian operation policy | `guardian/action_policy.py`: independent empty-by-default operation allowlist, schema/risk/retry/approval/parameter validation, state/runtime/epoch and Executor-principal checks | No production operation allowlist or human-approval adapter; principal assertion is not OS identity proof |
| In-flight lifecycle | RESERVED/STARTED/COMPLETED/ABORTED phases; exact identity/action/epoch/runtime checks; shutdown visibility | Unit-tested; no real Executor adapter or side-effect dispatcher |
| Peer handoff | Typed FREEZE, RESUME and graceful-shutdown ports with retry/acknowledgement gates | In-process fake/unavailable adapters only; no authenticated cross-process receiver |
| SQLite repository | Transactional state + audit append, revision CAS, schema checks, quick integrity check, explicit FROZEN initialization | Candidate adapter only; no authenticated integrity, anti-rollback, approved ACL/key custody or recovery policy |
| Disabled assembly | Default composition has no persistence/authentication/IPC/evidence providers and remains fail-closed | Unit-tested; this is the only built-in assembly and is intentionally non-operational |
| Windows Job Object adapter | Standalone `guardian/windows_job.py`: create suspended, assign, resume; retained process handles; membership, wait, terminate and close operations; applies `guardian/windows_path_policy.py` to executable and working-directory paths | Reference adapter only; not wired into GuardianController, no creator-death/complete-descendant proof, no authenticated process identity or handle-bound path identity |
| Windows harnesses | Standalone adapter and failure-path harnesses under `tools/windows_job_harness/` | Owner reports both harnesses passed locally on Windows 11 before the latest handle-cleanup hardening; rerun is still required on the current branch |
| Windows path policy | `guardian/windows_path_policy.py`: lexical local-drive path validation for UNC/device namespaces, ADS, traversal, invalid/reserved components and Win32 trailing-dot/space aliases | Fourteen tests; lexical validation rejects Unicode drive confusables, bidi/zero-width/surrogate controls and superscript DOS device aliases, plus lstat reparse-point preflight. Does not bind file identity to a handle or close CreateProcess TOCTOU races |
| Core planner | Pure bounded task-graph schema and DAG validator in `core/task_graph.py` | Structural validation only; no task execution, parameter canonicalization, Guardian authorization or Executor integration |
| Executor registry | Typed operation metadata, primitive parameter rules, strict UTF-8/format-control checks and proposal validator in `executor/registry.py`; empty default registry | Deny-by-default metadata only; no configured operations or real operation schemas |
| Executor action digest | `executor/canonical.py`: versioned deterministic digest binds request, runtime, epoch, operation/schema, budgets and typed parameters | Builder only; Guardian must independently recompute; not Windows path/URL/object canonicalization |
| Executor output capture | `executor/output.py`: bounded append-only byte buffer, strict aggregate limit, latched overflow and immutable snapshots | Pure buffer only; no stream attachment, producer termination, adapter or OS containment |
| Executor reference dispatcher | `executor/dispatcher.py`: proposal revalidation, mandatory fail-closed callback, immutable handler inputs, serial execution, deadline includes authorization/queue/handler, cooperative cancellation, bounded bytes and structured results | Trusted in-process handlers only; callback is not Guardian authentication, timeout/cancellation are cooperative, and there is no OS isolation or production adapter |
| Executor static boundary | `tests/test_executor_static_boundary.py`: AST regression checks for forbidden process/network/dynamic-code primitives and empty default registry | Regression tripwire only; not a sandbox or proof against malicious code |
| Executor frame codec and authenticated wrapper | `executor/protocol.py` provides strict bounded frames; `executor/authenticated_protocol.py` adds HMAC-SHA-256, session binding, sender identity binding, exact sequence ordering and replay/tamper rejection | Cryptographic framing only; no pipe/socket transport, trusted key provisioning, Windows token/SID identity, Guardian capability validation or message-specific authorization |
| Executor admission | `executor/admission.py`: thread-safe per-dispatcher token bucket; dispatcher charges invalid requests before validation/authorization | Per-dispatcher only; no per-client identity, process-wide aggregation, IPC edge rate limit or OS resource enforcement |
| Executor receipts | `executor/receipts.py`: immutable redacted status receipt with action correlation, outcome, monotonic times, output length/hash and safe reason codes | Unsigned/unauthenticated and in-memory only; not authoritative audit evidence until Guardian verifies/persists it |

## 2. Not implemented

- A real Guardian IPC transport, endpoint ownership/ACLs, trusted session-key bootstrap/rotation, Windows token/SID peer authentication and integration of the authenticated framing with Guardian capability verification.
- Wire Guardian-side independent canonical action reconstruction/digest verification into the capability issuance/consumption path over authenticated IPC.
- OS-enforced Core/Executor role identity and the selected same-user attacker/privilege model.
- Guardian-controlled human authentication and confirmation UI, lockout/recovery and emergency interaction.
- Authenticated, anti-rollback durable state/audit storage and approved Windows ACL/key custody.
- Operation-specific schemas for real file/process/browser/UI operations, Windows handle-based path/URL/object canonicalization and target validation. The registry remains empty by default. The in-process dispatcher is only a test seam and is not a production side-effect dispatcher.
- A Guardian-authorized, OS-isolated Executor worker and trusted operation adapters that own side effects and report independently verified completion/termination.
- A Guardian-owned production launch coordinator, complete process-creation accounting, creator-death recovery and independently verified descendant containment.
- Core conversation/provider runtime and task-planner orchestration beyond the pure task-graph validator.
- Authenticated Executor IPC client, Guardian authorization bridge, isolated worker, canonical operation schema and production side-effect dispatcher.
- Browser adapter, credential handling, real ERP access or school-data processing.
- Full secret scanning across every reachable commit, branch, tag and deleted object.

## 3. Owner decisions and external gates

The following must not be inferred by an AI contributor:

1. Same-user attacker scope and Guardian privilege model.
2. Core/Executor role-binding and IPC transport selection.
3. Human authentication, resume, DISENGAGE confirmation and failed-attempt recovery UX.
4. Graceful-shutdown timeout/escalation and treatment of stalled operations.
5. Interrupted-shutdown recovery and first-install/recovery semantics.
6. Persistence integrity, anti-rollback, Windows ACLs, key custody and backup strategy.
7. Operation-specific cancellation/containment policy for already-started work during FREEZE.
8. Branch protection, author-email policy, history cleanup and any integration into `main`.
9. Any real ERP pilot or credential use.

The owner-approved Windows harness setup defaults do not approve any local harness stage. Each local stage and optional/race test remains separately gated in `OWNER_REVIEW.md`.

## 4. Verification evidence

- Hosted Windows CI run [48135607442](https://github.com/thupra0/JARVIS/actions/runs/48135607442) passed the Guardian unit-test matrix on Python 3.11, 3.12 and 3.13 after the capability-race test correction.
- Hosted Windows CI run [48139619345](https://github.com/thupra0/JARVIS/actions/runs/48139619345) passed all three Python matrix jobs after the standalone Windows supervisor adapter was added.
- Latest hosted Windows CI run [48547959290](https://github.com/thupra0/JARVIS/actions/runs/48547959290) passed all nine jobs: 233 tests per job across Python 3.11, 3.12 and 3.13, repeated three times (2,097 successful test executions). The suite includes the in-process dispatcher and bounded queue-wait tests.
- The standalone Windows supervisor harnesses are intentionally outside ordinary unittest discovery and are not automatically run by the Guardian policy workflow. A supplemental static review is recorded in `docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md`; it records three fixed handle-ownership/cleanup defects and four remaining adapter/production blockers.
- The owner previously reported 144 unit tests passing locally on Windows 11/Python 3.13.17, plus both standalone Windows supervisor harnesses passing. Those reports predate the current 202-test suite and latest Windows supervisor cleanup changes; rerun the current suite and both real-process harnesses locally when the laptop is available.
- Green CI validates only the tests actually executed. It does not certify IPC, OS role separation, authenticated storage, complete process containment, or production readiness.

## 5. Safe next engineering work

Continue with static review and contract consistency, then define authenticated Guardian-to-Executor IPC and OS-enforced worker isolation from the owner-approved threat model. Only after those gates are resolved should operation-specific schemas and disposable-fixture adapters be added. The in-process dispatcher is a test seam, not a production execution path. See `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md`, `docs/EXECUTOR_REFERENCE_IMPLEMENTATION_2026-12-10.md`, `docs/EXECUTOR_RED_TEAM_2026-12-10.md` and the static review. Do not invent unresolved security policy, key custody, OS identity, or production allowlists.

## 6. Operational verdict

**NOT READY FOR OPERATIONAL DESKTOP AUTOMATION OR REAL ERP ACCESS.**

The current Guardian is a tested reference safety core with a disabled default assembly and a standalone Windows supervision spike. It is not yet a production enforcement boundary. Keep protected actions disabled until every applicable implementation, owner decision, independent review and platform verification gate is closed.


### Executor protocol fuzz regression update

- Added `tests/test_executor_protocol_fuzz.py`: deterministic arbitrary-input parser checks, authenticated-frame mutation checks, receive-sequence invariance after rejection, valid-frame recovery, and generated round trips.
- This is hosted-testable parser regression coverage only. It does not close any Windows IPC, OS identity, key provisioning, isolated-worker, hard-cancellation, or production-adapter gate.


### Executor follow-up hardening

- Exact-type validation now rejects caller-defined subclasses at registry and dispatcher trust boundaries, including string fields, the registry object, handler IDs, cancellation events and proposals.
- Added deterministic parser fuzz regressions and hostile-subclass regression tests.
- These remain reference-code and hosted-test improvements. No real IPC transport, OS identity separation, trusted key provisioning, Guardian authorization bridge, hard worker cancellation or production adapter has been implemented.
- The latest regression test commit is [8b5598d](https://github.com/thupra0/JARVIS/commit/8b5598de6d1f2774e907648f307c3d5f87bc933d576d28323eb6ffeb60d708ef); its CI run is [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377).


## Verification addendum: latest Executor hardening

- Hosted Windows workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) completed successfully across all nine jobs. Each job ran 360 tests (3,240 successful test executions total), including the strict-type registry and dispatcher regression cases.
- Latest code/test commit: [66ffc4b](https://github.com/thupra0/JARVIS/commit/66ffc4b333c80c6329f6e63b6dcc677c8ed10a1b5aaec98b39ac0ba1b6293811). It additionally makes bounded output capture thread-safe and adds a concurrent aggregate-budget regression test.
- Workflow [48596832027](https://github.com/thupra0/JARVIS/actions/runs/48596832027) checked the 361-test suite on all nine Windows/Python matrix jobs. All nine test steps report success; the workflow was still completing runner cleanup when this note was written. A full terminal workflow conclusion is not claimed here.
- The test suite is hosted Windows CI, not execution on the owner's Windows 11 laptop. No real IPC, OS identity separation, key provisioning, worker isolation, hard cancellation, path/handle security or production action adapter has been validated.

## Executor follow-up: authorization ordering and lifecycle gap

- The in-process Executor dispatcher now acquires its serial execution slot before invoking its authorization callback. This avoids consuming a one-use Guardian capability for a request that subsequently expires while waiting in the queue. A regression test covers this race.
- The synthetic Guardian/Executor integration still demonstrates the happy path only. Trusted terminal-path handling for handler failure, cancellation, timeout, output overflow and failure between capability consumption/start and handler entry remains open. Reservations must not be cleared without truthful operation-stop or never-started evidence.
- Current code/test commit [63029b9](https://github.com/thupra0/JARVIS/commit/63029b9ec69aaeb407f2d4856e17c0ac4edcc9db0f5de9da70769819a1efbac0) passed hosted Windows CI [48599383518](https://github.com/thupra0/JARVIS/actions/runs/48599383518): nine jobs, 364 tests per job, 3,276 successful test executions. This does not replace local Windows 11 verification.

## Executor protocol complexity bound

- The frame codec now caps aggregate JSON value nodes at 4,096 in addition to depth, per-container, string and total-frame limits. A regression test covers a branching nested value that exceeds the aggregate budget.
- Hosted Windows CI [48599926871](https://github.com/thupra0/JARVIS/actions/runs/48599926871) passed all nine matrix jobs (364 tests per job). Current code/test commit: [5edb5aa](https://github.com/thupra0/JARVIS/commit/5edb5aa7d2cc4e9b86ddd1459a1bedafee738b11e3de90ff64bb24492f0c4ef7). This is not local Windows validation.

## Executor terminal observer status

- Dispatcher has an optional synchronous terminal observer invoked after the authorizer is entered on every exit path, including authorizer exception/denial, handler success/failure, cooperative cancellation/timeout and output overflow. Observer failure propagates rather than being silently treated as a successful dispatch.
- Intended bridge contract: inspect the Guardian reservation; abort only RESERVED work; complete STARTED work only after verified stop; no-op if no reservation exists. The observer must be idempotent, bounded and non-reentrant.
- This is not yet the concrete Guardian bridge. The in-process seam is not an authenticated transport, trusted process identity, or hard worker termination proof.

## Guardian dispatch lifecycle adapter

- Added a one-shot in-process bridge that binds a validated proposal to one Guardian ActionRequest/capability, consumes and starts through GuardianController, and resolves the reservation on every dispatcher exit: abort RESERVED or complete STARTED. Observer failures propagate.
- Integration tests cover successful execution, handler exception, and FREEZE winning before action start.
- Limitation: this is synchronous in-process evidence only. It does not establish that an external process tree, browser, or real-world side effect has stopped. It does not implement IPC identity/authentication or capability issuance.

## Lifecycle boundary correction

- Capability consumption now leaves the Guardian action RESERVED. A dedicated dispatcher start callback crosses to STARTED only after cancellation/deadline checks and immediately before handler entry.
- Authorization-overrun regression test verifies the handler is never called and the RESERVED action is aborted, not falsely completed.
- Terminal observer tests cover success, handler failure, cancellation, timeout and output overflow. The concrete one-shot Guardian bridge is still in-process only; it is not evidence that external processes or real-world effects have stopped.

## Windows supervisor review

- `terminate_all()` now retains the ownership lock through handle waits; `close()` serializes retries, preventing concurrent close/wait handle races. Both use aggregate deadlines.
- Launch arguments and command-line length are bounded; direct launch count is capped; `ResumeThread` must report exactly one initial suspend count; failed thread-handle closes remain tracked for retry; `KILL_ON_JOB_CLOSE` is mandatory; managed process tokens require exact types.
- Hosted Windows CI [48604934299](https://github.com/thupra0/JARVIS/actions/runs/48604934299) passed nine jobs with 385 tests per job. The Win32 supervisor tests mock APIs. Real local process-tree, path/reparse-point/TOCTOU, and Guardian integration tests remain required.
- Supervisor is still standalone, not a sandbox, not an authenticated IPC boundary, and not wired into GuardianController.

## Latest verified additions

- Dispatcher refuses to configure a terminal observer without an explicit start callback, preventing accidental execution with only a RESERVED Guardian action.
- Guardian bridge phases: consume/reserve during authorization; start after deadline/cancellation checks; abort RESERVED or complete STARTED on terminal observation.
- Windows Job Object now caps total process-tree size with `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (default 128), in addition to direct launch count.
- Hosted Windows CI [48605561392](https://github.com/thupra0/JARVIS/actions/runs/48605561392) passed nine jobs, 387 tests per job, 3,483 executions. Real local Windows process-tree and Guardian integration remain open.

## Latest Windows supervisor checks

- Reject UNC/device-namespace executable and working-directory paths; default working directory is the resolved executable parent.
- Concurrent `close()` calls are serialized and cannot close the same retained handle twice.
- Path-based CreateProcessW still has reparse-point/TOCTOU exposure; child environment is inherited unchanged. Neither is solved by this patch.
- Hosted Windows CI [48606479678](https://github.com/thupra0/JARVIS/actions/runs/48606479678) passed nine jobs, 391 tests per job (3,519 executions). Real local process-tree/path validation remains required.

## Guardian contract hardening verified

- GuardianSnapshot now validates all fields, bounded epochs/revisions, runtime IDs, exact booleans, and unique bounded queue IDs.
- ShutdownEvidence requires exact immutable collections and process identity values, safe identifiers, bounded collection sizes, and signed-64-bit epochs.
- Persisted state, audit events, ActionRequest, ProcessIdentity, AuthenticatedExecutorConnection and SQLite inputs enforce exact contract types.
- Hosted Windows CI [48607895493](https://github.com/thupra0/JARVIS/actions/runs/48607895493) passed nine jobs, 396 tests per job, 3,564 successful executions. This remains unit/contract verification, not real IPC or OS isolation.


## Verification update — 2026-12-11

- Added verified SQLite online backup/restore reference helpers and tests for backup integrity, state/audit restoration, unresolved-action recovery and 16-way stale-revision contention.
- The first CI run of the added tests exposed an invalid Windows test filename containing `?`. The fixture now uses valid Windows filename characters (space and `#`); the backup helper uses URI-encoded SQLite file URIs.
- Added a focused integration smoke runner: `python -m tools.guardian_smoke_test`.
- CI now runs the focused backup/recovery tests, the Guardian smoke suite, the complete unittest suite and the real Windows Job Object supervisor adapter harness across Python 3.11/3.12/3.13, repeated three times each.
- Latest verification remains pending until every step in all nine jobs completes successfully. The three local commands still need to be run on the owner's Windows 11 laptop.
- These tests exercise reference components and disposable hosted processes. They do not establish production IPC, OS role separation, process isolation, real operation adapters, secure off-device backups or production readiness.

## Guardian red-team and final verification — 2026-12-11

### Remediations now covered by regression tests

- Epoch-qualified unresolved-action recovery prevents cross-epoch request-ID reuse from hiding a prior unresolved action.
- Guardian requires repository recovery history, loads it at startup, and blocks RESUME and DISENGAGED while unresolved persisted action outcomes remain.
- Missing action reservations are durably marked never-started only when the runtime registry definitively returns NOT_FOUND.
- The Executor lifecycle bridge binds authorization, start and finalize to one exact validated proposal.
- Shutdown evidence rejects duplicate PIDs with differing process identities.
- Epoch/revision exhaustion fails closed while keeping snapshots valid.

### Latest completed hosted Windows matrix

Workflow run 48755650227 passed all nine Windows jobs: Python 3.11, 3.12 and 3.13, each repeated three times.

| Stage | Per job | Across 9 jobs |
|---|---:|---:|
| Focused SQLite backup/recovery tests | 8 | 72 |
| Guardian integration smoke suite | 115 | 1,035 |
| Full JARVIS unittest suite | 412 | 3,708 |
| Real Windows Job Object supervisor harness | Pass | 9 passes |

The smoke suite composes Guardian controller, capability lifecycle, SQLite persistence/recovery, Executor reference flow, disabled assembly and supervisor-reference tests. It is not a real Core/Guardian/Executor multi-process smoke test.

Full findings are in `docs/GUARDIAN_RED_TEAM_2026-12-11.md`. Engineering history is in `docs/GUARDIAN_ENGINEERING_LOG_2026-12-11.md`.

### Remaining blockers

- No authenticated Windows IPC or OS-enforced Core/Executor role identity.
- No production human-authentication, peer-coordination or handle-backed shutdown-evidence provider.
- FREEZE can wait behind controller-lock holders performing synchronous persistence I/O.
- SQLite state/audit storage has no cryptographic tamper detection, anti-rollback or approved Windows ACL/key custody.
- Backup is not encrypted, authenticated, off-device or power-loss certified.
- Windows Job Object adapter is standalone, not integrated into GuardianController, and is not a sandbox or complete descendant/resource verifier.
- Path/reparse-point/ADS/TOCTOU protections and child environment hardening remain incomplete.
- Audit growth/rate limiting and interrupted-shutdown manual reconciliation remain open.
- Local Windows 11 validation on the owner's laptop remains required.

**Operational verdict remains NOT READY for real desktop automation, process launch or ERP access.**

- RESUME additionally requires an empty, valid live action-registry snapshot; RESERVED and STARTED actions block the handoff until aborted/completed.

- The disabled action registry now returns typed ACTION_GATE_CLOSED/NOT_FOUND decisions from its lifecycle methods; direct tests cover the previously missing imports.


## Matrix and documentation diagnosis addendum — 2026-12-11

- Red-team finding identifiers corrected: fixed findings RT-01..RT-08; open production blockers RT-09..RT-18.
- Hosted Windows CI expanded to Python 3.11, 3.12, 3.13 and 3.14, three repetitions each (12 jobs). Python 3.14 results are pending the workflow triggered by this change.
- Java validation is not applicable to the current repository snapshot: no Java source, Java build descriptor or Java test suite exists. Do not interpret absence of a Java job as a passing Java test.
- The prior completed 9/9 result on Python 3.11–3.13 remains valid only for the code SHA and matrix recorded in the red-team report.
- No local Windows 11 execution has been performed by this hosted workflow.
- Operational gate remains closed: no real desktop automation, process launch or ERP access until the documented production blockers are implemented and independently validated.


## Expanded Python compatibility verification — 2026-12-11

Hosted Windows workflow [48763897657](https://github.com/thupra0/JARVIS/actions/runs/48763897657) passed all 12 jobs on the current controller documentation/code revision: Python 3.11, 3.12, 3.13 and 3.14, each repeated three times. Each job passed 8 focused backup/recovery tests, 115 Guardian smoke tests, 412 full-suite tests and the real Windows Job Object supervisor adapter harness. Aggregate: 96 backup/recovery test executions, 1,380 smoke-test executions, 4,944 full-suite test executions and 12 real supervisor adapter passes.

The following run adds the previously omitted Windows supervisor failure-path harness (process-creation failure recovery, assignment-failure cleanup, exact exit-code observation, idempotent close, inherited-child containment and partial-initialization cleanup). Its result is pending and must be recorded separately. This CI evidence is hosted Windows, not the owner's local Windows 11 machine.

The repository contains no Java source/build/test project; Java testing is not applicable to this Python implementation. Do not report a Java test pass.


## Final expanded Guardian verification — 2026-12-11

Hosted Windows workflow [48764018391](https://github.com/thupra0/JARVIS/actions/runs/48764018391) completed successfully on commit `b7215888ffdf2041644592618ca913a9762ee4222cf5abb7fbce78c4cb32b0be`: **12/12 jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 8 | 96 |
| Guardian integration smoke suite | 115 | 1,380 |
| Full JARVIS unittest suite | 412 | 4,944 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

The additional failure-path harness covers process-creation failure recovery, Job Object assignment failure cleanup/reaping, unexpected process exit-code observation, idempotent close and rejection of later launches, parent plus inherited-child termination, and partial-initialization handle cleanup.

All tests ran on hosted Windows runners. This does not constitute execution on the owner's Windows 11 laptop. The Python matrix is 3.11–3.14; Java remains not applicable because the repository has no Java source, build descriptor or tests.

The smoke suite remains an in-process/reference integration suite, not a real Core/Guardian/Executor IPC test. The supervisor is still standalone and not a sandbox or production Guardian enforcement boundary.

**Operational verdict remains NOT READY for real desktop automation, process launch or ERP access.** Authenticated Windows IPC and OS role identity, trusted authorization/shutdown providers, bounded emergency FREEZE latency, authenticated anti-rollback storage, production worker isolation, manual interrupted-shutdown reconciliation and local Windows 11 validation remain open.


## Emergency FREEZE remediation — 2026-12-11

- The local observable action gate now closes through a lock-independent latch before FREEZE waits for the controller lock. Action authorization/start paths recheck the latch under the serialized controller boundary.
- FREEZE generation invalidates a RESUME approval that was already being authenticated when a new FREEZE request arrives.
- Hosted Windows workflow [48765443597](https://github.com/thupra0/JARVIS/actions/runs/48765443597): 12/12 jobs passed across Python 3.11–3.14, three repetitions each. Per job: 8 backup/recovery, 118 smoke, 415 full-suite tests, Windows supervisor adapter pass and 6 supervisor failure-path tests.
- Remaining limitation: `freeze()` completion and peer notification are not bounded while synchronous persistence holds the controller lock. The latch does not terminate in-flight processes and is not cross-process IPC. Operational verdict remains NOT READY.


## Windows path lexical hardening — 2026-12-11

- The standalone supervisor now applies strict lexical validation to executable and working-directory paths before filesystem checks and process creation.
- Seven new tests passed in hosted Windows CI run [48766178683](https://github.com/thupra0/JARVIS/actions/runs/48766178683), which passed 12/12 Python 3.11–3.14 jobs. Each job passed 8 backup tests, 118 smoke tests, 422 full-suite tests, the supervisor adapter and 6 failure-path tests.
- This does not fix reparse-point/TOCTOU races, hard links, handle-bound file identity, ACLs, or process isolation. Operational verdict remains NOT READY.


## Reparse-point preflight — 2026-12-11

- The Windows supervisor now checks each executable/working-directory path component with `lstat` and rejects existing reparse-point entries before resolving the path.
- The combined path-policy test module contains 11 tests. Hosted Windows workflow [48766947293](https://github.com/thupra0/JARVIS/actions/runs/48766947293) passed 12/12 jobs; the full suite was 426 tests per job.
- This preflight remains vulnerable to replacement after validation and is not handle-bound. Operational verdict remains NOT READY.

## Deep red-team remediation — 2026-12-11

- **Action lifecycle correlation:** SQLite schema version 2 adds action_epoch to audit rows. STARTED/terminal events retain the original action epoch even when their committed Guardian state epoch has advanced. Recovery uses the original action epoch. A v1 migration adds the nullable column; ambiguous legacy history stays unresolved.
- **FREEZE gate observation:** action_gate_open rechecks the emergency latch inside the controller lock, closing the fast-path/lock-acquisition race.
- **Backup path boundary:** backup/restore validation rejects existing symbolic-link/reparse-point parent components and destination leaf entries. Path replacement after validation remains open.
- Hosted Windows workflow [48773380635](https://github.com/thupra0/JARVIS/actions/runs/48773380635) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each. Per job: 10 backup/recovery tests, 121 smoke tests, 432 full-suite tests, supervisor adapter pass and 6 supervisor failure-path tests.
- Aggregate: 120 backup/recovery, 1,452 smoke, 5,184 full-suite executions, 12 adapter passes and 72 failure-path executions.
- Operational verdict remains **NOT READY** for real desktop automation, process launch or ERP access.

## Final deep red-team verification — 2026-12-11

- Capability reservation and final STARTED transition are serialized against the lock-independent FREEZE latch using the short emergency-signal lock. FREEZE releases that lock before waiting on the controller lock, preserving lock order.
- Added regression coverage for both races, plus dangling reparse-point rejection in SQLite backup/restore path validation.
- Hosted Windows workflow [48774101355](https://github.com/thupra0/JARVIS/actions/runs/48774101355) passed 12/12 jobs (Python 3.11–3.14, three repetitions): 11 backup/recovery tests, 124 smoke tests, 435 full-suite tests, adapter pass and 6 failure-path tests per job.
- Aggregate: 132 backup/recovery, 1,488 smoke, 5,220 full-suite executions, 12 adapter passes and 72 failure-path executions.
- The code remains a reference implementation. Authenticated OS IPC, real role identity, anti-tamper/anti-rollback storage, handle-bound process identity, restricted worker tokens, production evidence providers, interrupted-shutdown reconciliation and local Windows 11 validation remain open. **NOT READY** for real desktop automation or ERP access.


## Latest hosted verification — 2026-12-11

- Workflow [48777859728](https://github.com/thupra0/JARVIS/actions/runs/48777859728): 12/12 Windows jobs passed across Python 3.11–3.14, three repetitions each.
- Per job: 11 SQLite backup/recovery tests, 124 Guardian smoke tests, 438 full JARVIS tests, Windows Job Object adapter pass, 6 supervisor failure-path tests.
- Aggregate: 132 backup/recovery executions, 1,488 smoke executions, 5,256 full-suite executions, 12 adapter passes, 72 failure-path executions.
- Windows path policy now has 14 tests including Unicode drive-confusable, bidi/zero-width/surrogate, and superscript DOS device-name regressions.
- Hosted Windows only. This does not replace local Windows 11 validation or the missing production OS/IPC enforcement boundaries.


## Guardian/Core static boundary regression controls — 2026-12-11

- Added three static/default-assembly tests covering process/network/dynamic-code imports in Guardian authority modules and Core's task-graph validator, ctypes confinement to `guardian/windows_job.py`, and fail-closed disabled assembly invariants.
- Workflow now executes this as a distinct named stage and again through full test discovery.
- These tests do not replace Windows IPC, token/role identity, process isolation, authenticated storage or local Windows 11 validation.


## Authenticated framing concurrency tests — 2026-12-11

- Added 128-way concurrent send sequence allocation regression and a simultaneous two-thread replay race requiring exactly one accepted frame.
- CI now executes authenticated protocol and deterministic fuzz suites in a distinct named step, in addition to full unittest discovery.
- Framing concurrency tests do not establish a Windows IPC transport, trusted key provisioning, OS peer identity or production Guardian authorization.


## Final verification — RT-24 / RT-25 — 2026-12-11

- Workflow [48779785398](https://github.com/thupra0/JARVIS/actions/runs/48779785398): 12/12 Windows jobs passed across Python 3.11–3.14, three repetitions each.
- Per job: 11 backup/recovery, 124 Guardian smoke, 17 authenticated framing/fuzz, 3 static boundary, 443 full JARVIS tests, Windows Job Object adapter pass, 6 supervisor failure-path tests.
- Aggregate: 132 backup/recovery, 1,488 smoke, 204 authenticated framing/fuzz, 36 static boundary, 5,316 full-suite, 12 adapter, 72 failure-path executions.
- Tested code/workflow SHA: `ac6f3ebb36fedd2ced43ca0d0a7d91f329b2095096debbc3b5121bfa2a5f788f`; following commits were documentation-only.
- Hosted Windows CI only. Production readiness remains **NOT READY** pending authenticated Windows IPC, OS-enforced role identity, trusted human-authentication and storage providers, process isolation, and local Windows 11 verification.


## Owner-approved same-user attacker scope — 2026-12-11

- Owner decision: malicious software running as the same standard Windows user is **in scope**.
- This is an accepted threat-model requirement, not evidence that current code already resists it.
- OS-enforced role identity/isolation is a hard production gate. Distinct AppContainer identities or a separate restricted identity plus a narrow interactive broker remain unselected candidates.
- PID/path checks, same-user SID equality, role labels, shared secrets known to Core, and inherited handles alone are insufficient.
- Local administrator, kernel compromise and arbitrary code execution inside Guardian remain outside the initial user-mode threat model.
- Production verdict remains **NOT READY** until implementation and adversarial same-user tests pass.


## Same-user identity architecture direction — 2026-12-11

- Engineering prototype direction: restricted virtual-account Guardian service + distinct Core/Executor AppContainer identities + narrow untrusted interactive broker.
- Status: DESIGN DIRECTION ONLY. No service, AppContainer launcher, role token verifier, pipe ACL, or broker implementation exists yet.
- Owner approval of the service installation/runtime privilege model remains open in OWNER_REVIEW.md §F2.
- Same-user threat gate remains OPEN / NOT SATISFIED. No protected automation, credentials, user-file access or ERP actions.
- Required proof: Windows token inspection, service/process/pipe ACL inspection, cross-role and same-user negative access tests, broker abuse tests, restart/replay tests, compatibility testing and local Windows 11 validation.
- Last passing hosted CI remains run 48779785398 on tested code/workflow SHA ac6f3ebb36fedd2ced43ca0d0a7d91f329b2095096debbc3b5121bfa2a5f788f. It does not test this design direction or the current docs-only HEAD.

## AppContainer identity probe — 2026-12-11

- A disposable probe now creates two AppContainer profiles, launches harmless children using the Windows security-capabilities process attribute, and inspects their actual package SIDs and integrity levels.
- A separate hosted Windows CI step has been added. First run is pending; no test result is claimed yet.
- This proves only child-token identity if the probe passes. It does not prove cross-process DACL denial, service isolation, Guardian protection, IPC authentication, or production readiness.

## AppContainer identity probe hosted result — 2026-12-11

- Workflow 48783930240: **12/12 Windows jobs passed**, Python 3.11–3.14, three repetitions each.
- The AppContainer token-identity probe passed in all 12 jobs.
- Tested code/workflow SHA: 3f51e7a6909d0908fa2c891418855e1d9821e1bba09239bd68b3298c8b0e5a84. Later commits were documentation-only.
- Evidence is limited to distinct AppContainer package SIDs and Low integrity on launched probe processes. Guardian service identity, process DACL denials, cross-role access denial, IPC and broker security remain unproven. Overall Guardian status remains NOT READY.

## Windows peer-token verifier prototype — 2026-12-11

- Added a Windows adapter that inspects the impersonated connected named-pipe client's token, not a caller-supplied PID. It compares exact provisioned user and AppContainer SIDs and requires AppContainer Low integrity.
- Pure contract tests and a focused Windows CI step are added.
- Status: prototype primitive only. No named-pipe server/DACL, local-only pipe configuration, server authentication, key bootstrap, Guardian service identity, process DACL proof, or controller integration. No production IPC claim.

## Named-pipe endpoint primitive — 2026-12-11

- Implemented explicit protected SDDL DACL generation and a native local-only first-instance message-pipe creator. DACL grants SYSTEM and the provisioned service SID full access, and one exact AppContainer SID read/write; no interactive-user ACE. Remote clients are rejected; pipe squatting/duplicate first instance fails closed.
- Added native Windows creation test plus static and pure contract tests. Latest hosted CI is pending.
- Remaining: actual service SID provisioning, pipe connection/read/write lifecycle, client-token verification integration, server authentication to clients, session key bootstrap, transport protocol binding and controller dispatch.

## Bounded pipe connection — 2026-12-11

- Pipe handles now use overlapped mode. A connection accept helper waits with a strict timeout, cancels pending connection safely and waits for I/O completion before closing the event.
- Windows-only CI tests verify that a clientless pipe times out and that duplicate first-instance creation fails.
- Read/write framing, end-to-end AppContainer client authentication, session key bootstrap, server authentication, service identity and controller integration remain open.

## Named-pipe DACL red-team correction — 2026-12-11

- Removed generic write from the client ACE because FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. The AppContainer client ACE is now explicit SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA (0x00100003). Static and unit tests guard this.
- Peer impersonation is now documented to occur only after reading the fixed bounded HELLO, because Windows binds named-pipe impersonation to the last message read.
- Effective DACL access checks and AppContainer client connection remain pending on Windows; this is still a prototype primitive, not production IPC.

## Same-user role identity correction — 2026-12-11

- AppContainer package SID alone is no longer accepted as the primary Core/Executor role identity because a same-user attacker may be able to launch a process with the same AppContainer profile. AppContainer is defense-in-depth only until exclusivity is proven.
- Revised engineering direction: distinct virtual service accounts for Guardian, Core and Executor, each with SERVICE_SID_TYPE_RESTRICTED. A pipe peer verifier now checks the expected service SID as TokenUser, in enabled TokenGroups and in TokenRestrictedSids.
- Contract/static tests exist; actual Windows service provisioning, service/process DACLs, token inspection and same-user access-denial tests are not yet implemented or passed. F2 owner deployment approval remains open.

- Added OS-backed NT SERVICE name-to-SID lookup via LookupAccountNameW and Windows CI coverage using the built-in EventLog service. JARVIS service installation and SERVICE_SID_TYPE_RESTRICTED token verification remain unproven on a real JARVIS service.

- Added service SID type query/configuration helpers. Configuration is allowlisted to the three JARVIS service names, requires each service to be stopped, sets SERVICE_SID_TYPE_RESTRICTED, and verifies the setting. It does not create/start services or alter unrelated services.


## 7. Current Windows identity / IPC prototype reconciliation — 2026-12-11

The older status entries above are historical snapshots. The following later implementation supersedes earlier statements that no pipe creation or transport primitives exist:

| Primitive | Current state | What remains unproven |
|---|---|---|
| Windows service SID lookup | Implemented using OS account lookup; Windows test resolves a built-in service SID | No JARVIS services installed |
| Restricted service SID configuration | Allowlisted query/set/verify helper; only stopped JARVIS service names accepted | No service account assignment, installation, start/stop lifecycle, or actual JARVIS service token test |
| Service object DACL | Read-only SDDL inspection and explicit SYSTEM/Administrators DACL-lock helper | Helper not run on a JARVIS service; requires elevated deployment approval; process DACL is separate |
| Named-pipe creation | Explicit protected DACL, first-instance flag, local-only remote rejection, message mode, one instance, non-inheritable handle | Production effective-access tests for the provisioned service identities and endpoint lifecycle |
| Pipe client access mask | Explicit SYNCHRONIZE + data read/write; excludes FILE_CREATE_PIPE_INSTANCE | End-to-end role-specific access-denial matrix remains incomplete |
| Pipe connect/read/write | Overlapped operations with bounded waits, cancellation and message-size caps | Connection concurrency, lifecycle/reconnect policy, protocol framing integration and exhaustive cancellation-race testing |
| Initial peer handshake | Fixed HELLO must be read before peer token inspection; wrong HELLO disconnects | No server authentication to client; HELLO is ordering/protocol identification, not cryptographic authentication |
| Peer token verification | AppContainer identity checks and restricted service SID checks against provisioned expectations | Protected provisioning, actual installed JARVIS service tokens and same-user adversarial tests |
| Authenticated IPC integration | Not implemented | Bind HMAC/session keys and Guardian capability checks to pipe messages; integrate with GuardianController |

### Latest complete hosted verification

- Workflow [48787243421](https://github.com/thupra0/JARVIS/actions/runs/48787243421), tested SHA `f67f4768961a3bc97284938392846b121961e43d0224b26941e1e9f967f1a768`: **12/12 Windows jobs passed**.
- Matrix: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.
- Per job: 11 SQLite backup/recovery tests; 124 Guardian smoke tests; 17 authenticated protocol/fuzz tests; 4 static-boundary tests; 27 Windows identity/pipe tests; 471 full JARVIS unit tests; Job Object adapter harness; 6 supervisor failure-path tests; AppContainer identity probe.
- Aggregate full-suite executions: 5,652 (471 × 12). Focused test stages overlap with full discovery and are not additional unique full-suite tests.
- This is hosted Windows evidence, not local validation on the owner's Windows 11 laptop.

**Remaining production blockers:** F2 service deployment approval; JARVIS service installation/account assignment; service and process DACL enforcement; same-user OpenProcess/handle-duplication/service-control denial tests; protected SID and key provisioning; server authentication; authenticated IPC and GuardianController integration; production human confirmation; authenticated anti-rollback storage; integrated Executor isolation/supervision; bounded cross-process FREEZE; recovery drills; local Windows 11 validation; operation-specific adapters and compatibility tests.

**Operational verdict: NOT READY for desktop automation, process launch or real ERP access.** Default assembly remains disabled and must stay that way.


## Latest full verification after prototype reconciliation

- Workflow [48787687480](https://github.com/thupra0/JARVIS/actions/runs/48787687480) passed **12/12 Windows jobs** on SHA `1211b0bba1f3074b85e388485a9e7b2b80e1913c93af63138f29540cd682698f`.
- Python matrix: 3.11–3.14, three repetitions each.
- Every job passed 11 backup/recovery tests, 124 Guardian smoke tests, 17 authenticated protocol/fuzz tests, 4 static-boundary tests, 27 Windows identity/pipe tests, repository-wide compileall, 471 full-suite tests, Job Object adapter, 6 supervisor failure-path tests and the AppContainer identity probe.
- Aggregate full-suite executions: **5,652**. All 12 jobs successful.
- This is hosted Windows CI, not a test on the owner's laptop. The tests do not prove the same-user attacker requirement because JARVIS services and their process/service DACLs are not installed/enforced.
- Operational verdict remains **NOT READY**.


## 8. Service-token enabled-group verification correction — 2026-12-11

- **Code correction:** service peer TokenGroups membership now counts only entries with `SE_GROUP_ENABLED`; deny-only or disabled group entries cannot satisfy the expected role-group check.
- **Regression coverage added:** one test rejects a deny-only service SID as enabled membership; one test retains an enabled service SID.
- **Restricted SID semantics:** TokenRestrictedSids is still checked separately and is not filtered using the ordinary TokenGroups enabled-bit rule.
- **Hosted CI:** pending for source/test commits `bf7abb6` and `6f9a6d7`. No test pass is claimed until the corresponding workflow run completes.
- **Remaining:** actual JARVIS service installation/token capture, service and process DACL enforcement, same-user access-denial tests, server authentication, protected key provisioning, IPC/controller integration and local Windows 11 validation.
- **Operational verdict: NOT READY.** Default assembly remains disabled.


## 9. Pending-launch termination accounting correction — 2026-12-11

- **Finding:** `terminate_all()` previously ignored retained failed-launch processes that may not have joined the Job Object.
- **Correction:** it now terminates and waits on `_pending_cleanup` handles as well as normal managed processes; success requires every retained handle to become signaled.
- **Regression:** mocked Windows test verifies a pending process timeout is reported as failure and a subsequent signaled wait is reported as exited.
- **Hosted verification:** pending for commits `0fa1bea` and `ddf67d1`.
- **Remaining:** handle-bound executable identity, process/service DACLs, restricted token, environment hardening, Guardian lifecycle integration, same-user attack tests and local Windows validation.
- **Operational verdict: NOT READY.**


## 10. Worker process creation security — 2026-12-11

- **Environment inheritance OPEN:** the supervisor currently passes NULL for `lpEnvironment`, inheriting the full caller environment. Define and test a role-specific allowlist and explicit Unicode environment block before production use.
- **Process/thread DACL OPEN:** the supervisor passes NULL process/thread SECURITY_ATTRIBUTES, so Windows applies default security descriptors derived from the creator token. Capture actual process/thread DACLs and prove same-user sensitive-access denial; add explicit ACLs if defaults are insufficient.
- **Owner/role decision required:** the service identity responsible for worker creation must be selected before safely designing DACLs and environment contents. Do not guess this boundary or route around it.
- **Hosted verification:** the current hosted run validates regression tests only; it does not prove service-token environment isolation or process/thread DACL enforcement.
- **Operational verdict: NOT READY.**


## 11. Hosted verification after RT-33 / RT-34 corrections — 2026-12-11

- Workflow [48799260645](https://github.com/thupra0/JARVIS/actions/runs/48799260645) completed **12/12 successful Windows jobs** on tested code/test SHA `98a5c727d39cfa3d1b97cf5afd6e455fd7f74e15caeb9945af4945feb2e9b9f4`.
- Python 3.11–3.14, three repetitions per version.
- Per job: 11 backup/recovery, 125 Guardian smoke, 17 authenticated protocol/fuzz, 4 static boundary, 29 Windows identity/pipe, 474 full-suite tests, Job Object adapter, 6 supervisor failure-path tests, and AppContainer identity probe; repository-wide compileall passed.
- Aggregate full-suite executions: **5,688** (474 × 12). Focused test stages overlap full discovery and are not additive.
- RT-33 enabled-service-group filtering and RT-34 pending-launch termination accounting are covered by this run.
- This is hosted Windows CI only. It does not prove service installation, real service-token identity, same-user process/service DACL denial, environment scrubbing, server authentication, production IPC integration, or local Windows 11 validation.
- Current documentation-only HEAD records RT-35/RT-36 as additional open gates. Main remains unchanged.
- **Operational verdict: NOT READY.** Default assembly remains disabled.


## 12. Impersonation revert failure is a process-fatal condition — 2026-12-11

- **Critical OPEN:** the pipe peer-inspection helpers raise when `RevertToSelf()` fails but do not themselves terminate the hosting process.
- Microsoft explicitly states that a process continues in the client's context after revert failure and should shut down.
- The production Guardian service host must fail-stop the whole process, prevent thread reuse and further request handling, and rely on SCM recovery to restart fail-closed.
- Add a disposable Windows service-host integration test that forces revert failure and proves process exit before another request can be handled.
- Reference: [Microsoft RevertToSelf](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself).
- **Operational verdict: NOT READY.**


## 13. Bounded named-pipe cancellation completion — 2026-12-11

- **High OPEN:** read/write/connect helpers bound the initial event wait, but then call `GetOverlappedResult(..., TRUE)` after cancellation. This wait has no explicit timeout.
- Microsoft states CancelIoEx requests cancellation but does not wait for completion and cannot guarantee all underlying operations are cancellable.
- Use bounded completion waiting, retain OVERLAPPED/event/buffer state until the kernel completes the operation, and fail-stop the service if the hard deadline is exceeded. Never free or reuse pending I/O state.
- Add fault-injection coverage for cancel failure, ERROR_NOT_FOUND races and delayed completion.
- **Operational verdict: NOT READY.**


## 14. Offline restore coordination — 2026-12-11

- **High OPEN:** restore helper documents an offline precondition but does not enforce service quiescence or exclusive ownership.
- Require SCM STOPPED, Guardian process exit, no active writers, exclusive restore lock, post-restore integrity/schema validation, protected anti-rollback epoch advancement and restart in FROZEN/recovery-required.
- Add Windows concurrent-writer and service-restart integration tests. Existing SQLite integrity/atomic-replace tests are not enough.
- **Operational verdict: NOT READY.**


## 15. Verification after fail-stop contract clarification — 2026-12-11

- Workflow [48799890237](https://github.com/thupra0/JARVIS/actions/runs/48799890237) passed **12/12 hosted Windows jobs** on `962cc94600b7cc5668157ddcaa0fa3ee6bb32281e44d448bdffdb1a54cf65fcd`.
- Python 3.11–3.14, three repetitions each; the 474-test full suite and all focused stages passed. This was documentation/contract clarification and regression verification, not implementation of a production fail-stop service host.
- RT-37 process-fatal impersonation revert, RT-38 bounded cancellation completion, and RT-39 offline restore coordination remain open.
- **Operational verdict: NOT READY.**


## RT-35 implementation update — worker environment inheritance

- Prototype fix implemented: Job Object launches now pass an explicit Unicode environment block; None means an empty environment rather than inheriting the caller's environment.
- Case-insensitive duplicate names, malformed keys/values, NULs, invalid UTF-16 and oversized blocks fail closed.
- Hosted Windows workflow 48804139680 passed 12/12 jobs on tested code/test SHA 185065af6cf8b41d9b7503166265ced19047037fed575d311200b347544ef118 (Python 3.11–3.14, three repetitions; 478 full-suite tests per job).
- Verification includes CreateProcessW argument capture in mocks and hosted Windows regression execution, but does not prove a deployed service's actual environment or secrets policy.
- This is not a role-specific environment allowlist or production service integration. RT-35 partially mitigated; production gate remains OPEN.


## RT-35 native Windows verification

- Hosted workflow 48804651525 passed 12/12 Windows jobs on SHA 81914e85edf0225e51345ec2feffc1039d6f92fff38755f7df9c03a100751aa2.
- The real Job Object adapter now verifies that an explicitly permitted child variable arrives and a parent-only sentinel does not. Python 3.11–3.14, three repetitions, 478 full-suite tests per job.
- RT-35 remains partially mitigated: explicit caller values still require a role-specific allowlist, and deployed service identity/environment policy remains unproven.


## RT-40 — DISENGAGED recovery

- Owner selected a permanent dedicated master recovery password.
- Controller now exposes a separate recover_disengaged() path that can commit only DISENGAGED -> FROZEN after epoch-bound recovery evidence; normal FROZEN resume remains a second independent authorization and peer handshake.
- Focused regression tests added; workflow 48807279875 pending at last update.
- Production master credential enrollment/verifier, protected hash storage, durable rate limiting/lockout, and real Windows recovery evidence provider are NOT IMPLEMENTED.
- Evidence contract alone does not prove workers stopped, anti-rollback, identity renewal or peer authentication.
- RT-40 remains OPEN. **Operational verdict: NOT READY.**


## RT-40 latest verification

- Workflow 48808504837 passed 12/12 Windows jobs; 500 full-suite tests per job (6,000 executions), Python 3.11–3.14 x three repetitions. Compileall, smoke, IPC and Windows harness checks passed.
- Code path and adversarial test contract verified. Production master credential store, durable lockout, enrollment flow, Windows recovery coordinator and protected anti-rollback/identity proof remain OPEN.
- RT-40 remains Critical/Open. **Operational verdict: NOT READY.**


## RT-40 latest result — single-flight/audit hardening

- Workflow 48810856661 passed 12/12 Windows jobs; Python 3.11–3.14 x three repetitions; 501 full-suite tests per job (6,012 total executions). Compileall, smoke, IPC, Job Object and AppContainer checks passed.
- Single-flight recovery, successful-auth audit event and fresh evidence snapshot are implemented and tested.
- Protected master credential store, durable lockout, enrollment UI/CLI, actual Windows recovery coordinator and protected anti-rollback/identity proofs remain OPEN. RT-40 remains Critical/Open. **Operational verdict: NOT READY.**

## 16. Named-pipe connect wait-failure cleanup

- Second-pass static review found that an unexpected wait result could release a pending `ConnectNamedPipe()` OVERLAPPED/event before kernel completion.
- Cancellation and completion drain are now performed before event release; a mocked regression test asserts the cleanup order.
- Workflow [48842795540](https://github.com/thupra0/JARVIS/actions/runs/48842795540) passed 12/12 Windows jobs (Python 3.11–3.14 x three repetitions); all 502 full-suite tests passed in every job (6,024 executions), plus all focused stages and native Job Object/AppContainer probes.
- RT-38 remains OPEN because completion drain is still unbounded. Hosted CI is not owner-laptop or deployed-service validation. Production readiness remains **NOT READY**.

## 17. Named-pipe read/write wait-failure teardown

- Unexpected wait failures in overlapped read/write now cancel and drain the operation, then disconnect the pipe so an ambiguous or partial message cannot be reused.
- Mocked regression tests verify cancel -> drain -> disconnect -> event close ordering.
- Workflow [48843311691](https://github.com/thupra0/JARVIS/actions/runs/48843311691) passed 12/12 hosted Windows jobs (Python 3.11–3.14 x three repetitions); all 504 full-suite tests passed in every job (6,048 executions), plus focused stages, real Job Object adapter, supervisor failure-path tests and AppContainer probe.
- RT-38 remains OPEN because cancellation completion can still wait without a hard upper bound. Hosted CI is not owner-laptop or deployed-service validation. Production readiness remains **NOT READY**.

## 18. Impersonation revert failure fail-stop

- Both named-pipe peer inspection paths now terminate the host process immediately if RevertToSelf() fails, rather than raising a catchable ordinary exception on a thread that may still carry the client's token.
- Two mocked regression tests cover client and service token inspection and assert the process-exit status.
- Hosted workflow [48846839061](https://github.com/thupra0/JARVIS/actions/runs/48846839061) passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each; the native subprocess test verified the process exit status.
- Native process-exit validation is hosted-CI verified. Real service-host restart/FROZEN behavior and production IPC/role-isolation integration remain OPEN. Operational readiness remains **NOT READY**.

## RT-37 native process-exit verification correction

- Mocked fail-stop tests passed in workflow 48846100907.
- The first native Windows subprocess test failed in workflow [48846591197](https://github.com/thupra0/JARVIS/actions/runs/48846591197): os._exit() received unsigned 0xC0000001 and the child exited with status 1. Corrected to signed -1073741823 (same 32-bit NTSTATUS bit pattern).
- Corrected code/test verification: workflow [48846839061](https://github.com/thupra0/JARVIS/actions/runs/48846839061) passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each. The native subprocess test verified the process exit code.
- RT-37 code-level fail-stop is verified. Production service-host restart into FROZEN and no-further-request handling remain OPEN.

## RT-38 bounded pipe-cancellation completion implementation

- Named-pipe connect/read/write cancellation now uses GetOverlappedResultEx with a 5,000 ms completion deadline instead of unbounded GetOverlappedResult(bWait=True).
- If completion is still pending at the deadline, the hosting process fail-stops rather than freeing kernel-owned OVERLAPPED/event/buffer state.
- Added mocked WAIT_TIMEOUT fault injection and updated cancellation-race tests. Workflow [48847522379](https://github.com/thupra0/JARVIS/actions/runs/48847522379) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions; each job passed 509 full-suite tests and 37 Windows identity/pipe tests.
- Windows 8+ API support includes Windows 11; timeout excludes low-power time. Native stuck-driver testing and service-host restart/FROZEN integration remain OPEN. RT-38 bounded-completion implementation is hosted-CI verified. Native stuck-driver fault injection and service-host restart/FROZEN integration remain OPEN.

## RT-42 additional protocol-channel teardown

- Short writes and empty messages now disconnect the pipe rather than leaving a potentially desynchronized message channel reusable.
- Oversized reads disconnect on both immediate ERROR_MORE_DATA and cancellation-completion ERROR_MORE_DATA.
- Short-write and empty-message tests passed in workflow [48847690276](https://github.com/thupra0/JARVIS/actions/runs/48847690276): 12/12 hosted Windows jobs, 511 full-suite and 39 focused pipe tests per job.
- Workflow [48847996724](https://github.com/thupra0/JARVIS/actions/runs/48847996724) passed 12/12 hosted Windows jobs with 513 full-suite tests and 41 focused Windows identity/pipe tests per job; immediate and cancellation-time oversized-message tests passed. Production IPC integration and local Windows 11 validation remain OPEN.

## 19. Disconnect failed peer authentication sessions

- Both fixed-HELLO verification wrappers now disconnect the pipe after OS-token inspection or role validation fails. Successful teardown preserves the original identity error; failed teardown is surfaced as a separate security error.
- Added regression tests for wrong AppContainer role and missing restricted service SID. Existing native Windows wrong-service-identity handshake test also passes.
- Workflow [48856994971](https://github.com/thupra0/JARVIS/actions/runs/48856994971) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions; each job passed 515 full-suite tests and 43 focused Windows identity/pipe tests.
- This does not provide mutual Guardian/server authentication, session-key establishment, request dispatch, or GuardianController integration. Service-loop integration and local Windows 11 validation remain OPEN. Operational readiness remains **NOT READY**.

## 20. Failed accept completion teardown

- If ConnectNamedPipe completes after an unexpected wait result, the server disconnects the connected peer before reporting the wait failure. An event-signaled completion error also disconnects the endpoint.
- Regression tests cover WAIT_FAILED with a successful cancellation-race completion, CancelIoEx ERROR_NOT_FOUND with a successful completion, and event-signaled completion error.
- Hosted workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 Windows jobs; each job passed 522 full-suite tests and 49 focused Windows identity/pipe tests.
- Production service-loop integration and local Windows 11 owner-laptop validation remain OPEN.

## 21. Read/write failure teardown

- Immediate non-pending read/write failures, cancelled read/write timeouts, and completion errors now disconnect the pipe. Ambiguous or partial protocol messages cannot be followed by reuse of the same session.
- Successful writes require exact byte count; empty and oversized reads are rejected with disconnect.
- New tests cover immediate read failure, immediate write failure, cancelled read timeout and cancelled write timeout. Existing tests cover short writes, oversized messages, empty messages and wait-failure paths.
- Workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 hosted Windows jobs, 522 full-suite tests and 49 focused Windows identity/pipe tests per job.
- Native driver-level delayed cancellation, local Windows 11 validation and service-loop integration remain OPEN.

## 22. Recovery KDF process-wide concurrency limit

- ScryptMasterRecoveryVerifier now serializes memory-hard password derivation with a process-wide nonblocking lock. Concurrent requests are denied before they reserve a durable attempt or read the credential store.
- Tests use two verifier instances in one process and verify the lock releases after credential-store failure. Cross-process lockout still requires a durable atomic attempt guard.
- Workflow [48857935682](https://github.com/thupra0/JARVIS/actions/runs/48857935682) passed 12/12 Windows jobs with 517 full-suite tests per job; comprehensive workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 with 522 full-suite tests and 49 focused Windows identity/pipe tests per job.
- Protected Windows credential storage, enrollment, durable cross-process lockout, audit provider, and local Windows 11 validation remain OPEN. Operational readiness remains **NOT READY**.

## 23. Core task-graph hostile-object validation

- Core task-graph validation now requires exact TaskGraph/TaskNode/TaskGraphLimits types, exact strings, and immutable built-in operation registry snapshots (tuple/frozenset). It rejects hostile subclasses, custom iterators and mutable registry containers before invoking caller-defined behavior.
- Purpose text rejects Unicode control, format/bidi and surrogate characters.
- Regression tests cover hostile dataclass attribute access, custom iterator execution, string subclasses, mutable registry containers and Unicode spoofing characters.
- Workflow [48859339991](https://github.com/thupra0/JARVIS/actions/runs/48859339991) passed 12/12 hosted Windows jobs; each job passed 526 full-suite tests and 49 focused Windows identity/pipe tests.
- This is planner-input hardening only. Guardian must independently validate and authorize all operations. Production Guardian/Executor IPC, action authority and owner-laptop validation remain OPEN. Operational readiness remains **NOT READY**.

## 24. Executor protocol owned snapshot and early frame-size budget

- Protocol encoding now deep-snapshots exact built-in JSON containers and primitive values before validation/serialization; it rechecks the envelope on the owned snapshot and rejects concurrent dict mutation.
- Compact JSON UTF-8 size is accounted during snapshot, including escaping, keys and punctuation. Payloads exceeding 65,536 bytes are rejected before full JSON serialization.
- Regression tests cover snapshot independence, exact size accounting for escaped/control/Unicode strings, and rejection before json.dumps. Seeded fuzz tests remain green.
- Workflow [48860578274](https://github.com/thupra0/JARVIS/actions/runs/48860578274) passed 12/12 hosted Windows jobs; each job passed 529 full-suite tests and 49 focused Windows identity/pipe tests.
- This codec is still not an authentication, Guardian authorization or OS isolation boundary. Production authenticated IPC and Guardian/Executor service integration remain OPEN. Operational readiness remains **NOT READY**.


## 8. Owner decision and implementation reconciliation — 2026-12-12

The 2026-12-11 status snapshots in earlier sections are historical. The current owner decision is:

- **Guardian:** approved to run as `NT SERVICE\\JARVISGuardian` with `SERVICE_SID_TYPE_RESTRICTED`. One-time administrator approval is permitted for installation and initial configuration; normal runtime must remain restricted and non-elevated.
- **Recovery:** a Guardian crash or machine restart must return to `FROZEN`. Automation remains disabled until the owner explicitly authorizes recovery.
- **Maintenance:** updates and uninstall require owner-authorized maintenance through a separate, narrowly scoped elevated process with an audit trail. Uninstall requires explicit owner approval.
- **Core/Executor:** no OS identity mechanism or three-service topology is owner-approved. AppContainer, separate service identities and broker variants remain design candidates.

### Current code boundary

- The service-SID configuration and service-control DACL mutation helpers accept only `JARVISGuardian`; attempts to modify `JARVISCore` or `JARVISExecutor` are rejected before any Windows API call.
- Guardian SID configuration requests `SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG`; the regression test asserts the exact requested access mask without changing a service.
- The service-object DACL mutation helper is deliberately disabled with `MAINTENANCE_PRINCIPAL_NOT_CONFIGURED`; the previous SYSTEM/Administrators DACL granted broad local-administrator service-object access and did not satisfy the owner's narrower maintenance-process boundary. No service DACL is changed until a narrow maintenance principal is selected and provisioned.
- No JARVIS service is installed or modified. Service/process DACL enforcement, same-user access-denial tests, actual service-token inspection, production IPC integration and local Windows 11 validation remain open.

**Latest hosted verification:** workflow [48941770474](https://github.com/thupra0/JARVIS/actions/runs/48941770474) passed 12/12 Windows jobs on commit `a1d0cc9df341d63fcd1c21809d8d3eb23f3dee92c1f91c4c0caf04ddcde831ec` (Python 3.11–3.14, three repetitions each). This is hosted CI evidence, not local laptop or installed-service security proof.

**Operational verdict remains NOT READY** for desktop automation, process launch or ERP access.


### 9. Client-side Guardian pipe-server identity primitive — 2026-12-12

A client can now use `open_verified_guardian_named_pipe_client()` to open the named pipe and return the handle only after querying the server PID directly from that pipe handle, opening the process with `PROCESS_QUERY_LIMITED_INFORMATION`, opening its token with `TOKEN_QUERY`, and verifying the expected Guardian virtual service SID as TokenUser, enabled TokenGroups and TokenRestrictedSids. The helper closes the client handle on any verification failure. The PID is diagnostic only; authorization uses the token identity. Platform-independent mocked tests cover the expected identity, wrong service identity and invalid handles; a native Windows test creates a real local pipe and confirms the server PID/token are obtained from the connected client handle.

**Still open:** this primitive is not wired into a production Core/client connection lifecycle; actual Guardian service token and process DACL access must be verified on Windows. It does not provide cryptographic server authentication, session-key provisioning, authenticated message dispatch, or same-user process-object isolation. Operational verdict remains **NOT READY**.


### 10. Bound token metadata and role-SID configuration inputs — 2026-12-12

- Service identity expectations now reject SID strings longer than 184 characters.
- AppContainer peer expectations require the AppContainer SID authority prefix `S-1-15-2-`, rather than accepting any syntactically valid Windows SID as a package SID.
- Token-information allocations are capped at 1 MiB before allocating Python buffers, and token SID strings are checked for bounded length and SID syntax after conversion.
- Regression tests cover oversized service SID, wrong AppContainer SID authority and oversized OS-reported token metadata. These checks harden parsing/configuration inputs; they do not replace OS token verification or production provisioning.


### 11. Verify Guardian service account and own-process type before SID mutation — 2026-12-12

The Guardian service SID configuration helper now reads `QUERY_SERVICE_CONFIGW` and refuses to set `SERVICE_SID_TYPE_RESTRICTED` unless the service is `SERVICE_WIN32_OWN_PROCESS` and its configured start account is `NT SERVICE\\JARVISGuardian`. This avoids accidentally applying restricted-token semantics to unrelated services in a shared process. Platform-independent tests cover shared-process, interactive, wrong-account and malformed values; a native Windows test reads the real EventLog service configuration to exercise the QUERY_SERVICE_CONFIGW buffer and pointer layout. It still does not install the service or prove the live token after SCM launch.


### Validation note — 2026-12-12

The strict NT SERVICE/AppContainer pipe-principal SDDL change passed the hosted Windows matrix (12/12 jobs across Python 3.11–3.14, three runs each). Native test-only pipes use the test process default DACL solely to exercise pipe-handle and handshake identity paths; production pipe creation still uses the strict protected SDDL builder. This remains prototype-level and does not establish trusted role provisioning or production IPC integration.
