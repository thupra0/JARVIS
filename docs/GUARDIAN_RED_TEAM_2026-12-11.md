# JARVIS Guardian red-team review — 2026-12-11

## Executive verdict

**Guardian is a substantially tested reference safety core, not a production enforcement boundary.**

The review covered the Guardian package, its SQLite repository and backup adapter, the Windows Job Object supervisor, the Executor-to-Guardian in-process lifecycle bridge, the related tests and the security contracts. The review found and fixed several concrete recovery and lifecycle defects. It also confirmed that several production-critical security boundaries are still only contracts or design drafts.

No real-world files, credentials, browser profiles, public services or third-party systems were attacked. Adversarial tests use synthetic requests, temporary SQLite databases, mocked Win32 failure cases and disposable child processes.

## Review scope

- guardian/state.py, transitions.py, contracts.py
- guardian/controller.py, capabilities.py, runtime.py
- guardian/action_canonical.py, action_policy.py, unavailable.py
- guardian/sqlite_repository.py, sqlite_backup.py
- guardian/windows_job.py
- executor/guardian_lifecycle.py and the Executor dispatcher boundary
- Guardian controller, capability, contract, persistence, recovery, supervisor and reference-flow tests
- IPC, storage, process-supervision and input-boundary design documents

## Fixed findings

### RT-01 — Cross-epoch request-ID collision could hide an unresolved action
**Severity: High. Status: Fixed and regression-tested.**

The SQLite recovery scan originally keyed unresolved starts only by request ID. Request IDs can be reused after a Guardian restart because the state epoch changes. A later-epoch completion could therefore erase an earlier-epoch unresolved start with the same request ID.

The recovery scan now keys lifecycle events by (epoch, request_id) and returns epoch-qualified recovery identifiers. Regression coverage proves that a later completion cannot clear the earlier unresolved action.

### RT-02 — Persisted unresolved actions were not enforced by controller recovery
**Severity: Critical for recovery safety. Status: Fixed fail-closed; manual reconciliation remains unimplemented.**

The SQLite repository could identify unresolved actions, but Guardian startup did not consume that information. A fresh in-memory runtime registry could therefore appear empty after restart even when the audit log recorded an action start without a terminal record.

The repository contract now requires unresolved_action_ids(). Guardian loads and validates the durable recovery history, exposes recovery_pending_action_ids, refuses RESUME while unresolved actions remain, and refuses to report DISENGAGED while a persisted unresolved action remains. A missing or malformed recovery-history interface makes startup unavailable.

This is deliberately conservative. There is no automatic way to clear an unknown side-effect outcome. A reviewed external reconciliation procedure and owner-approved recovery UX are still required.

### RT-03 — Lifecycle proposal substitution at STARTED/finalize
**Severity: High. Status: Fixed and regression-tested.**

The in-process lifecycle bridge originally checked the proposal against the authorized request during authorization, but did not re-check that the same validated proposal reached the start and terminal callbacks.

The bridge now binds the exact validated proposal used at authorization and rejects a different proposal at start or finalize. A regression test proves that a substituted proposal cannot start or complete the original reservation.

### RT-04 — Missing reservation could leave a false unresolved start record
**Severity: Medium. Status: Fixed and regression-tested.**

The controller durably recorded ACTION_START_REQUESTED before asking the runtime registry to cross the start boundary. If the registry definitively returned NOT_FOUND, the audit could remain unresolved even though no reservation existed and no side effect could have started.

The controller now writes a matching ACTION_ABORTED terminal event for this exact NOT_FOUND case. It does not do so for uncertain exceptions or other failure decisions.

### RT-05 — Shutdown evidence allowed two identities for one PID
**Severity: Medium. Status: Fixed and regression-tested.**

A malformed evidence set could contain two different creation-time/image identities for the same PID and still satisfy set equality. Shutdown evidence now rejects duplicate PIDs within each process-identity set.

### RT-07 — RESUME could proceed while a consumed capability remained RESERVED
**Severity: High. Status: Fixed and regression-tested.**

RESUME checked persisted unresolved action starts but did not check the live action registry. A consumed capability can create a RESERVED action before the Executor crosses STARTED. FREEZE closes the gate, but if the dispatch thread has not yet aborted the reservation, RESUME could reopen the gate while that stale reservation still existed. The old epoch prevents that reservation from starting after resume, but reopening before reconciliation was unnecessary and unsafe to treat as a clean handoff.

RESUME now requires the Guardian-owned action registry to return a valid empty in-flight set before human authentication and the RUNNING transition. Registry failure or any remaining reservation keeps the gate closed. A regression test verifies that RESUME is blocked until the RESERVED action is aborted.

### RT-08 — Disabled action adapter referenced missing lifecycle decision imports
**Severity: Medium. Status: Fixed and regression-tested.**

The disabled ActionRuntimeRegistry adapter referenced ActionStartDecision and ActionAbortDecision without importing them. Its methods could raise NameError instead of returning the typed fail-closed decisions expected by the contract. The imports are corrected and a direct adapter test now verifies both return values.

### RT-06 — Epoch/revision exhaustion could leave an invalid snapshot
**Severity: Medium. Status: Fixed and regression-tested.**

Counter exhaustion during persistence-record construction could raise before the normal storage-failure handler and leave an out-of-range in-memory epoch. Record/event construction now fails closed, marks storage unavailable and clamps the in-memory epoch to the supported signed-64-bit range so snapshots remain valid.

### RT-19 — Terminal action audit records could not close a start from an earlier Guardian epoch
**Severity: High recovery-integrity/liveness concern. Status: Fixed with schema migration and regression coverage.**

A STARTED action is recorded in its original RUNNING epoch. If FREEZE or DISENGAGE advances Guardian's state epoch before the action terminates, the terminal audit event must describe the new committed Guardian state epoch. The SQLite recovery scan previously correlated terminal events only by their event epoch, so a truthful completion after FREEZE could leave the old start permanently unresolved after restart.

The AuditEvent action_epoch field now carries the original action epoch separately from the committed state epoch. SQLite schema version 2 persists it, and the recovery scan correlates lifecycle records using (action_epoch, request_id). A v1-to-v2 migration adds the nullable column. Legacy v1 rows without enough information remain unresolved rather than being guessed complete. Tests cover cross-epoch completion, migration, and fail-closed handling of ambiguous legacy history. Hosted Windows CI passed the updated suite.

### RT-20 — Public action-gate query had a FREEZE latch observation race
**Severity: Medium. Status: Fixed and regression-tested.**

The lock-free fast path could observe the emergency latch as clear, then FREEZE could set it before the property acquired the controller lock. The property previously returned the remaining state flags without checking the latch again. It now uses the serialized action-gate predicate under the lock, which rechecks the latch. A deterministic regression test forces the latch to change between the two checks.

This fixes the observable property race; it does not make freeze() return bounded while repository I/O holds the controller lock, and it does not provide cross-process FREEZE delivery.

### RT-21 — SQLite backup validation ignored parent-directory reparse points
**Severity: Medium. Status: Partially fixed; replacement race remains open.**

Backup/restore path validation previously rejected a symlink at the leaf but did not inspect existing parent components. It now walks parent components with lstat and rejects symlinks or Windows reparse points, and checks an existing destination leaf for the same condition. Regression tests simulate both parent and leaf reparse points. The leaf check uses lstat unconditionally so dangling symlink/junction entries are not skipped merely because exists() follows the target and reports it absent.

This remains a path-based preflight. It does not pin source/destination file identity through open handles or eliminate replacement races between validation and use.
### RT-22 — Capability reservation and final STARTED boundary could race the lock-independent FREEZE signal
**Severity: High action-gate race. Status: Fixed and regression-tested.**

The emergency latch is set before FREEZE waits for the controller lock. Capability reservation used a controller snapshot but did not serialize its final in-memory reservation against that lock-independent signal. Likewise, the final RESERVED-to-STARTED registry call could proceed after the emergency latch was raised if it had passed an earlier gate check.

Guardian now acquires the short emergency-signal lock inside run_if_current while holding the controller lock, checks the latch, and only then performs the capability-ledger callback. The final action-registry STARTED transition uses the same signal lock and rechecks the latch. FREEZE holds that signal lock only while raising the latch and releases it before acquiring the controller lock, avoiding a lock-order cycle. Deterministic tests verify that a FREEZE winning the signal lock prevents both capability reservation and STARTED transition.

This orders the in-process capability/start boundaries against the local FREEZE signal. It does not provide cross-process IPC, hard cancellation of already-started work, or bounded FREEZE return/peer notification.
## Open production blockers

### RT-09 — No authenticated Windows IPC or OS-enforced Core/Executor role identity
**Severity: Critical for operational use. Status: Not implemented.**

AuthenticatedExecutorConnection is a typed assertion, not proof of process identity. Any code able to instantiate or call the in-process objects can construct such a value. No Windows named-pipe/socket server, endpoint ACL, mutual authentication, peer-token validation, role separation, trusted key bootstrap or IPC replay boundary is connected to Guardian.

**Consequence:** the reference controller must not be exposed as a production authorization endpoint. Same-user process impersonation is not solved.

### RT-10 — Shutdown evidence and human authorization have no production providers
**Severity: Critical for operational use. Status: Not implemented.**

The controller accepts injected authorization, coordination and evidence providers. The data contracts validate shape, but they cannot prove that a human authenticated, a process terminated, a descendant exited, or a resource was released. The tests use fakes.

**Consequence:** no production DISENGAGED claim is justified until trusted Windows-backed providers are implemented and independently reviewed.

### RT-11 — Emergency FREEZE completion can wait behind the controller lock and persistence I/O
**Severity: High availability/safety concern. Status: Partially mitigated; end-to-end bounded completion remains open.**

Several controller operations still perform synchronous repository commits while holding the main state lock, and the `freeze()` call itself can wait to acquire that lock. A slow SQLite operation can therefore delay return from FREEZE and peer notification.

A lock-independent emergency latch is now set before FREEZE attempts the controller lock. The public `action_gate_open` property checks that latch before acquiring the lock, and the serialized action-gate predicate checks it again. Thus the local observable gate closes immediately while a lock holder is blocked in persistence; action-start/consume paths deny once they reach their serialized check. A monotonic freeze-generation counter also invalidates a pending human RESUME approval if a new FREEZE arrives during authentication. Regression tests cover lock contention, completed FREEZE/RESUME and FREEZE racing pending RESUME. Capability reservation through run_if_current and the final RESERVED-to-STARTED registry transition now take the short emergency-signal lock while holding the controller lock. FREEZE holds the signal lock only to set the latch, then releases it before waiting for the controller lock. This orders capability reservation/start against the emergency signal without making FREEZE wait behind repository I/O. Deterministic tests cover both interleavings.

This does **not** provide bounded return time for `freeze()`, OS-level termination of in-flight work, or authenticated cross-process notification. Those remain open.

### RT-12 — SQLite state/audit storage is not tamper-evident or anti-rollback
**Severity: High. Status: Open.**

The adapter has transactional consistency, schema/application identifiers and corruption checks. It does not authenticate database contents, prevent a same-user attacker from rewriting valid rows, detect restoration of an older valid database, establish restrictive Windows ACLs, or protect keys with DPAPI/another approved mechanism. The application ID is an identifier, not a cryptographic trust anchor.

### RT-13 — Backup is not complete disaster recovery
**Severity: High. Status: Partially implemented.**

The new helper performs SQLite online backup, full integrity/schema/application checks and same-directory atomic replacement. Tests cover restore round-trips, corruption, unresolved actions, reserved URI characters and concurrent writers.

Backup and restore path validation now rejects existing symbolic-link/reparse-point components in parent directories and an existing destination leaf, in addition to the earlier leaf-symlink check. This is a path-based preflight and does not pin file identity or remove replacement races.

It does not provide encryption, authenticity, anti-rollback, off-device/offline storage, retention, scheduled backups, directory-entry durability guarantees after power loss, or a tested recovery-time/recovery-point objective. A copy on the same laptop does not protect against disk loss, theft or ransomware.

### RT-14 — Windows process launch remains path-race-prone and is not a sandbox
**Severity: High. Status: Open.**

The standalone supervisor rejects UNC/device-prefix paths, uses an absolute executable, creates the process suspended, assigns it to a Job Object and only then resumes it. However, path-based validation still has reparse-point/TOCTOU exposure; it does not use a handle-bound executable identity through creation. The child environment is inherited unchanged. There is no restricted token/AppContainer, explicit mitigation policy, DLL search hardening, executable allowlist/signature verification, or per-process/job memory and CPU limit.

The adapter is not wired into GuardianController and does not provide a complete independently verified descendant/resource inventory.

### RT-15 — Audit growth and request-rate controls are incomplete
**Severity: Medium. Status: Open.**

The audit table is append-only and has no retention/archive/size policy. Some rejected capability and lifecycle attempts are persisted synchronously. There is no Guardian-side per-client authenticated rate limit because the IPC edge does not yet exist. A future endpoint must bound request rates and audit growth without silently deleting security evidence.

### RT-16 — In-process timeout/cancellation is cooperative, not hard termination
**Severity: High for side-effecting operations. Status: Open.**

The Executor dispatcher and Guardian lifecycle bridge run in-process with trusted test handlers. Cancellation and timeout do not provide a hard OS termination boundary. A handler or external side effect may continue after a cooperative deadline unless a real isolated worker and operation-specific cancellation/verification contract exists.

### RT-17 — Interrupted DISENGAGING recovery is intentionally blocked
**Severity: High operational limitation. Status: Open by design.**

A restarted controller remains blocked when persisted state is DISENGAGING. It cannot safely reconstruct process handles or prove what stopped. No recovery verifier or manual reconciliation flow exists yet. It must not be changed to auto-finalize.

### RT-18 — Windows path and storage edge cases need target-machine validation
**Severity: Medium/High. Status: Partially mitigated; handle-based validation remains open.**

A platform-independent lexical policy is applied to executable and working-directory inputs before the supervisor resolves them. It rejects UNC/device namespaces, alternate data streams, relative/drive-relative paths, traversal components, Win32-invalid characters, reserved DOS device names, control characters and trailing dot/space aliases. A second preflight walks every path component with `lstat` and rejects existing Windows reparse points. Eleven focused tests cover these rules and simulated reparse-point cases.

The preflight is still path-based and is not handle-bound. Hard links, path replacement races between preflight and CreateProcess, file ACLs, open-handle restore failures and power-loss durability have not been tested on the owner's Windows 11 laptop.

## Verification evidence

The CI workflow runs four stages on Windows for Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version (12 jobs total).

1. Focused SQLite backup/recovery tests.
2. Focused Guardian integration smoke suite.
3. Full JARVIS unittest suite.
4. Real disposable Windows Job Object supervisor adapter harness.

Hosted Windows workflow run 48755650227 completed successfully: all 9/9 jobs passed. Each job reported 8 focused recovery tests, 115 Guardian smoke tests, 412 full-suite tests, and a passing real Windows Job Object supervisor harness. Across the nine jobs this is 72 focused recovery test executions, 1,035 smoke-test executions and 3,708 full-suite test executions. The supervisor harness also passed once in each job.

Hosted Windows CI is not execution on the owner's Windows 11 laptop. The real process harness ran on hosted Windows runners; local Windows 11 verification remains required.

## Operational verdict

**NOT READY FOR REAL DESKTOP AUTOMATION, PROCESS LAUNCH, OR ERP ACCESS.**

The reference Guardian has meaningful policy, capability, lifecycle, persistence and recovery regression coverage. Its default assembly remains disabled. The open IPC, identity, evidence-provider, lock-priority, storage-integrity, worker-isolation and recovery gates are not optional polish; they are the actual security boundary.

Keep the production action gate disabled until these blockers are implemented, tested on the target Windows machine, independently reviewed and approved by the owner.

## Java test applicability

The repository tree at the reviewed revision contains no Java source files, Java build descriptor (`pom.xml`, `build.gradle`, or `settings.gradle`), or Java test suite. JARVIS Guardian is implemented in Python. A Java matrix would test an unrelated empty project and would create false confidence, so no Java job is configured. If Java code is introduced, add a Java build and test matrix alongside its first implementation.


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


## Emergency gate remediation — 2026-12-11

- Added a lock-independent emergency FREEZE latch to `guardian/controller.py`. The public action-gate query returns closed before attempting the controller lock when the latch is set; the serialized action-gate predicate independently checks the latch.
- Added a freeze-generation counter protected by a dedicated short-held lock. RESUME captures the generation and rejects approval if FREEZE is requested while human authentication is outstanding. The signal lock is never held while waiting for the controller lock or repository I/O.
- Added regression tests for lock contention, explicit resume after a completed freeze, and FREEZE superseding pending RESUME authentication.
- Hosted Windows workflow [48765443597](https://github.com/thupra0/JARVIS/actions/runs/48765443597) passed **12/12 jobs** across Python 3.11, 3.12, 3.13 and 3.14 (three repetitions each): 8 backup/recovery tests, 118 Guardian smoke tests, 415 full-suite tests, the real Windows Job Object adapter and 6 supervisor failure-path tests per job.
- Aggregate: 96 backup/recovery executions, 1,416 smoke executions, 4,980 full-suite executions, 12 adapter passes and 72 supervisor failure-path executions.
- This is hosted Windows evidence only. The controller still serializes persistence, FREEZE return/peer notification can be delayed, and this latch is not process termination or a cross-process emergency channel. Production remains NOT READY.


## Windows path lexical hardening — 2026-12-11

- Added `guardian/windows_path_policy.py`, a platform-independent lexical validator for absolute local drive paths.
- Wired the policy into `WindowsJobSupervisor` for both executable and working-directory inputs before filesystem checks and process creation.
- Added seven tests covering accepted local paths and rejection of UNC/device namespaces, ADS, relative paths, traversal, trailing dot/space aliases, reserved DOS device names, invalid characters and control characters.
- Hosted Windows workflow [48766178683](https://github.com/thupra0/JARVIS/actions/runs/48766178683) passed 12/12 jobs across Python 3.11–3.14, three repetitions each: 8 backup/recovery tests, 118 smoke tests, 422 full-suite tests, the Windows Job Object adapter and 6 supervisor failure-path tests per job.
- Aggregate: 96 backup/recovery executions, 1,416 smoke executions, 5,064 full-suite executions, 12 adapter passes and 72 failure-path executions.
- This is lexical hardening only. Reparse-point/handle identity, path replacement races, ACLs and local Windows 11 validation remain open. The supervisor remains standalone and is not a sandbox.


## Reparse-point preflight and verification — 2026-12-11

- Added a component-by-component `os.lstat` preflight that rejects existing entries carrying `FILE_ATTRIBUTE_REPARSE_POINT` for both executable and working-directory paths.
- Added four tests for full component traversal, parent reparse-point rejection, target reparse-point rejection and missing-component fail-closed behavior. Combined Windows path-policy coverage is now 11 tests.
- Hosted Windows workflow [48766947293](https://github.com/thupra0/JARVIS/actions/runs/48766947293) passed 12/12 jobs across Python 3.11–3.14, three repetitions each: 8 backup/recovery tests, 118 smoke tests, 426 full-suite tests, the real Windows Job Object adapter and 6 supervisor failure-path tests per job.
- Aggregate: 96 backup/recovery executions, 1,416 smoke executions, 5,112 full-suite executions, 12 adapter passes and 72 failure-path executions.
- This is still a preflight, not handle-bound identity. A path can be replaced after checking; hard links, ACLs and target-laptop validation remain open.

## Final deep red-team regression run — 2026-12-11

Hosted Windows workflow [48774101355](https://github.com/thupra0/JARVIS/actions/runs/48774101355) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each. Each job passed 11 SQLite backup/recovery tests, 124 Guardian smoke tests, 435 full-suite tests, the Windows Job Object adapter harness and 6 supervisor failure-path tests.

Aggregate: **132 backup/recovery executions, 1,488 smoke executions, 5,220 full-suite executions, 12 adapter passes and 72 failure-path executions.**

The final run covers the SQLite v2 action-epoch correlation/migration, FREEZE property and reservation/start race regressions, backup parent/leaf/dangling reparse checks, and the existing Guardian/Executor/supervisor suites. This is hosted Windows verification, not local Windows 11 validation. Production blockers listed above remain open.


### RT-23 — Unicode path aliases could bypass the intended Windows lexical policy
**Severity: Medium. Status: Fixed with regression tests; OS path identity remains open.**

The Windows path validator accepted any Unicode alphabetic character as a drive letter. Some Unicode characters uppercase-map to ASCII letters, so a superficial ASCII-after-uppercase check would still accept confusables such as the Kelvin sign. The reserved DOS device-name set also omitted the documented superscript-digit aliases (COM¹/²/³ and LPT¹/²/³). Finally, bidirectional and zero-width format controls and lone surrogate code points were not rejected, allowing visually misleading path strings.

The validator now requires a literal ASCII A–Z drive letter, rejects Unicode control/format/surrogate code points, and includes superscript DOS device aliases. Regression tests cover non-ASCII drive confusables, bidi/zero-width/surrogate characters, superscript device aliases, and ordinary Unicode filenames that remain permitted.

This is still lexical validation. It does not prove filesystem object identity, eliminate reparse-point replacement races, validate ACLs/signatures, or replace handle-bound CreateProcess launch.



## Unicode path hardening: expanded cross-version verification — 2026-12-11

Hosted Windows workflow [48777859728](https://github.com/thupra0/JARVIS/actions/runs/48777859728) completed successfully: **12/12 jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version. Each job passed 11 SQLite backup/recovery tests, 124 Guardian integration smoke tests, 438 full-suite tests, the real Windows Job Object adapter harness, and 6 supervisor failure-path tests.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 11 | 132 |
| Guardian integration smoke suite | 124 | 1,488 |
| Full JARVIS unittest suite | 438 | 5,256 |
| Windows Job Object adapter | Pass | 12 passes |
| Windows supervisor failure-path harness | 6 | 72 |

The 438-test full suite includes the expanded 14-test Windows path-policy module and Unicode alias regressions. The same complete suite and smoke test ran on all four Python versions, with three repetitions each.

This was hosted Windows CI, not the owner's local Windows 11 laptop. No Java suite was run because this repository contains no Java source/build/test project. No live external systems or real user data were attacked. Guardian remains **NOT READY** for real desktop automation, process launch or ERP access.


### RT-24 — Guardian/Core authority modules lacked an explicit static side-effect boundary
**Severity: Defense-in-depth / regression-control gap. Status: Fixed with CI-enforced tests.**

The Executor package had AST regression checks against process, network and dynamic-code primitives, but equivalent checks did not explicitly cover Guardian authority/policy modules and the Core task-graph validator. This left a future accidental import/call of process or network functionality in a policy module less likely to be caught before merge.

Added `tests/test_guardian_static_boundary.py` to inspect the Guardian state, transition, contract, controller, runtime, capability, canonicalization, policy, SQLite repository/backup and disabled-assembly modules, plus `core/task_graph.py`. It rejects dangerous process/network imports and dynamic execution primitives, asserts that ctypes remains confined to the dedicated Windows supervisor module, and verifies that the default Guardian assembly remains FROZEN with its action gate closed and no queued work.

The Windows workflow now runs this check as a separately named stage and the full suite also discovers it.

**Limit:** AST checks are regression tripwires, not a sandbox, proof against obfuscated/dynamic behavior, supply-chain audit, or substitute for authenticated IPC and OS isolation.


### RT-25 — Authenticated framing had no concurrent-send/replay race regression
**Severity: Defense-in-depth / concurrency verification gap. Status: Fixed with regression tests.**

The authenticated frame session serializes send and receive sequence updates with locks, but the test suite exercised those paths sequentially. A future refactor could accidentally weaken sequence uniqueness or permit two concurrent decoders to accept the same one-use sequence without the existing suite detecting it.

Added concurrent tests with 128 parallel send attempts, verifying unique monotonically assigned sequence numbers and successful ordered decoding, plus a simultaneous two-thread replay race in which exactly one decoder succeeds and the other receives `SEQUENCE_MISMATCH`. The CI workflow runs the authenticated framing and deterministic fuzz suites as a distinct stage and again through full test discovery.

**Limit:** this tests the in-process framing primitive only. It does not implement a transport, key provisioning/rotation, Windows peer authentication, OS role identity or Guardian authorization over IPC.


## Final verification of RT-24 / RT-25 controls — 2026-12-11

Hosted Windows workflow [48779785398](https://github.com/thupra0/JARVIS/actions/runs/48779785398) completed successfully: **12/12 jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, three repetitions per version.

Per job:
- 11 SQLite backup/recovery tests.
- 124 Guardian integration smoke tests.
- 17 authenticated framing/fuzz tests.
- 3 Guardian/Core static security boundary tests.
- 443 full JARVIS unittest tests.
- Windows Job Object adapter harness passed.
- 6 Windows supervisor failure-path tests passed.

Aggregate across 12 jobs: 132 backup/recovery executions, 1,488 smoke executions, 204 authenticated framing/fuzz executions, 36 static boundary executions, 5,316 full-suite executions, 12 adapter passes and 72 supervisor failure-path executions.

The 443-test full suite includes the new concurrent send sequencing and simultaneous replay-race tests, plus Guardian/Core static-boundary regressions. No code changes were made after the tested code/workflow SHA `ac6f3ebb36fedd2ced43ca0d0a7d91f329b2095096debbc3b5121bfa2a5f788f`; subsequent commits only updated documentation.

This remains hosted Windows CI, not local Windows 11 validation. Static checks and framing tests do not supply a real Windows IPC transport, OS role identity, key provisioning, production human authentication, authenticated anti-rollback storage, or production process isolation. Operational verdict remains **NOT READY**.


### RT-26 — Same-user malicious process threat model was unresolved
**Severity: Critical architectural gate. Status: Owner decision resolved; enforcement remains open.**

On 2026-12-11 the owner explicitly approved protection against malicious software running under the same standard Windows user account. This closes the policy ambiguity but raises the implementation requirement: process separation, same-SID named-pipe ACLs, PID/path checks, protocol role strings, shared secrets known to Core, and inherited handles alone do not meet the requirement.

The architecture must demonstrate OS-enforced role identities and resource boundaries, with negative tests for unauthorized same-user process access, process inspection/injection attempts, capability theft, endpoint impersonation, stale handles and restart races. Distinct AppContainer identities or a separate restricted account/service identity with a narrowly scoped interactive broker remain candidate designs, not selected or implemented solutions.

Local administrator, kernel compromise and arbitrary code execution inside Guardian remain explicit limitations of the initial user-mode threat model. No protected automation may be enabled until the selected boundary is implemented and adversarially verified.


### RT-27 — Role separation had no selected implementation direction
**Severity: Critical architectural gate. Status: Guardian deployment model owner-approved 2026-12-12; Core/Executor identity selection and enforcement remain open.**

The prior options document listed AppContainer, a separate account/service identity, and inherited handles without a concrete build sequence. The owner-approved same-user threat model requires protection of Guardian itself as well as Core/Executor role separation. AppContainer for Core/Executor alone would not establish that the Guardian process object and service endpoint are protected from an ordinary same-user process.

**Current owner decision:** Guardian runs as a Windows service under `NT SERVICE\\JARVISGuardian` with a restricted service SID. One-time administrator approval is permitted for installation/configuration; normal runtime is restricted and non-elevated. Crash/restart recovery must start FROZEN until explicit owner authorization. Updates/uninstall require owner-authorized maintenance through a separate narrowly scoped elevated process with an audit trail; uninstall requires explicit owner approval. **Core/Executor identity is not selected:** distinct AppContainer identities, separate restricted service identities and other OS-enforced mechanisms remain candidates. A three-service topology is not approved. The interactive broker design also remains open.

**Attack cases to prove denied:** same-user OpenProcess requests for VM read/write, thread creation, handle duplication and termination; service stop/configuration; named-pipe squatting and remote connection; cross-AppContainer process/handle access; Core obtaining Executor-only capabilities; broker command/path/handle injection; stale handles, PID reuse, restart races and service replacement.

**Important:** this is a design direction, not a passing test. Do not infer denial from the API choice. Inspect actual token SIDs, restricted SID lists, integrity labels, process/service DACLs and pipe DACLs on Windows. If desktop automation cannot fit the capability boundary, keep it disabled rather than weakening the boundary.

### RT-28 — Generic write on named-pipe DACL also grants instance creation
**Severity: High. Status: Corrected in prototype; Windows access-check verification pending.**

The initial client ACE used generic read/write. Microsoft's named-pipe security documentation notes FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE because FILE_APPEND_DATA and FILE_CREATE_PIPE_INSTANCE share a value. A client with this right may create another server instance, violating the intended client-only role.

**Correction:** use only SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA (0x00100003) for the AppContainer client ACE. Keep full access limited to SYSTEM and the provisioned Guardian service SID. A unit test and static regression test forbid generic GRGW. Verify the effective DACL and access denials on Windows before production use.

### RT-29 — Named-pipe impersonation requires a message read first
**Severity: High. Status: API ordering documented and fixed in prototype; end-to-end test pending.**

ImpersonateNamedPipeClient impersonates the security context associated with the last message read from the pipe. Calling it immediately after ConnectNamedPipe without reading a client message is not a valid peer-authentication sequence.

**Correction:** read a bounded fixed HELLO message first, then inspect the impersonation token, compare the provisioned user/AppContainer SIDs and Low integrity, and only then permit any protocol request processing. Wrong/oversized HELLO messages disconnect the peer. The current helper is not yet wired to a server dispatch loop; no action processing is enabled.

### RT-30 — AppContainer SID is not an exclusive same-user role credential
**Severity: Critical. Status: Architecture direction corrected; native service proof remains open.**

The initial role-separation direction treated distinct AppContainer package SIDs as the primary Core/Executor identities. A package SID is not a secret. A malicious process under the same user may be able to create or launch a process using the same AppContainer profile and therefore present the same package SID. The earlier token check proved package identity, not exclusive ownership of that role.

**Current status:** the owner has approved the restricted virtual service identity for Guardian only. This does not approve service identities for Core or Executor, nor a three-service topology. The existing service-peer verifier can inspect an expected service SID as TokenUser, enabled TokenGroups and TokenRestrictedSids, but the actual JARVIS Guardian service has not been installed or verified. Core/Executor role identity remains an open architecture decision. Prove on Windows that a same-user standard process cannot obtain/open/duplicate protected service tokens, open process objects with sensitive rights, stop/reconfigure Guardian, or access its pipe endpoint. Guardian deployment approval is recorded in `OWNER_REVIEW.md` §F2; implementation and native access-denial tests remain required.


## RT-31 — Named-pipe primitives are not yet an authenticated production IPC boundary

**Severity: Critical. Status: Primitive implementation and hosted tests pass; production integration OPEN.**

The Windows adapter now creates a protected local-only message pipe, rejects remote clients and duplicate first instances, restricts client access to data I/O (not instance creation), applies bounded overlapped connect/read/write operations, reads a fixed HELLO before peer-token inspection, and verifies AppContainer or restricted service-token claims. A client-side server-identity primitive now obtains the server PID from the connected pipe handle and inspects the server process token with query-only rights, requiring the expected restricted service SID when the caller uses the verifier.

**Residual attack surface:** HELLO is not cryptographic authentication. The verified client opener now wires the server-token verifier into this reference connection helper, but it is not yet used by a production Core/client lifecycle and proves only the process token identity. No cryptographic server authentication or protected provisioning/rotation of session keys exists. The authenticated HMAC framing is not bound to this pipe transport, connection identity or Guardian capability consumption. There is no GuardianController request/response dispatch loop, concurrency policy, reconnect/replay recovery or full end-to-end Core–Guardian–Executor process test.

**Required:** use `open_verified_guardian_named_pipe_client()` for client-side server-token verification rather than the raw pipe opener, authenticate both endpoints cryptographically, provision keys outside Core, bind each framed message to the verified OS peer and connection/session, independently reconstruct the canonical action in Guardian, consume a one-use capability, and reject all other requests. Fuzz the integrated transport and test wrong-role, replay, disconnect, reconnect and service-restart cases. Until then, do not enable actions.

## RT-32 — Service identity helpers do not establish service isolation until applied and attacked

**Severity: Critical. Status: Configuration/query helpers implemented; JARVIS service installation and negative access tests OPEN.**

The adapter can resolve NT SERVICE SIDs, query service SID configuration, and configure `SERVICE_SID_TYPE_RESTRICTED` for the stopped `JARVISGuardian` service only. The service-SID configuration helper rejects `JARVISCore` and `JARVISExecutor` before making Windows API calls. Before changing Guardian's SID type, it now verifies the service is `SERVICE_WIN32_OWN_PROCESS` and runs as `NT SERVICE\\JARVISGuardian`; shared-process, interactive and other-account configurations fail closed. The service-object DACL mutation helper is now deliberately disabled with `MAINTENANCE_PRINCIPAL_NOT_CONFIGURED`: its previous SYSTEM/Administrators DACL granted full service-object access to the broad local Administrators group and did not implement the owner's separate narrowly scoped elevated maintenance-process boundary. No DACL is changed by the disabled helper. No JARVIS service has been installed or modified. Service-object ACLs are not process-object ACLs.

**Required:** select, provision and protect a narrow maintenance principal, then implement and review its exact service-control rights before enabling DACL mutation; install Guardian under its approved virtual service identity; verify actual TokenUser, TokenGroups, TokenRestrictedSids and privileges; set and inspect service and process DACLs; from a same-user standard process attempt sensitive OpenProcess rights, handle duplication, thread creation, termination, service stop/reconfigure and binary replacement. Core/Executor identity must be separately selected before implementing their OS identities. Capture granted/denied masks. A single unexpected sensitive access blocks acceptance. Do not infer protection from helper code or a green CI run.


## RT-33 — Service-role SID presence was mistaken for enabled group membership

**Severity: High. Status: Code corrected; hosted Windows CI passed; native service verification pending.**

The service-peer verifier previously converted every TokenGroups SID to a string and accepted the expected service SID if it was merely present. Windows access checks do not grant access from an ordinary group SID unless its `SE_GROUP_ENABLED` attribute is set; a SID marked `SE_GROUP_USE_FOR_DENY_ONLY` cannot grant access. The old implementation therefore overstated what its token inspection proved.

**Correction:** the service-token parser now includes a TokenGroups SID in its grant-capable group set only when `SE_GROUP_ENABLED (0x00000004)` is present. The TokenRestrictedSids list remains checked separately: restricting SIDs participate in the restricted token's second access check and must not be incorrectly filtered using ordinary TokenGroups semantics. Added regression tests for enabled and deny-only service group entries.

**Evidence:** [Microsoft TOKEN_GROUPS](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_groups) documents the SID attributes; [SID Attributes in an Access Token](https://learn.microsoft.com/en-us/windows/win32/SecAuthZ/sid-attributes-in-an-access-token) explains that disabled and deny-only groups do not grant access.

**Residual:** this verifies the interpretation of token data in code. It does not prove a real JARVIS service receives the expected token, that its process/service DACLs resist same-user attacks, or that the named-pipe transport is production-authenticated. All RT-31/RT-32 gates remain open.


## RT-34 — terminate_all ignored unassigned failed-launch processes

**Severity: High. Status: Code corrected; hosted Windows CI passed; native service verification pending.**

The Job Object supervisor retains a process handle in `_pending_cleanup` when launch fails and immediate termination/reaping cannot be confirmed. Such a process may not have been assigned to the Job Object. The previous `terminate_all()` terminated the Job Object and waited only for `_processes`, silently omitting `_pending_cleanup`. It could therefore return `True` while a failed-launch process remained alive outside the Job Object.

**Correction:** `terminate_all()` now explicitly requests termination for every retained pending-launch process handle and waits on both the normal managed-process set and pending-cleanup set. The retained-handle wait, not the TerminateProcess return value alone, determines whether exit is confirmed. Added a mocked Windows regression test proving timeout returns false and a later signaled handle returns true.

**Residual:** the supervisor remains standalone, and its Job Object handle/process DACLs, restricted token, executable handle identity, environment sanitization, and Guardian lifecycle integration remain open. This fix does not make it a sandbox or production enforcement boundary.


## RT-35 — Worker launch inherited the supervisor environment unchanged

**Severity: High. Status: Mitigated in the standalone reference adapter; role-specific policy and production integration remain OPEN.**

The original finding was valid: a NULL lpEnvironment would inherit the caller's full environment. The current WindowsJobSupervisor no longer does that. It builds a sorted, bounded Unicode environment block from an explicit exact dict, rejects invalid names/values, NULs, case-insensitive duplicate names and oversized/invalid UTF-16 content, passes CREATE_UNICODE_ENVIRONMENT, and sets bInheritHandles=False. environment=None produces an empty environment block rather than inheriting the parent.

**Regression evidence:** tests verify ordering and double-NUL termination, empty default, invalid/duplicate entries, size and Unicode rejection, and that CreateProcessW receives only the explicitly supplied environment.

**Residual:** the adapter still accepts a caller-selected environment without a versioned per-role allowlist, required-runtime contract or secret classification. It is standalone and not wired into Guardian/Executor. Therefore the inheritance defect is mitigated in the reference adapter, but environment policy and production integration remain open.

**Evidence:** [Microsoft CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw).

## RT-36 — Worker process and thread objects rely on the creator token's default DACL

**Severity: Critical. Status: Open; actual Windows ACL evidence required.**

`CreateProcessW` receives NULL for both `lpProcessAttributes` and `lpThreadAttributes`. Windows therefore applies default security descriptors to the new process and thread objects; Microsoft's documentation states that their ACLs derive from the creator's primary token/default security context. The supervisor neither supplies explicit object DACLs nor queries the resulting process/thread DACLs. Under the approved same-user malware threat model, it is not acceptable to assume these defaults deny sensitive same-user access.

**Required:** decide which service identity owns process creation; inspect the actual creator token's default DACL; capture the created process and thread DACLs; explicitly apply least-privilege security descriptors if the defaults do not prove the boundary; and run same-user negative tests for PROCESS_VM_READ/WRITE, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_TERMINATE, thread context/control and DACL modification. A process handle returned to the creator remains usable by the creator; object ACL tests must be run from a separate standard-user attacker process.

**Evidence:** [Microsoft CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) documents the default process/thread security descriptor behavior when attributes are NULL.

**Architecture constraint:** the supervisor cannot safely choose the owner/ACL model in isolation. Guardian, Core and Executor have different roles and must not be collapsed into one same-user process merely to make process creation easy. Keep the supervisor disconnected from production action paths until this boundary is selected and verified.


## Verification update — RT-33 / RT-34

Hosted Windows workflow [48799260645](https://github.com/thupra0/JARVIS/actions/runs/48799260645) passed 12/12 jobs across Python 3.11–3.14 (three repetitions each). The 474-test full suite, 29 Windows identity/pipe tests, six supervisor failure-path tests, real Job Object adapter harness, AppContainer identity probe and repository-wide compileall all passed. This verifies the code-level regressions, not installed service identity or same-user OS access denial. RT-35 and RT-36 remain open. Operational verdict remains **NOT READY**.


## RT-37 — RevertToSelf failure must terminate the hosting process

**Severity: Critical. Status: Code-level fail-stop and native subprocess exit verified in hosted Windows CI; production service restart validation remains OPEN.**

Both named-pipe token inspection functions now call os._exit(0xC0000001) if RevertToSelf() fails. This bypasses ordinary Python exception handling and prevents the request loop or thread pool from continuing under the client's impersonation token. The token handle is closed before the revert attempt.

**Regression evidence:** mocked tests cover both client and service identity inspection and assert that the process-termination primitive is called with STATUS_UNSUCCESSFUL. A native Windows subprocess test verifies the actual process exit status. Its first run exposed that os._exit() requires a signed C-int representation; the implementation now uses -1073741823, the signed form of NTSTATUS 0xC0000001. Corrected verification: workflow [48846839061](https://github.com/thupra0/JARVIS/actions/runs/48846839061) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each.

**Residual:** the mocked control-flow tests do not prove a deployed service host's SCM recovery behavior. The service must restart into FROZEN, and no request may be handled after the failure. RT-31/RT-32 production IPC integration and OS identity isolation remain open.

**Evidence:** [Microsoft RevertToSelf](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself) explicitly requires process shutdown on failure.

## RT-38 — Pipe I/O timeout did not bound cancellation completion

**Severity: High availability / shutdown-reliability risk. Status: Bounded completion and fail-stop passed hosted Windows CI; native stuck-driver fault injection and production service integration remain OPEN.**

The previous pipe read/write/connect helpers waited for an event up to the caller timeout, requested cancellation with CancelIoEx, then called GetOverlappedResult(..., bWait=True). That final call could wait indefinitely. Microsoft documents that CancelIoEx only marks an operation for cancellation and does not wait for completion.

**Fix:** all six cancellation paths now use GetOverlappedResultEx with a 5,000 ms completion deadline. If the operation still has not completed at that deadline, the process fail-stops instead of releasing the OVERLAPPED structure, event or buffer while the kernel may still reference them. Completed operations preserve the existing cancellation-race and protocol-error handling. GetOverlappedResultEx is supported on Windows 8 / Server 2012 and later, including the target Windows 11 environment.

**Regression:** existing connect/read/write cancellation-race tests now exercise GetOverlappedResultEx. A fault-injection test forces the bounded drain to return WAIT_TIMEOUT and verifies fail-stop. Workflow [48847522379](https://github.com/thupra0/JARVIS/actions/runs/48847522379) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 509 full-suite tests and 37 focused Windows identity/pipe tests, including the bounded-drain timeout and native fail-stop subprocess tests. Native driver-level delayed cancellation remains untested.

**Residual:** the 5-second GetOverlappedResultEx interval excludes time spent in low-power states per Microsoft documentation, so it is not a strict wall-clock SLA across system sleep. The process-fatal timeout policy must be integrated with the real service host and SCM restart into FROZEN. This does not prove driver-level cancellation behavior or close the production IPC boundary.

**Evidence:** [Microsoft GetOverlappedResultEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex) documents the timeout parameter, WAIT_TIMEOUT result and Windows 8 minimum support; [Microsoft CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex) explains that cancellation is asynchronous.

## RT-39 — Restore requires an offline Guardian but does not enforce quiescence

**Severity: High. Status: Open; production restore coordinator required.**

The backup module's own contract says Guardian must be stopped before restoring over its active database. `restore_verified_backup()` validates the backup and atomically replaces the destination, but it does not prove that the Guardian service is stopped, that no process still holds the database, or that no writer can reopen it during replacement. On platforms/filesystems where replacement succeeds while a process retains an open handle, the running process can continue using the old database object while later starts read the replacement. Even where Windows sharing rules make replacement fail, the helper has no explicit, tested quiescence protocol.

**Required:** restore only through a service coordinator that stops Guardian, confirms SCM STOPPED and process exit, acquires an exclusive restore lock, validates and restores the backup, performs post-restore integrity/schema/runtime checks, advances a protected anti-rollback epoch, and starts Guardian in FROZEN recovery-required state. Reject restore if any writer or service instance is alive. Add concurrent-writer and process-restart integration tests on Windows.

**Residual:** integrity checks prove SQLite consistency and expected schema identity, not backup authenticity, freshness, encryption or rollback resistance. RT-39 is not closed by the existing atomic-replacement unit tests.


## RT-40 — DISENGAGED had no owner-approved recovery path

**Severity: Critical. Status: Recovery orchestration seam and regression tests added; production credential and evidence providers OPEN.**

The original state graph correctly prevented normal resume from DISENGAGED, but it offered no separate recovery route. This made a verified DISENGAGED runtime permanently terminal even when an owner wanted to deliberately restore the installation.

**Owner decision:** permanent dedicated master recovery password (policy A). This credential is separate from FROZEN resume authorization.

**Code change:** recover_disengaged() verifies the dedicated credential through a separate authorization port, then requires epoch-bound evidence for worker termination, launch-gate closure, action reconciliation, no unresolved actions, storage integrity, anti-rollback, capability invalidation, fresh Core and Executor identity establishment, and peer reauthentication. Only then does it atomically advance the epoch and commit DISENGAGED -> FROZEN. It never transitions directly to RUNNING. A separate normal resume still requires fresh authorization and peer handshake.

**Adversarial cases added:** denied credential; missing/incomplete evidence; unresolved durable actions; evidence-provider exception; wrong starting state; malformed/empty credential; and successful recovery asserting action gate remains closed.

**Critical residuals:**
- No production master-password enrollment or verifier exists. The protocol requires a salted hash in protected OS-backed storage, durable rate limiting/lockout, and audit of attempts without recording the password. No plaintext password or test credential is committed.
- No production recovery coordinator exists to prove the evidence fields. A caller-supplied/fake evidence object is not a security boundary.
- SQLite reference persistence is not tamper-evident or anti-rollback protected. The anti-rollback evidence provider must use a protected monotonic anchor outside the rollbackable database.
- Windows service identity, process-handle, Job Object, Core/Executor peer identity and capability invalidation proofs remain open.
- Startup from DISENGAGED remains terminal unless the explicit recovery API is invoked. No automatic recovery occurs.

**Acceptance gate:** implement and review the protected credential provider and Windows recovery coordinator; run hostile same-user tests, restart/power-loss/race tests, full Windows matrix and owner-laptop verification. Until then RT-40 remains OPEN and JARVIS remains NOT READY.


### RT-40 password KDF implementation update

A scrypt v1 hasher/verifier adapter is now present: N=32768, r=8, p=1, random 128-bit salt, 256-bit derived key, strict record parsing and constant-time comparison. The adapter requires injected protected credential storage and durable attempt throttling. It has no insecure fallback. The OS-backed store, persistent lockout implementation, enrollment flow and wiring into the configured HumanAuthorizationVerifier are still OPEN. Therefore the master-password feature is not deployable yet and RT-40 remains Critical/Open.


### RT-40 verification update

Workflow [48808504837](https://github.com/thupra0/JARVIS/actions/runs/48808504837) passed 12/12 Windows jobs (Python 3.11–3.14, three repetitions); the 500-test full suite passed in every job (6,000 full-suite executions). Compileall, Guardian smoke, IPC fuzz/concurrency/replay, pipe identity, Job Object, supervisor failure-path and AppContainer probe steps also passed. This verifies the prototype code paths and test contracts only. It does not close the production credential-storage, durable lockout, Windows service/recovery coordinator, anti-rollback or owner-laptop gates. RT-40 remains Critical/Open.


### RT-40 final code verification — single-flight and authorization audit

- Recovery attempts are now single-flight per controller instance; concurrent attempts are rejected before a second credential verification begins.
- A successful master credential check is durably audited before the coordinator runs. The recovery evidence snapshot is refreshed after the audit revision is committed; audit failure fails closed.
- Workflow [48810856661](https://github.com/thupra0/JARVIS/actions/runs/48810856661) passed 12/12 Windows jobs, Python 3.11–3.14 x three repetitions, with 501 full-suite tests per job (6,012 executions total). All additional compile, smoke, IPC and Windows harness checks passed.
- This closes only the tested prototype regressions. Protected OS credential storage, persistent throttling, enrollment, production recovery evidence providers, anti-rollback and service isolation remain unimplemented. RT-40 remains Critical/Open.

## RT-41 — Connect wait failure released pending OVERLAPPED state

**Severity: High. Status: Narrow cleanup fix and regression test verified in hosted Windows CI; residual RT-38 remains OPEN.**

Static review found a distinct cleanup defect in `connect_guardian_named_pipe()`: when `WaitForSingleObject()` returned an unexpected result (for example `WAIT_FAILED`), the function raised immediately. Its `finally` block then closed the event and allowed the stack-owned `OVERLAPPED` structure to be released even though `ConnectNamedPipe()` could still be pending. The kernel may still reference that operation state. This was a lifetime/cleanup defect, not merely a timeout-quality issue.

**Fix:** the unexpected-wait-result branch now calls `CancelIoEx()` and drains the specific operation with `GetOverlappedResult(..., TRUE)` before it raises and releases the event/OVERLAPPED storage. Unexpected cancellation errors are surfaced rather than silently ignored.

**Regression:** a platform-independent mocked API test forces `WAIT_FAILED` and asserts the exact order: event creation, connect pending, wait failure, cancellation request, completion drain, event close.

**Verification:** workflow [48842795540](https://github.com/thupra0/JARVIS/actions/runs/48842795540) passed 12/12 Windows jobs, Python 3.11–3.14 x three repetitions. All 502 full-suite tests passed in each job (6,024 full-suite executions), along with compileall, focused recovery/smoke/IPC/pipe tests, real Job Object adapter, supervisor failure-path tests and AppContainer identity probe.

**Residual:** the drain is still an unbounded wait. This fix prevents premature release while the kernel may own the OVERLAPPED state, but it does not close RT-38. A hard-bounded completion strategy must retain all operation memory and handles until completion or fail-stop the host. Native delayed-cancellation fault injection and owner-laptop validation remain outstanding.

**Operational verdict: NOT READY.**

## RT-42 — Invalid or ambiguous message I/O left a named pipe reusable

**Severity: High. Status: Disconnect-on-protocol-error fixes and regression tests passed hosted Windows matrix; native owner-laptop validation remains OPEN.**

Static review found that unexpected wait failures in named-pipe read/write paths could leave the message-mode connection open after an ambiguous operation. Follow-up review found two more channel-poisoning cases: a short write raised PIPE_WRITE_SHORT without disconnecting, and an empty read raised PIPE_EMPTY_MESSAGE while keeping the peer connected. Oversized messages also require teardown whether ERROR_MORE_DATA is returned immediately or after a pending read is cancelled.

**Fixes:**
- Unexpected read/write wait failures cancel and drain the operation, then disconnect the pipe before returning an error.
- A short write disconnects the pipe because the peer may have received only a partial protocol message.
- An empty message is rejected and the peer is disconnected.
- Oversized reads disconnect both on immediate ERROR_MORE_DATA and when that status is reported by the bounded cancellation-completion call.

**Regression:** mocked API tests assert cancel -> bounded drain -> disconnect -> event close for wait failures and cancellation-time oversized messages; separate tests cover immediate oversized messages, short writes and empty messages.

**Verification:** workflow [48847690276](https://github.com/thupra0/JARVIS/actions/runs/48847690276) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Every job passed 511 full-suite tests and 39 focused Windows identity/pipe tests, including short-write, empty-message and bounded-cancellation cases. The follow-up workflow [48847996724](https://github.com/thupra0/JARVIS/actions/runs/48847996724) also passed 12/12 hosted Windows jobs, with 513 full-suite tests and 41 focused Windows identity/pipe tests per job. Both immediate and cancellation-time oversized-message tests passed.

**Residual:** RT-38 now uses GetOverlappedResultEx with a 5-second completion deadline and fail-stops the process if cancellation remains pending; native stuck-driver fault injection and local Windows 11 owner-laptop validation remain open. Production authenticated IPC integration is also not complete.


## RT-43 — Failed peer identity verification left a connected pipe reusable

**Severity: High. Status: Disconnect-on-authentication-failure implemented and passed hosted Windows CI; service-loop integration remains OPEN.**

The fixed HELLO was read before inspecting the connected client's OS token, as required by the named-pipe impersonation model. However, if token inspection or role validation rejected the peer, the wrapper propagated the identity error without disconnecting the pipe. A caller that caught the error and reused the handle could retain an unauthenticated connection. This is especially dangerous if a future request loop treats the pipe handle as a reusable session.

**Fix:** both AppContainer-peer and restricted-service-peer HELLO verification wrappers now disconnect the pipe after any peer identity verification exception. If disconnect succeeds, the original identity error is preserved for diagnosis. If disconnect itself fails, the teardown failure is surfaced instead of masking it.

**Regression:** tests force AppContainer SID mismatch and missing restricted service SID, then assert disconnect is attempted and the original identity failure remains visible. Existing native Windows pipe handshake test continues to verify a wrong service identity is rejected.

**Verification:** workflow [48856994971](https://github.com/thupra0/JARVIS/actions/runs/48856994971) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Every job passed 515 full-suite tests and 43 focused Windows identity/pipe tests. The native wrong-service-identity handshake test and both new disconnect-on-authentication-failure tests passed.

**Residual:** the transport still has no authenticated Guardian-to-client server identity, session key establishment, production request dispatcher, or GuardianController integration. This patch makes failed client authentication tear down its connection; it does not establish mutual authentication or production readiness.

## RT-44 — Failed pipe accept could leave a connected peer attached

**Severity: High. Status: Disconnect-on-failed-accept completion implemented and passed hosted Windows CI; service-loop integration remains OPEN.**

The unexpected-wait-result path in `connect_guardian_named_pipe()` cancelled and drained the pending ConnectNamedPipe operation. If the operation had actually completed successfully during the cancellation race, the helper still raised PIPE_CONNECT_WAIT_FAILED without disconnecting the newly connected client. A caller catching the error could retain an accepted but unauthenticated peer on the server handle. The separate event-signaled/GetOverlappedResult failure path also raised without tearing down the endpoint.

**Fix:** if the operation completed successfully despite an unexpected wait result, disconnect the client before returning the wait error. If the event was signaled but GetOverlappedResult reports a completion error, disconnect the endpoint as well. Cancellation that completes with ERROR_OPERATION_ABORTED remains a non-connected timeout/failure.

**Regression:** tests cover successful completion after WAIT_FAILED, the CancelIoEx ERROR_NOT_FOUND race, and an event-signaled completion error. They assert disconnect occurs before event close.

## RT-45 — Read/write failures could leave ambiguous pipe sessions reusable

**Severity: High. Status: Failure-path teardown implemented and passed hosted Windows CI; native transport fault injection remains OPEN.**

Review found that immediate non-pending ReadFile/WriteFile errors and cancelled read/write timeouts could raise while leaving the pipe connected. For writes, cancellation may leave uncertainty about whether a partial protocol message reached the peer. Reusing the same message-mode pipe after such a failure risks framing desynchronization or a stale session.

**Fix:** immediate read/write errors, cancelled read/write timeouts, and completed read/write operations that report an I/O error now disconnect the pipe. A write that completes successfully is still accepted only if the full message length was transferred; short writes disconnect. A read that completes successfully still rejects empty and oversized messages.

**Regression:** new tests force immediate read failure, immediate write failure, cancelled read timeout and cancelled write timeout, asserting disconnect before event close. Existing tests cover short writes, oversized messages, empty messages, wait failures and cancellation races.

**Verification:** workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 522 full-suite tests and 49 focused Windows identity/pipe tests. The new accept-completion, immediate I/O failure and cancelled read/write timeout tests all passed.

## RT-46 — Concurrent recovery KDF requests could exhaust Guardian memory

**Severity: Medium/High availability. Status: Process-wide concurrency limit implemented and passed hosted Windows CI; cross-process throttling remains OPEN.**

The DISENGAGED master verifier uses scrypt, a memory-hard KDF. The durable attempt-guard contract is responsible for cross-process rate limiting, but the verifier itself did not prevent multiple threads from starting concurrent scrypt computations within one Guardian process. Concurrent requests could multiply memory use and CPU pressure during recovery.

**Fix:** `ScryptMasterRecoveryVerifier` now uses a process-wide nonblocking lock. Only one scrypt verification may run at a time in the process. A competing attempt is denied before it reserves a durable attempt or reads the credential store. The lock is always released in a finally block.

**Regression:** the test holds one KDF in progress, invokes a second verifier instance in the same process, and verifies the second attempt is denied without consuming an attempt. A separate failure-path assertion verifies the lock is released after credential-store failure.

**Verification:** workflow [48857935682](https://github.com/thupra0/JARVIS/actions/runs/48857935682) passed 12/12 Windows jobs with 517 full-suite tests per job. The later workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 with 522 full-suite tests and 49 focused pipe tests per job, including the process-wide recovery KDF change.

**Residual:** the process-wide lock does not replace the required durable, atomic cross-process attempt guard. No protected Windows credential store, enrollment workflow, or production audit provider exists. Python also cannot guarantee zeroization of immutable password strings. Operational readiness remains **NOT READY**.

## RT-47 — Core task-graph validation could execute hostile Python object behavior

**Severity: Medium. Status: Exact-type and immutable-snapshot validation implemented and passed hosted Windows CI; Guardian remains the authoritative boundary.**

Static review found that Core's planner-side task-graph validator used `isinstance` for dataclasses and accepted any iterable as the operation registry. A caller could supply subclasses overriding attribute access, a custom iterator, mutable registry containers, or string subclasses overriding methods. Validation could execute caller-defined Python behavior while attempting to validate planner metadata. The purpose field also rejected basic ASCII controls but allowed Unicode format/bidirectional controls and surrogate code points, creating log/display spoofing risk.

**Fixes:**
- Require exact `TaskGraph`, `TaskNode` and `TaskGraphLimits` types before reading their fields.
- Require exact built-in strings for identifiers, purpose, registry entries and dependency IDs.
- Accept only immutable built-in registry snapshots: exact tuple or frozenset of exact operation-ID strings. Custom iterators and mutable list/set inputs are rejected without iteration.
- Reject Unicode categories Cc, Cf and Cs in purpose text, including control, bidi-format and surrogate characters.

**Regression:** tests use hostile dataclass subclasses whose attribute access raises, a custom iterator whose `__iter__` raises, string subclasses with overridden methods, mutable registry containers, and Unicode control/bidi/surrogate purpose values. The tests verify validation rejects these inputs before executing caller-defined behavior.

**Verification:** workflow [48859339991](https://github.com/thupra0/JARVIS/actions/runs/48859339991) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 526 full-suite tests (6,312 full-suite executions total), 49 focused Windows identity/pipe tests, compileall and the supervisor/identity harnesses.

**Residual:** this remains Core planner hygiene, not a security boundary. Guardian must independently validate every operation and authorization. The task graph does not create execution authority or production IPC. Operational readiness remains **NOT READY**.

## RT-48 — Executor frame encoder validated mutable input before serializing it

**Severity: Medium. Status: Owned-snapshot validation and pre-serialization size enforcement implemented and passed hosted Windows CI.**

The transport-neutral frame codec validated a caller-owned mutable dict/list graph and then serialized that same graph. A concurrent caller mutation between validation and JSON serialization could change fields or inject data after validation. The encoder also checked the 64 KiB frame limit only after building the full JSON payload, allowing an oversized but structurally bounded object graph to trigger much larger temporary serialization allocations.

**Fixes:**
- The codec now snapshots exact built-in dict/list containers and exact primitive values before field validation and serialization. Caller-owned mutable containers are not retained.
- Top-level keys are captured safely, checked before the deep copy, and checked again on the owned snapshot to close the mutation window.
- Concurrent dictionary mutation during snapshot is rejected with a stable CONCURRENT_MUTATION error.
- A compact-JSON UTF-8 size budget is computed during the bounded snapshot, including JSON escaping, punctuation, keys and values. Payloads larger than 65,536 bytes are rejected before json.dumps allocates the serialized payload.

**Regression:** tests verify validate_message returns a deep owned snapshot, size accounting matches the real compact encoder for quotes, backslashes, control characters and Unicode, and oversized payloads are rejected before json.dumps is invoked. The existing seeded protocol fuzz suite also exercises hundreds of round trips.

**Verification:** workflow [48860578274](https://github.com/thupra0/JARVIS/actions/runs/48860578274) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 529 full-suite tests (6,348 full-suite executions total), 49 focused Windows identity/pipe tests, compileall and the supervisor/identity harnesses. The new snapshot and pre-serialization size tests passed.

**Residual:** the codec remains transport-neutral. It does not authenticate a peer, establish keys, validate Guardian capabilities or provide OS process isolation. Operational readiness remains **NOT READY**.

**Operational verdict: NOT READY.**


## RT-49 — Repeated FREEZE did not invalidate a pending DISENGAGE confirmation from FROZEN

**Severity: Medium (emergency-control ordering). Status: Code fix and deterministic regression committed; hosted Windows CI PASSED 12/12.**

Static review found a narrow stale-confirmation race in GuardianController.request_disengage(). The method compared the post-authentication snapshot with the pre-authentication snapshot, but did not compare the controller's monotonic FREEZE generation. If DISENGAGE confirmation began while Guardian was already FROZEN and its peer FREEZE notification was already acknowledged, a repeated FREEZE incremented the generation but left the persisted snapshot/revision unchanged. The delayed confirmation could therefore still be accepted and advance the controller into DISENGAGING. The existing regression covered FREEZE changing RUNNING to FROZEN, but not the already-FROZEN case.

**Fix:** capture the FREEZE generation before requesting human confirmation. After confirmation, compare that generation while holding the short emergency-signal lock and hold the same lock through the in-memory transition to DISENGAGING. This gives FREEZE and DISENGAGE an explicit ordering while preserving the existing lock order: the FREEZE path releases the signal lock before waiting for the controller lock. Capability revocation then occurs after the signal lock is released but while the controller lock remains held, so a contended capability ledger cannot delay FREEZE from raising its emergency latch.

**Regression:** added test_repeated_freeze_invalidates_disengage_confirmation_from_frozen to establish an already-notified FROZEN state, pause human confirmation, issue a repeated FREEZE, then verify the stale approval is rejected and Guardian remains FROZEN with the action gate closed.

**Changes:** commits f8aa0746e285bd0af35b95278e1da82e022027cd09c2609c7db453b0045ab7ed (controller) and 794ddd84a4557c6ee06a225a4d0543267f8a1df94a349fbe91f6a2b7977e258f (regression test), on chatgpt-work.

**Verification:** hosted safety-core workflow run [50532399472](https://github.com/thupra0/JARVIS/actions/runs/50532399472) completed successfully: **12/12 Windows jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, with three runs per version. All jobs reported success and no failed steps. This run includes the controller and regression commits; a subsequent lock-scope refinement was pushed as commit 10937acf5d652bf6459e9064b56987bdde417cec97ddbc05f67a678b48d35033 and was also present on the branch when the workflow ran. No local test was run in this session.

**Boundary:** this is a controller-level race fix. It does not close any production Guardian service, IPC, key provisioning, persistence-integrity, process-containment or Windows 11 acceptance gate. Operational status remains **NOT READY**.


## Guardian IPC availability red-team — 2026-12-20 (Claude session, RT-50 to RT-52)

**Scope:** `guardian/windows_ipc_service.py`, `guardian/windows_ipc.py`, `guardian/windows_identity.py` (pipe creation, connect, read/write, HELLO, preflight), `guardian/windows_ipc_control.py`, `ipc/multiplexer.py`, `executor/windows_client.py`, and the existing tests. Branch `chatgpt-work`, starting commit `8e2e35a0f313bb36804076449822c11ad73a496eea735d3027ec5b6c21fdbfd1`.

**Method and limits:** static code inspection plus mocked-transport unit tests on Linux (the sandbox has no Windows). Nothing here exercised a real named pipe, a real Windows scheduler, or a second process. Findings below are Python control-flow findings. Native behaviour is listed separately as OPEN and is **not** claimed either way.

### Scenario outcomes

| # | Scenario | Result |
|---|---|---|
| 1 | Repeated unauthenticated same-user connections | Per-process (16/60 s) and aggregate (64/60 s) limiter exists and is tested. Abandoned connections whose PID query fails are not counted, but do no token inspection and are cheap. No defect found. Native flood remains OPEN. |
| 2 | Simultaneous connections / starvation | Endpoint is one instance (`nMaxInstances=1`). **OPEN, Windows-only:** see O2. |
| 3 | Endpoint squatting | Server side fails closed (`FILE_FLAG_FIRST_PIPE_INSTANCE`); client verifies the server token before HELLO. **Finding RT-50:** squatting was reported as a peer rejection. Native squat test remains OPEN. |
| 4 | Slow or malformed HELLO | Non-Executor peers are rejected by the process preflight **before** HELLO is read, so they cannot hold the instance waiting for a message. The exact Executor's HELLO is bounded by `timeout_ms`, `max_bytes=len(HELLO)` and exact-match. No defect found. |
| 5 | Disconnects / abandoned connections | Handshake owns and closes the handle on every failure path; service host does not close it again (pinned by test). No defect found. |
| 6 | Delay of legitimate Executor authentication | The exact supervised Executor is exempt from the limiter (creation time and PID are provisioned together, so the exemption cannot silently become inactive). **OPEN, Windows-only:** O2, O3. |
| 7 | FREEZE under connection pressure | `freeze()` takes only `_emergency_signal_lock` and the controller lock; neither is held by accept/handshake. A test holds the serve lock inside a stalled handshake and shows FREEZE completes. Mocked-transport evidence only; native load responsiveness OPEN. |
| 8 | Stale sessions / reusable handles after failed auth | No `AuthenticatedExecutorConnection` or grant exists until the full handshake succeeds; failed auth closes the handle once. No defect found. |
| 9 | Error paths leaking resources / unsafe state | **Finding RT-51** (self-inflicted session teardown). Other paths reviewed without defect. |

### RT-50 — Endpoint squatting and expired native waits were reported as peer rejection

**Severity: Low/Medium (detection and response integrity; no authentication bypass). Status: Fixed and regression-tested (mocked transport); hosted Windows CI PASSED 12/12 on commit 3625768.**

**Root cause:** the native pipe layer raises `WindowsPeerIdentityError` for endpoint-creation failure (`PIPE_CREATE_FAILED:WIN32_n`, the signature of a pre-created first instance) and for expired bounded waits (`PIPE_CONNECT_TIMEOUT`, `PIPE_READ_TIMEOUT`, `PIPE_WRITE_TIMEOUT`). `serve_next_connection()` mapped every `WindowsPeerIdentityError` to `PEER_OR_HANDSHAKE_REJECTED`; its `OSError`/`TimeoutError` branch was never reached by the real transport. The existing squatting test simulated the failure as `OSError`, which the real code does not raise, so it exercised a path production never takes. Squatting, an idle service and a hostile peer were therefore indistinguishable to an operator or any future accept loop.

**Fix:** phase-track endpoint creation and classify by exact code. Endpoint-creation failure returns `ENDPOINT_CREATE_FAILED`; the three exact timeout codes return `CONNECTION_CLOSED_OR_TIMED_OUT`; everything else, including `*_DISCONNECT_FAILED` teardown failures, stays `PEER_OR_HANDSHAKE_REJECTED`. Result codes are informational; nothing grants permission from them and every path still fails closed.

### RT-51 — Active Executor sessions were force-closed at about receive_timeout + 2 s

**Severity: Medium (availability; fails safe). Status: Fixed and regression-tested (mocked transport); hosted Windows CI PASSED 12/12 on commit 3625768. Needs owner/ChatGPT review because it changes session-lifetime semantics.**

**Root cause:** the multiplexer's `receive_timeout_ms` is a per-read idle deadline that restarts on every message. The service wait loop computed its backstop `deadline` once, after the handshake, and never extended it. Every session, however active, ended with `SERVICE_WAIT_TIMEOUT` after about 122 s at the default setting. A new authenticated session then calls `freeze_for_new_executor_session()` when Guardian is RUNNING, so a healthy Executor would have driven a periodic FREEZE and a required human RESUME. `SERVICE_WAIT_TIMEOUT` appears in no test or document, so no approved lifetime policy was found; this is treated as an unintended defect, not a rekey control.

**Fix:** the backstop is now an idle deadline that restarts whenever `received_count` advances. An idle peer is still closed at `receive_timeout_ms + 2 s` (pinned by test). Total volume stays bounded by `max_messages_per_connection` and the multiplexer's idle deadline. **No explicit maximum session lifetime or key-rotation policy exists in the repository; that is an owner decision (O5), and this change does not invent one.**

### RT-52 — A stopping service still published a fresh endpoint and blocked in a handshake wait

**Severity: Low. Status: Pre-serve check fixed in RT-52; in-progress connect/read cancellation later implemented in RT-57. Native owner-machine acceptance remains OPEN.**

**Root cause:** `stop_event` was consulted only after a successful handshake. With it already set, `serve_next_connection()` still created a new first-instance pipe and waited up to the handshake timeouts.

**RT-52 fix:** return `SERVICE_STOP_REQUESTED` before the lock and endpoint creation when `stop_event` is set. At that time, in-progress native connect/read waits remained uninterruptible; RT-57 later added sliced waits, CancelIoEx and bounded completion drain. Native Windows validation remains open.

### Reviewed and NOT confirmed as defects

- **Unguarded `detach()` in the service `finally` block.** It looks like it could skip lock release and handle cleanup if it raised, but it is only RLock-guarded assignments on an exact-typed coordinator (the constructor rejects subclasses). No realistic raising path found; not reported as a vulnerability. Wrapping it is optional defence in depth.
- **Limiter exemption inactive when creation time is unset.** `WindowsPipePeerExpectation` rejects a process ID without a creation time, so this cannot occur.
- **Uncounted abandoned connections.** Cheap, no token work; limiter coverage is not needed.

### Open items (NOT fixed; evidence-gated or owner-gated)

- **O1 — No production accept loop.** Nothing outside tests calls `serve_next_connection()`. Any loop must not add long sleeps after a rejection: that lengthens the interval with no listening instance for the legitimate Executor.
- **O2 — Instance recreate gap and squat window (Windows-only).** After every session the handle is closed and a new first-instance pipe is created, so the name briefly does not exist. During that gap the Executor's `WaitNamedPipe` is expected to fail immediately, and a same-user process might create the name first. Whether the AppContainer object directory permits that, and the real starvation odds under a connect loop, are **unverified**. Candidate design: hold the first instance for the service lifetime and recycle with `DisconnectNamedPipe` + `ConnectNamedPipe`. This needs native work and a Windows test, so it was not attempted.
- **O3 — Executor client has no reconnect policy.** `ExecutorGuardianClient.connect()` is single-shot and marks the client closed on any failure; `guardian_runtime.py` calls it once. Safe (fails closed) but one induced transient failure can end Guardian connectivity for that Executor process. Retry versus restart is a design/owner decision.
- **O4 — Mid-handshake stop latency.** Reference connect/read waits now poll `stop_event` in at-most-50-ms slices and cancel/drain pending I/O. Native latency, cancellation-race and handle-cleanup acceptance remains open; native writes remain bounded by their configured timeout only.
- **O5 — No session-lifetime / key-rotation policy** (owner decision).
- **O6 — Native acceptance still required:** sustained same-user connect flood with process churn, endpoint squatting against the installed service, slow-client starvation, FREEZE latency under load, and the Executor connect success rate during a flood.
- **O7 — DACL grants the Executor user SID data I/O**, so a same-user non-AppContainer process can open the endpoint; it is rejected after connect by the process preflight. This is the existing documented design (RT-30) and remains an availability exposure until O2/O6 are tested natively.

### Verification evidence (this session, Linux, mocked transport)

Environment: Linux 6.18.44, Python 3.11.18, 3.12.3, 3.13.18 (3.14 not available locally). The local environment is not Windows and not the owner's laptop. Hosted CI results are in the next subsection.

| Command | Result |
|---|---|
| `python3.13 -m unittest discover -s tests -t .` on pristine `8e2e35a` | Ran 742, errors=7, skipped=9. All 7 errors are Windows-only imports (`WindowsJobSupervisor`, `ctypes.WinDLL`). |
| Same command on `81dd0c7`, Python 3.11 / 3.12 / 3.13 | Ran 750 each, errors=7 (identical set), skipped=9, no failures. |
| New 8 tests against unfixed code | 4 tests failed for the predicted reasons (6 failure lines incl. 3 subtests); 4 guards passed. |
| `python3.x -m unittest tests.test_guardian_windows_ipc_service` after fix, 3.11/3.12/3.13 | 29 tests OK each (21 existing + 8 new). |
| 40 repeats of the new class (3.13); 25 repeats of service+control+multiplexer modules (3.11) | 0 failures. |
| `python3.13 -m compileall -q guardian core executor ipc tests tools` | OK. |
| `python3.13 -m tools.guardian_smoke_test` | Cannot run on Linux; prints `Could not load tests.test_guardian_windows_job_reference ... require Windows`. Identical on pristine `8e2e35a`. Not run, not claimed. |

**Regression tests added** (`tests/test_guardian_windows_ipc_service.py`, class `GuardianWindowsIpcAvailabilityRedTeamTests`): native endpoint-create failure; native timeout codes (3 subtests); disconnect-failed and identity failures stay rejections; active session not cut off; idle session still closed; stop before serving creates no endpoint; FREEZE completes during a stalled handshake; 50 rejected peers leave no lock, grant or double close.

**Changes:** commit `81dd0c7c4145515e4c739d2e438192946b17aaee150595a6c710bfea64a80f48` on `chatgpt-work` changes `guardian/windows_ipc_service.py` and `tests/test_guardian_windows_ipc_service.py`.

### Hosted CI evidence (inspected 2026-12-20)

- Guardian policy tests run [50585747748](https://github.com/thupra0/JARVIS/actions/runs/50585747748) on commit `362576886392d069f4ef70d6460ca9fddd01d2744e13631e0fd207163a2d27ba` (head of `chatgpt-work` including these fixes, the documentation and the handoff): **12/12 Windows jobs succeeded** (Python 3.11, 3.12, 3.13, 3.14; three runs each).
- From the run log, each job ran the **771-test full suite**, the **131-test Guardian smoke suite** and the **29-test Windows IPC service module** (21 existing + 8 new), with no `FAILED` or `Traceback` lines in the log. The 7 Linux-only import errors do not occur on Windows.
- Secret-scan run [50585747699](https://github.com/thupra0/JARVIS/actions/runs/50585747699) on the same commit: success.
- This is hosted GitHub Actions evidence only. It is **not** an owner-machine Windows 11 run, and the new tests still use mocked transport callbacks, so it proves no native pipe flood, squatting, cross-process or under-load behaviour.
- A later documentation-only commit that records this evidence was pushed after this run; its own workflow result had not been inspected when this section was written.

**Operational verdict: NOT PRODUCTION-READY.** These are mocked-transport fixes. No native flood, squatting, cross-process, Session 0, logon-SID, installed-service, owner Windows 11 or independent-review gate was closed.

## Independent ChatGPT review — 2026-12-20

**Review scope:** read-only independent review of Claude's RT-50/RT-51/RT-52 commit and handoff on `chatgpt-work`. Code/test commit: `81dd0c7c4145515e4c739d2e438192946b17aaee150595a6c710bfea64a80f48`. Documentation commit: `9fac2c20e631299f468aeb0d69cf7c0f52abb29bda080f1b753c67a34e986c16`. The branch contains the handoff document on top of the documentation commit.

**Files independently inspected:** `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `NEXT_ACTIONS.md`, `PROJECT_STATUS.md`, `SESSION_LOG.md`, `CLAUDE_TO_CHATGPT_HANDOFF.md`, `guardian/windows_ipc_service.py`, `guardian/windows_ipc.py`, `guardian/windows_identity.py`, `ipc/multiplexer.py`, `executor/windows_client.py`, `tests/test_guardian_windows_ipc_service.py`, `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`, this red-team report, and `.github/workflows/guardian-policy-tests.yml`.

### Independent review result

- The current service source matches the RT-50/51/52 test expectations on static inspection. RT-50 now distinguishes endpoint-creation failure and exact native timeout codes from peer-authentication failures while remaining fail-closed.
- RT-51 now resets the service backstop when the multiplexer receives another valid message. The multiplexer independently enforces the per-read idle timeout and a bounded inbound-message count. The change removes the unintended fixed wall-clock cutoff, but it does not define an absolute session lifetime or key-rotation policy.
- RT-52 returned before endpoint creation when the stop event was already set. At the time of this independent review, it did not interrupt an in-progress native connect/read/HELLO sequence; that gap was later addressed by RT-57. Native owner-machine acceptance remains open.
- No additional RT-50/51/52 code defect was confirmed in this read-only review. This is not a full security audit or native Windows acceptance.

### Verification status

- GitHub Actions run 1160 (run ID `50531484011`) is verified as 12/12 Windows matrix jobs successful, with 762 full-suite tests per job. It ran on commit `80efb91813adddb748cb2ac521510b5315c627a4bba8ba116d1a466db1867ba6`, before RT-50/51/52.
- No run/status is attached directly to code/test commit `81dd0c7` or documentation commit `9fac2c2`. However, branch-tip handoff commit `362576886392d069f4ef70d6460ca9fddd01d2744e13631e0fd207163a2d27ba` triggered safety-core run 1164 (GitHub run ID `50585747748`). GitHub comparison confirms the handoff commit is two commits after `81dd0c7`, so the checked-out branch tip includes the RT-50/51/52 code and tests. All 12 Windows matrix jobs completed successfully. An inspected Python 3.12 job log reports 29 Guardian IPC service tests, 771 full-suite tests, and 131 Guardian smoke tests. **Hosted Windows CI for the branch tip including RT-50/51/52 is therefore verified.** Run 1160 remains only the earlier baseline.
- Claude's handoff reports 29 focused service tests passing on Linux Python 3.11–3.13, plus repeated runs and compileall. It reports 750 full-suite tests per interpreter with 7 pre-existing Windows-only import errors and 9 skips. These are contributor-reported results, not tests independently run in this review.
- No native named-pipe flood, endpoint-squatting, cross-process, Session 0, or owner-laptop Windows 11 test was performed by ChatGPT.

### Owner / production gates retained

1. **RT-51 / O5:** owner review is required for absolute session lifetime and HMAC key rotation/rekey semantics. The default 512-message cap bounds message count, not wall-clock lifetime; a peer can keep a session alive by sending valid traffic before each idle timeout. No policy is inferred.
2. **O1/O2/O6:** no production accept loop exists in the inspected service adapter. The server closes and recreates its first-instance pipe after each session, leaving a name-availability/recreation window. Native sustained flood, process churn, endpoint squatting, slow-client starvation, FREEZE latency and legitimate Executor connection success remain unverified.
3. **O3:** `ExecutorGuardianClient.connect()` is single-shot and permanently closes the client after a connection failure. Reconnect versus process restart remains an open design decision.
4. **O4:** reference connect/read waits now poll `stop_event` in at-most-50-ms slices, cancel and drain pending I/O. Owner-machine latency/race/handle-cleanup acceptance remains open; writes remain timeout-bounded and not stop-event-interruptible.
5. **O7:** the current pipe DACL includes the Executor user SID for data I/O. Same-user non-AppContainer processes can reach the connection path and are rejected by preflight; this is still an availability exposure, not proof of endpoint isolation.
6. No service installation, elevation, production key provisioning, protected action, real ERP access or merge to `main` is authorized by this review.

**O2 design note:** Microsoft documents that the server must call `DisconnectNamedPipe` before reconnecting the same instance, and that `ConnectNamedPipe` can accept a new client on a previously used instance. Reusing one held first-instance handle is therefore a candidate to evaluate for eliminating the pipe-name disappearance window, not an implemented or accepted fix. See [DisconnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-disconnectnamedpipe), [ConnectNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-connectnamedpipe), and [Named Pipe Operations](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-operations).

**Process note:** Claude's handoff records that `ARCHITECTURE.md` was read after implementation rather than before, contrary to the project read-first rule. ChatGPT has now independently read the current architecture and found no conflict with RT-50/51/52; the process deviation remains recorded.

**Verdict:** RT-50/51/52 are committed prototype-level fixes with Linux mocked-transport evidence reported by Claude. Hosted Windows verification for these commits and all native availability acceptance remain open. Guardian remains **NOT PRODUCTION-READY**.


## Job Object descendant-accounting follow-up — 2026-12-20

### Finding addressed in the reference supervisor

The previous process-supervision gap was that waiting for the tracked parent process handle did not establish that untracked descendants had exited. The standalone reference supervisor now:
- Queries `QueryInformationJobObject(JobObjectBasicAccountingInformation)` and requires the kernel `ActiveProcesses` count to reach zero.
- Waits for tracked direct process handles, captures exit codes, closes those handles and associated thread handles before using active-process accounting. The test harness also releases its independent observer handles before expecting zero.
- Treats all nonzero counts, accounting-query errors, unresolved handles and timeouts as unresolved. It retains the Job Object handle and never reports successful termination from parent-handle signalling alone.
- Closes launch admission under the same lock used by normal and AppContainer launch paths.
- Provides one shared 15-second cooperative-drain deadline and one shared maximum five-second post-termination evidence deadline. Repeated calls cannot extend either window.

### Evidence

- Code: `guardian/windows_job.py`.
- Regression tests: `tests/test_guardian_windows_job_reference.py`.
- Real hosted Windows harnesses: `tools/windows_job_harness/test_supervisor_adapter.py` and `tools/windows_job_harness/test_supervisor_failure_paths.py`.
- Run [50590961010](https://github.com/thupra0/JARVIS/actions/runs/50590961010): **12/12 Windows jobs passed**, Python 3.11–3.14 × 3, **796 full-suite tests per job**. The Job Object adapter, failure-path harness and AppContainer creation-time Job Object/DACL launch probe passed.
- Full-history secret scan [50590961049](https://github.com/thupra0/JARVIS/actions/runs/50590961049) passed.

### Residual red-team work

This closes only the reference supervisor's previously missing kernel active-process check. It does **not** prove complete production containment:
1. Guardian's production shutdown coordinator and installed SCM service do not yet call this supervisor.
2. Creator-death races and launch/assignment interruption still need a dedicated adversarial acceptance path.
3. External handle inheritance/duplication/theft, breakaway and alternate process-creation routes (including WMI) remain open.
4. Same-user attacker access to installed service/job/process handles and service-object/process DACLs remains unverified.
5. Owner Windows 11 acceptance and an independent integrated red-team review remain mandatory.

Hosted Windows CI is not owner-laptop acceptance and does not approve local harness stages or native IPC A0–A8. Guardian remains **NOT PRODUCTION-READY**.


## Interrupted-shutdown recovery follow-up — 2026-12-20

The controller now has a reference recovery path for a persisted interrupted DISENGAGING runtime. It does not reverse the old runtime or automatically resume automation.

- A separate Guardian-owned human authorizer is required.
- The recovery coordinator must provide exact typed evidence bound to the old runtime ID, epoch and persisted revision, and to a proposed new runtime ID.
- The controller rejects queued, in-flight or unresolved actions and fails closed if the action registry, authorizer, coordinator or persistence is unavailable.
- Evidence must establish recovery-only mode, worker and descendant termination, released process handles, closed launch gate, reconciled actions, storage integrity, anti-rollback, old capability/session invalidation, and fresh Core/Executor identities and peer authentication.
- Only complete evidence permits an atomic transition to a new FROZEN runtime at the next epoch. Startup recovery remains required and the action gate remains closed until a separate fresh RESUME authorization.

Hosted Windows run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed **12/12 jobs**, Python 3.11–3.14 × 3, with **813 full-suite tests per job**, including stale revision/new-runtime evidence binding tests.

Residual risks: the Windows Hello authorizer, trusted production recovery evidence provider, TPM/anti-rollback and DPAPI key custody, installed service/Session 0 integration, owner Windows 11 acceptance and independent integrated red-team review remain open. The reference state machine is not production acceptance.


## Absolute IPC session lifetime follow-up — 2026-12-20

- The authenticated multiplexer enforces a one-hour absolute monotonic lifetime in addition to idle, message and request limits. Valid traffic does not refresh the absolute deadline.
- Expiry closes the authenticated session and fails pending requests. The sequential Guardian service loop requires a new OS peer-identity check and HMAC handshake; no in-session rekey is used in protocol v1.
- Disconnect cleanup removes pending pre-STARTED requests and revokes unused grants bound to the exact connection. STARTED work remains in-flight for trusted reconciliation. The Executor client does not automatically retry.
- A new session does not inherit prior readiness; Guardian synchronizes or re-freezes before accepting new actions.
- Hosted Windows run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed 12/12 jobs and 813 full-suite tests per job, including absolute-expiry/non-refresh and sequential accept-loop tests.
- Residual risks: HMAC key provisioning/rotation, integrated client-process recreation, durable STARTED-action reconciliation, SCM service hosting, native stop-race/latency acceptance (connect/read cancellation is implemented; write cancellation remains open), first-instance pipe availability, owner Windows 11 acceptance and independent review remain open.


## RT-53 — Non-success Executor completion could resolve a started action with unknown side effects

**Severity: High for integrity/recovery semantics; current exposure is bounded by the empty/read-only operation registry. Status: Fixed in the reference runtime and Guardian gateway; hosted Windows CI PASSED.**

**Root cause:** after Guardian acknowledged STARTED, GuardianBoundExecutor forwarded every dispatcher status to ACTION_COMPLETE. The GuardianActionGateway accepted HANDLER_FAILED, CANCELLED, TIMED_OUT and OUTPUT_LIMIT_EXCEEDED as terminal statuses, then called complete_authorized_action() and removed the in-flight record. A timeout/cancellation/handler failure does not prove that no external side effect occurred. This contradicted CancellationContract.outcome_unknown_on_timeout and the rule that started work must remain unresolved when its result is ambiguous.

**Fix (both sides):**
- Executor runtime now sends a completion attestation only for SUCCEEDED. Any non-success result after STARTED closes the Executor IPC session and returns AUTHORITY_UNRESOLVED with a status-specific outcome-unknown reason. No automatic retry or rollback is claimed.
- GuardianActionGateway independently rejects every non-success terminal status as ACTION_COMPLETION_OUTCOME_UNKNOWN. The STARTED record remains in-flight even after the authenticated connection is dropped.
- Tests cover cancellation during FREEZE, timeout after STARTED, handler failure after STARTED, and direct Guardian attempts to submit all four non-success statuses followed by connection drop.

**Evidence:** run [50596690787](https://github.com/thupra0/JARVIS/actions/runs/50596690787) passed 12/12 Windows jobs, Python 3.11–3.14 × 3, 856 full-suite tests/job and 48 Guardian gate tests. Full-history secret scan [50596690788](https://github.com/thupra0/JARVIS/actions/runs/50596690788) passed.

**Residual:** trusted reconciliation for unresolved STARTED actions is still not implemented. Do not clear/retry these actions without independent evidence. SUCCEEDED remains an Executor attestation; this does not authorize mutating operations or prove arbitrary side-effect termination.

## RT-54 — Authenticated restore opened a backup before preflight and accepted uninitialized state

**Severity: Medium (recovery integrity/availability). Status: Fixed and regression-tested; hosted Windows CI PASSED.**

**Root cause:** restore_authenticated_backup() constructed an AuthenticatedSQLiteGuardianRepository for the supplied backup before the backup path/schema helper ran. The repository constructor opens SQLite and creates schema, so a missing/empty file could be created/adopted before rejection. The authenticated verifier legitimately returns None for an uninitialized database with no anchor, and the restore helper did not reject that None result.

**Fix:** validate the backup path and existing Guardian database schema before constructing the repository; reject a missing file before SQLite can create it; require a non-None authenticated Guardian state before restore; reject creation of backups from an uninitialized repository; verify the restored state after copy.

**Evidence:** run [50595985385](https://github.com/thupra0/JARVIS/actions/runs/50595985385) passed 12/12 Windows jobs and 850 full-suite tests/job, including missing-path/no-create and uninitialized-backup regressions.

## RT-55 — Authenticated audit verification materialized the full history

**Severity: Medium (resource exhaustion/availability). Status: Memory growth fixed; O(n) CPU remains.**

**Root cause:** the authenticated audit-chain verifier used fetchall() for the entire append-only audit table. Every integrity verification could allocate memory proportional to the full history.

**Fix:** consume the SQLite cursor incrementally and add a regression cursor that raises if fetchall() is called. This bounds verifier row-buffer memory, but verification remains O(n) CPU in total audit-history length. Do not add silent retention/truncation without a reviewed cryptographic checkpoint design.

**Evidence:** run [50596253267](https://github.com/thupra0/JARVIS/actions/runs/50596253267) passed 12/12 Windows jobs and 852 full-suite tests/job, including the streaming regression.

### Authenticated SQLite review item investigated and not confirmed

The initial concern that AuthenticatedSQLiteGuardianRepository might skip integrity verification on startup was not confirmed. The base SQLite repository calls the overridden _verify_integrity hook from load_state(), commit(), read_audit_events() and unresolved_action_ids(). The authenticated adapter overrides that hook. The actual restore preflight issue is RT-54 above.

### Verification caveat

These are hosted Windows GitHub Actions runs against reference adapters and mocked IPC boundaries. They do not establish production DPAPI/TPM key custody, a real non-rollbackable anchor, installed-service ACLs, native same-user attacker resistance, owner Windows 11 acceptance or independent review. Guardian remains NOT PRODUCTION-READY.
## RT-56 — Completion audit failure was acknowledged as success

**Severity: High for audit integrity and lifecycle reporting; current exposure remains limited to the reference read-only operation path. Status: Fix and regression committed; hosted Windows CI PASSED.**

**Root cause:** `GuardianController.complete_authorized_action()` removes the in-memory action reservation before appending the durable `ACTION_COMPLETED` audit event. If the repository commit fails, it returns `applied=True` with reason `ACTION_COMPLETED_AUDIT_FAILED`; the durable unresolved-action marker remains. `GuardianActionGateway._complete()` checked only `applied`, deleted its own in-flight entry and returned `ACTION_COMPLETED`, despite the failed audit commit.

**Fix:** the gateway now requires both `applied=True` and the exact `ACTION_COMPLETED` reason before deleting its in-flight record or acknowledging success. An audit failure is denied as `ACTION_COMPLETION_UNVERIFIED`; the gateway's in-flight record and controller's recovery-pending marker remain available to block shutdown/recovery.

**Regression:** `tests/test_guardian_action_gateway.py::test_audit_failure_does_not_acknowledge_or_drop_started_action` injects an `ACTION_COMPLETED` persistence failure and verifies denial, retained gateway in-flight tracking and retained recovery-pending state.

**Evidence at this checkpoint:** source fix commit `9c5046ef21d3952ab961b12be964b18c854e133254e1d97bef9dc6c16e76555d` passed hosted Windows safety-core run [50600726329](https://github.com/thupra0/JARVIS/actions/runs/50600726329), 12/12 jobs across Python 3.11–3.14 (this run preceded the regression-test commit). Regression-test commit `bf78df5f45f46b0fb5345d7bc71a80eaf57cf7842bc1d50000e5777cc73296a5` passed safety-core run [50600729418](https://github.com/thupra0/JARVIS/actions/runs/50600729418): 12/12 Windows jobs, Python 3.11–3.14 × 3, **859 full-suite tests per job**. The focused gateway tests, including the injected audit-failure regression, passed. Full-history secret scan [50600729468](https://github.com/thupra0/JARVIS/actions/runs/50600729468) passed on the regression-test commit.

**Limit:** the action registry reservation has already been removed when the audit append fails, but the controller's durable unresolved-action marker and gateway's retained in-flight entry keep the operation unresolved. This is not a production reconciliation implementation. Guardian remains NOT PRODUCTION-READY.

## RT-57 — Native Guardian pipe connect/read waits ignored service stop

**Severity: Low/Medium (shutdown availability; fail-closed). Status: Reference implementation and mocked regression tests complete; native owner-machine acceptance OPEN.**

**Scope:** `guardian/windows_identity.py`, `guardian/windows_ipc.py`, `guardian/windows_ipc_service.py`, and their focused tests on `chatgpt-work`.

**Root cause:** RT-52 fixed the case where stop was already set before a new accept attempt, but a stop arriving after the endpoint was created could not interrupt the native overlapped ConnectNamedPipe or HELLO read wait. The service remained bounded by the configured native timeout, not by the service stop request.

**Fix:** Guardian-side connect/read accept an optional `threading.Event`. When present, the native event wait is sliced to at most 50 ms. On stop, the exact pending operation is cancelled with CancelIoEx and completion is drained through the existing bounded GetOverlappedResultEx path before native-owned OVERLAPPED/event/buffer memory is released. If I/O wins the cancellation race, the pipe is disconnected and the handshake is rejected. The stop event is propagated through process preflight, HELLO and SESSION_READY; the service reports `SERVICE_STOP_REQUESTED`.

**Regression:** three mocked-kernel identity tests cover connect cancellation, read cancellation and pre-set stop; a handshake test verifies propagation. Hosted Windows safety-core run [50604985400](https://github.com/thupra0/JARVIS/actions/runs/50604985400) passed 12/12 jobs, Python 3.11–3.14 × 3, with 863 full-suite tests per job. Full-history secret scan [50604985424](https://github.com/thupra0/JARVIS/actions/runs/50604985424) passed.

**Windows API constraint:** CancelIoEx only requests cancellation; completion can still be normal, cancelled or another failure. The code therefore drains and inspects the actual completion before releasing the operation state. See Microsoft Learn: [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex), [GetOverlappedResultEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex), and [Canceling Pending I/O Operations](https://learn.microsoft.com/en-us/windows/win32/fileio/canceling-pending-i-o-operations).

**Remaining:** tests use mocked kernel calls, not a real named pipe or SCM service. Owner-approved O4/A7 tests must request stop during real connect, HELLO/SESSION_READY reads and SESSION_BOOTSTRAP/SESSION_ACCEPTED writes, then measure stop latency, cancellation races and handle cleanup on Windows 11. No production readiness is inferred.

## RT-58 — Pipe identity-query failures skipped peer admission accounting

**Severity: Low/Medium (availability hardening). Status: Static failure-path fix and mocked regressions complete; native same-user flood validation OPEN.**

**Finding:** The process preflight called the per-peer admission hook only after it obtained a process identity. If `GetNamedPipeClientProcessId` failed or returned an invalid PID, the function raised before consuming the aggregate untrusted-peer budget. A later `GetProcessTimes` failure also raised before the callback, despite the PID/session already being known. This is a static accounting gap. Microsoft documents that `GetNamedPipeClientProcessId` returns zero on failure, but this review did not demonstrate that an attacker can reliably trigger that failure on a live connection.

**Fix:** An explicit `(0, 0, 0)` sentinel now charges a bounded aggregate-only attempt for peers whose PID cannot be identified. Partial identity failures charge the existing per-process/global limiter using the known PID/session and zero creation time. The exact supervised Executor remains exempt only when its complete PID, creation time and session match.

**Regression coverage:** five new tests cover anonymous budget exhaustion, PID-query failure, process creation-time query failure and service routing. The initial CI run exposed a test-fixture error (the fake expected PID was unset); the fixture was corrected to explicit PID 4321/session 9.

**Final evidence:** hosted Windows safety-core run [50605583129](https://github.com/thupra0/JARVIS/actions/runs/50605583129) passed 12/12 jobs (Python 3.11–3.14 × 3), with 868 full-suite tests per job, compileall and existing Job Object/AppContainer harness stages. Full-history secret scan [50605583147](https://github.com/thupra0/JARVIS/actions/runs/50605583147) passed.

**Remaining:** mocked Windows API tests do not prove real connection churn/flood resistance or endpoint availability. Run owner-approved native same-user connect/disconnect churn, PID-query failure and service-recovery tests before making any production availability claim. This does not close endpoint squatting or installed SCM service gates.

## RT-59 — Parallel inbound workers could reorder action lifecycle handlers

**Severity: Medium (protocol correctness/availability; no demonstrated authorization bypass). Status: Guardian service reference fix and hosted regression complete; native acceptance OPEN.**

**Finding:** `ipc/multiplexer.py` read inbound frames in order and placed them in a FIFO queue, but four workers could execute handlers concurrently. The later worker could acquire the gateway/controller lock before the earlier worker. Thus a pipelined ACTION_EXECUTE could be processed before ACTION_AUTHORIZE completed, or ACTION_ABORT could race ACTION_EXECUTE. Expected result is fail-closed denial or an ambiguous pending grant, not authorization without Guardian approval; however, lifecycle semantics were nondeterministic.

**Fix:** The generic multiplexer now accepts a bounded `max_inbound_workers` setting (default four). The Guardian service sets it to one for its single authenticated Executor connection, preserving inbound action lifecycle order. The independent reader still correlates control responses while the action handler runs. Other generic consumers can retain parallel dispatch where message order is not a contract.

**Regression:** a deterministic test blocks the first inbound handler, queues a second request and verifies that the second cannot overtake it. The Guardian service host test asserts the one-worker configuration. Architecture and transport ADR now document the distinction.

**Evidence:** final hosted Windows safety-core run [50606454318](https://github.com/thupra0/JARVIS/actions/runs/50606454318) passed 12/12 jobs (Python 3.11–3.14 × 3), with 869 full-suite tests per job, compileall and existing Windows harness stages. The ordering test waits for the reader to receive both frames before asserting the second handler cannot overtake the first. Full-history secret scan [50606454347](https://github.com/thupra0/JARVIS/actions/runs/50606454347) passed.

**Remaining:** native pipe ordering and installed-service behavior are not tested on the owner's machine. This closes a reference dispatcher ordering ambiguity only; it does not establish production IPC, same-user isolation, service availability or protected-action readiness.


## RT-60 — Guardian pipe writes ignored service stop

**Severity: Low/Medium (shutdown availability; fail-closed). Status: Reference implementation and mocked regression tests complete; native owner-machine acceptance OPEN.**

**Root cause:** RT-57 propagated the service stop event through Guardian-side ConnectNamedPipe, HELLO and SESSION_READY reads, but `write_guardian_pipe_message()` still waited only for its configured timeout. A blocked SESSION_BOOTSTRAP or SESSION_ACCEPTED write could therefore delay a service stop.

**Fix:** the native write helper now accepts an optional `threading.Event`, rejects a pre-set event before issuing I/O, polls pending writes in at-most-50-ms slices, cancels the exact OVERLAPPED operation with CancelIoEx, drains completion through the bounded GetOverlappedResultEx path, and disconnects/rejects the session on stop. The Guardian handshake propagates the event to SESSION_BOOTSTRAP and SESSION_ACCEPTED. Callers without a stop event retain the existing timeout behavior.

**Regression:** mocked-kernel tests verify pending-write cancellation, pre-set-stop rejection and propagation to both handshake writes. Hosted Windows safety-core run [50610057267](https://github.com/thupra0/JARVIS/actions/runs/50610057267) passed 12/12 jobs (Python 3.11–3.14 × 3), with 871 full-suite tests per job; full-history secret scan [50610057296](https://github.com/thupra0/JARVIS/actions/runs/50610057296) passed.

**Remaining:** native Windows write cancellation, completion races, service-stop latency and handle cleanup remain unverified. Active-session multiplexer write/stop concurrency also requires owner-machine acceptance and integrated service lifecycle review. Guardian remains NOT PRODUCTION-READY.


## RT-61 — Established channel close could race pending overlapped I/O

**Severity: Medium (shutdown reliability / native handle lifetime; fail-closed). Status: Reference synchronization and regression tests implemented; hosted Windows CI PASSED; native owner-machine acceptance OPEN.**

**Finding:** The service loop closes the multiplexer on stop. Before this change, the authenticated server channel did not retain the service stop event after the handshake, and `GuardianExecutorChannel.close()` closed the pipe handle without waiting for its send/receive critical sections. A pending native read/write could therefore overlap handle close, weakening the guarantee that OVERLAPPED/event/buffer state is drained before release.

**Fix:** The server channel now retains the service stop event and propagates it into active-session reads/writes. `close()` first prevents new operations, then waits for send and receive locks in a fixed order before closing the native handle. Send/receive failure paths initiate close only after releasing their own lock. Concurrent close callers wait for the first teardown to complete.

**Regression:** mocked channel tests assert the service stop event reaches active reads and writes and that the pipe handle is closed only after the pending receive exits. The first hosted run [50610297278](https://github.com/thupra0/JARVIS/actions/runs/50610297278) found a test-only assertion against a nonexistent public `closed` property; the assertion was corrected to inspect the channel's internal `_closed` state. Corrected commit `974e1edf0bc39bfb5ff8f375c8012806efeaf3c2cd31de8a925a6f1e683fc9db` passed hosted Windows safety-core run [50610444079](https://github.com/thupra0/JARVIS/actions/runs/50610444079): 12/12 jobs. Full-history secret scan [50610444086](https://github.com/thupra0/JARVIS/actions/runs/50610444086) passed.

**Remaining:** real Windows overlapped-I/O cancellation, normal-completion-vs-cancel races, handle cleanup and installed SCM stop behavior require the owner-approved A7 native test on Windows 11. This does not authorize service installation or production readiness.


## RT-62 — DISENGAGED recovery did not independently check live action registry

**Severity: Medium (recovery correctness; fail-closed). Status: Reference guard and regression tests implemented; hosted Windows CI PASSED; production recovery acceptance OPEN.**

**Finding:** The DISENGAGED recovery path required the unresolved-action marker to be empty and trusted evidence to claim all actions reconciled, but it did not independently query `GuardianActionRegistry.in_flight_action_ids()`. The normal lifecycle should keep these aligned, but a stale/missing unresolved marker or registry inconsistency could otherwise allow recovery to proceed without the controller itself checking live registry state.

**Fix:** Query and validate the action registry before recovery authentication/evidence collection and again immediately before committing the new FROZEN runtime. Any in-flight entry or registry failure blocks recovery. The existing master recovery password remains limited to DISENGAGED → FROZEN and does not open the action gate.

**Regression:** tests cover a stranded in-flight entry with no unresolved marker, an unavailable registry, and an in-flight entry appearing during evidence collection. Exact code/test commit `4dcba94ec3baddba498ec49525ba016f6933f12c47b029d0e63e57070a8f8840` passed hosted Windows safety-core run [50611157485](https://github.com/thupra0/JARVIS/actions/runs/50611157485): 12/12 jobs, Python 3.11–3.14 × 3, 877 full-suite tests per job. Full-history secret scan [50611157544](https://github.com/thupra0/JARVIS/actions/runs/50611157544) passed.

**Remaining:** the action registry and recovery coordinator remain reference components. Protected credential storage, durable attempt guard, independent worker/descendant/handle evidence, anti-rollback, production service integration and owner Windows 11 acceptance remain open. Guardian remains NOT PRODUCTION-READY.


## RT-63 — Executor-side close could wait for long receive timeout; client/server teardown ownership was conflated

**Severity: Medium (shutdown availability / native handle lifetime). Status: Reference cancellation and regression coverage implemented; hosted Windows CI PASSED; native owner-machine acceptance OPEN.**

**Finding:** After RT-61, `GuardianExecutorChannel.close()` waited for both I/O locks, but Executor channels had no stop event. Closing a client with an active 120-second receive could therefore wait for the full receive timeout. Reusing the Guardian service-wide stop event would be unsafe because closing one failed server session must not stop the service. In addition, the generic pipe read/write helpers attempted `DisconnectNamedPipe` on client handles for certain errors.

**Fix:** Each channel now owns a private close event; its read/write helpers combine that event with the owning service/client stop event. Channel close sets only its private event, cancels sibling I/O, drains completion, then closes the handle. Client and server read/write paths explicitly distinguish whether `DisconnectNamedPipe` is valid. Executor client close also interrupts connection setup without holding its lock across the handshake.

**Regression:** tests cover client-side WaitNamedPipe/read/write stop behavior, absence of client-side DisconnectNamedPipe, server-side disconnect ownership, per-channel close cancellation of pending reads and writes, and concurrent close during connect. Corrected checkpoint `3de8a439e0cb32eaff5e66f05620bf77d0a2045cb3520e18806eaa24dce9cff8` passed hosted Windows safety-core run [50612623223](https://github.com/thupra0/JARVIS/actions/runs/50612623223): 12/12 jobs, Python 3.11–3.14 × 3, 882 full-suite tests per job. Full-history secret scan [50612623210](https://github.com/thupra0/JARVIS/actions/runs/50612623210) passed.

**Test corrections:** first hosted run [50612173504](https://github.com/thupra0/JARVIS/actions/runs/50612173504) found a missing helper import and an incomplete server-side test fixture; corrected. Follow-up [50612269437](https://github.com/thupra0/JARVIS/actions/runs/50612269437) found a stale assertion about the client channel's stop event; corrected in commit `117104f305d337a6827a70965689e645dbeeb778446a9af676b1507933f31bb5`. The corrected code/test checkpoint `3de8a439e0cb32eaff5e66f05620bf77d0a2045cb3520e18806eaa24dce9cff8` passed final hosted Windows safety-core run [50612623223](https://github.com/thupra0/JARVIS/actions/runs/50612623223): 12/12 jobs, Python 3.11–3.14 × 3, 882 full-suite tests per job, including Job Object and AppContainer CI stages. Full-history secret scan [50612623210](https://github.com/thupra0/JARVIS/actions/runs/50612623210) passed.

**Remaining:** real Windows cancellation, driver completion races, service stop latency and native handle cleanup remain open under owner-approved A7 testing. No production readiness is inferred.


## RT-64 — Inbound handler workers could outlive an authenticated session

**Severity: Medium (session isolation / resource exhaustion). Status: Bounded drain API and service fatal-stop gate implemented; hosted Windows CI PASSED; native integration acceptance OPEN.**

**Finding:** Multiplexer close shut down the channel and queued stop sentinels but did not join handler workers. A handler already running could remain alive after `serve_next_connection` returned, while the service accepted a new authenticated session. Repeated stuck handlers could accumulate across sessions.

**Fix:** Add a monotonic-deadline `wait_threads_stopped()` for the reader and inbound workers. After revoking the old connection and closing its channel, the service waits up to five seconds. If drain cannot be proven, it latches fatal shutdown, sets the service stop event and rejects all subsequent sessions on that service instance. No thread is force-killed.

**Regression:** tests cover a blocked handler, a later successful drain, and service refusal to create a second endpoint after a drain timeout. The final code/test checkpoint `7170f0cb3b42debccfa8e1894c471fb8603bccba905286bbbc4075a9bbbc5c15` passed hosted Windows safety-core run [50613696605](https://github.com/thupra0/JARVIS/actions/runs/50613696605): 12/12 jobs, Python 3.11–3.14 × 3, 884 full-suite tests per job. Full-history secret scan [50613696730](https://github.com/thupra0/JARVIS/actions/runs/50613696730) passed. Earlier CI failures were test-fixture corrections, not suppressed.

**Remaining:** an uncooperative Python handler cannot be forcibly stopped; the process-level supervisor and production service lifecycle must handle that case. Native SCM acceptance, same-user flood tests and owner Windows 11 validation remain open.


## RT-65 — Session cleanup ordering and failure handling could leave stale authority

**Severity: High (authorization lifecycle / fail-closed cleanup). Status: Reference cleanup ordering and regression coverage implemented; hosted Windows CI PASSED; production SCM acceptance OPEN.**

**Finding:** The service closed/detached the multiplexer before revoking the old authenticated Executor connection. Handler workers already running could still reach the controller in that interval. In addition, an exception from coordinator detach could bypass later channel close and service-lock release; several cleanup failures did not disable subsequent accepts. New-session setup also ignored the result of the initial Guardian freeze.

**Fix:** Revoke the old connection first. If revocation fails, attempt a local Guardian freeze while the coordinator remains attached. Then independently attempt coordinator detach, multiplexer close, channel/pipe close and bounded worker drain. Any cleanup failure latches fatal shutdown, sets the service stop event and blocks future accepts. Require the initial RUNNING → FROZEN transition to report `applied=True` before proceeding.

**Regression:** tests cover connection-revocation failure, coordinator-detach failure with later cleanup still executed, and initial freeze failure. Corrected checkpoint `e8c5421aa9e8e96b2e505ccb82001ecd93c206f68e7ad3589c996159730473a8` passed hosted Windows safety-core run [50614415251](https://github.com/thupra0/JARVIS/actions/runs/50614415251): 12/12 jobs, Python 3.11–3.14 × 3, 887 full-suite tests per job. Full-history secret scan [50614415240](https://github.com/thupra0/JARVIS/actions/runs/50614415240) passed.

**Remaining:** native service process lifetime, SCM stop behavior, real pipe/worker race acceptance and owner Windows 11 validation remain open. Guardian remains NOT PRODUCTION-READY.


## RT-66 — Partial multiplexer thread startup could leak workers

**Severity: Medium (resource exhaustion / lifecycle cleanup). Status: Constructor cleanup and regression implemented; hosted Windows CI PASSED.**

**Finding:** The multiplexer started worker threads sequentially and then started its reader. If a later `Thread.start()` raised, earlier daemon workers could remain waiting on an object whose constructor failed, leaving the service without a multiplexer reference to drain them.

**Fix:** Track successfully started threads; on startup failure mark the partial object closed, signal closure, close the channel, join every started thread within a bounded second, then re-raise.

**Regression:** force the second worker start to fail and verify the first worker exits and the channel closes. Exact checkpoint `51d9d825ab97fab2ebbb2bd30d8429d0e7b63e473debc65de7bc003a229b9ed3` passed hosted Windows safety-core run [50614581141](https://github.com/thupra0/JARVIS/actions/runs/50614581141): 12/12 jobs, 888 full-suite tests per job. Full-history secret scan [50614581070](https://github.com/thupra0/JARVIS/actions/runs/50614581070) passed.


## RT-67 — Session setup did not revalidate Guardian state after peer synchronization

**Severity: Medium (state/epoch synchronization correctness). Status: Post-sync state guard and regression implemented; hosted Windows CI PASSED.**

**Finding:** The service selected its initial freeze/peer synchronization path from one Guardian snapshot but did not verify that the authoritative state, epoch and runtime identity still matched after synchronization completed. A concurrent transition could leave session setup proceeding from stale state evidence.

**Fix:** After RUNNING → FROZEN, require a fresh snapshot showing FROZEN, an advanced epoch and the same runtime ID. After synchronizing FROZEN or terminal states, require state, epoch and runtime ID to remain unchanged. Abort setup on any mismatch.

**Regression:** a freeze coordinator claims success but the authoritative snapshot remains RUNNING; the service must fail closed. Exact checkpoint `07d5dbf78a8b4b232b8d44640af2e15b4b33c0261789748e167faf70908204fb` passed hosted Windows safety-core run [50614930437](https://github.com/thupra0/JARVIS/actions/runs/50614930437): 12/12 jobs, 889 full-suite tests per job. Full-history secret scan [50614930428](https://github.com/thupra0/JARVIS/actions/runs/50614930428) passed.

**RT-65 follow-up:** connection-revocation failure now attempts a Guardian freeze unconditionally and verifies the post-attempt state is not RUNNING. Regression asserts the freeze attempt. Exact checkpoint `dec846d009516e88cdca7cbe3020fbd2d16cea4d5536cacd9091d501622f256d`; hosted safety-core run [50615385889](https://github.com/thupra0/JARVIS/actions/runs/50615385889) passed 12/12 jobs, Python 3.11–3.14 × 3, 889 full-suite tests per job; full-history scan [50615385909](https://github.com/thupra0/JARVIS/actions/runs/50615385909) passed.


## RT-68 — Generic worker launch used post-return Job Object assignment

**Severity: High (process containment / creator-death window). Status: Deterministic post-return gap fixed in the reference adapter; hosted Windows CI PASSED; production acceptance OPEN.**

**Finding:** The generic `WindowsJobSupervisor.launch()` path created a suspended process with `CreateProcessW`, then called `AssignProcessToJobObject` after the API returned. If Guardian died in that interval, the suspended child could remain outside the Job Object. The AppContainer launch path already used `PROC_THREAD_ATTRIBUTE_JOB_LIST`, but the generic path did not.

**Fix:** Generic launch now supplies `PROC_THREAD_ATTRIBUTE_JOB_LIST` during `CreateProcessW`, registers the original process/thread handles before resumption, verifies `IsProcessInJob` through the retained process handle, and resumes only after verification. Both generic and AppContainer launch paths now use creation-time assignment. A shared failed-launch cleanup helper preserves unresolved process/thread handles for retry. The old generic post-return `AssignProcessToJobObject` call is removed.

**Regression:** `test_generic_launch_uses_creation_time_job_list_before_resume` verifies the attribute, exact Job Object handle, membership check and handle registration all occur before resume. The hosted failure-path harness now injects a negative membership result and verifies the suspended child is terminated, waited and reaped, instead of mocking the removed `AssignProcessToJobObject` call.

**Hosted evidence:** exact code/test checkpoint `1f12fef18fd25af46e96152b6935b03e34d2c0c9aa924961dd0e59d21305cecc` passed [run 1400](https://github.com/thupra0/JARVIS/actions/runs/50626145334): 12/12 Windows/Python jobs, Python 3.11–3.14 × 3, 890 full-suite tests per job. The supervisor adapter, 6-test failure-path harness and AppContainer probes passed. Full-history secret scan [50626145328](https://github.com/thupra0/JARVIS/actions/runs/50626145328) passed.

**Remaining:** creator termination while inside `CreateProcessW`/JOB_LIST remains unresolved. This change does not establish a general API atomicity guarantee, complete descendant accounting, external handle theft/inheritance resistance, or protection against alternate process-creation routes. The generic same-token launch path is not a same-user isolation boundary and must not be used for protected Core/Executor roles; only the AppContainer prototype applies role-specific process/thread DACLs, and it is not production accepted. The supervisor remains unintegrated with GuardianController and the installed SCM service. Owner Windows 11 acceptance and independent human security review remain mandatory. No protected action is enabled; Guardian remains NOT PRODUCTION-READY.
