# Guardian engineering log — 2026-12-11

## Scope of this update

This entry records the backup/recovery addition, correction of the first Windows CI failure, and the expanded verification sequence. It is an engineering record, not a security certification.

## Work completed

- Added `guardian/sqlite_backup.py` with SQLite online backup, full integrity/schema/application-ID validation, temporary same-directory copy and atomic replacement.
- Added backup/restore regression coverage for state and audit preservation, corrupted/unrelated database rejection, compare-and-swap contention with 16 simultaneous writers, and recovery of an unresolved action from a pre-completion backup.
- Corrected the Windows filename regression fixture: the previous fixture contained `?`, which is not a valid Windows filename. The supported test now uses spaces and `#`, both valid Windows filename characters. The initial failure was in the test fixture's attempt to create an invalid Windows path, not in Guardian authorization or the backup helper.
- Updated the backup helper to use URI-encoded SQLite read-only file URIs for paths containing reserved URI characters.
- Added `tools/guardian_smoke_test.py`, which composes focused Guardian controller, capability lifecycle, SQLite persistence/recovery, Executor reference-flow, disabled-assembly and Windows supervisor reference tests.
- Updated `.github/workflows/guardian-policy-tests.yml` to run, in order, the focused backup/recovery tests, Guardian smoke suite, full unittest suite and real Windows Job Object supervisor adapter harness on every Windows/Python matrix job.

## Verification sequence

Run from the repository root in the activated virtual environment:

```powershell
python -m unittest tests.test_guardian_sqlite_backup_recovery -v
python -m unittest discover -s tests -t . -v
python -m tools.windows_job_harness.test_supervisor_adapter
python -m tools.guardian_smoke_test
```

The CI workflow runs the backup suite, smoke suite, full suite and supervisor harness on Python 3.11, 3.12 and 3.13, with three repetitions per version. A workflow is green only when all steps in all nine jobs pass.

## Findings and limitations

- The earlier all-job failure was traced to the test's invalid Windows filename containing `?`. The failure occurred before the backup helper was called.
- The smoke runner exercises reference integrations and fake/in-memory ports. It is not a real Core/Guardian/Executor multi-process smoke test.
- The Job Object harness runs a real disposable child process on the hosted Windows runner, but local Windows 11 execution on the owner's laptop remains a separate verification step.
- Guardian still has no authenticated Windows IPC transport, OS-enforced Core/Executor role identity, production worker isolation, handle-based path/reparse-point defense, production human-authentication adapter, or end-to-end production side-effect adapter.
- SQLite backup is local file backup only. It is not encrypted, off-device, authenticated, anti-rollback or a complete disaster-recovery solution.

## Status

Verification is pending for the workflow triggered by the latest commit. Do not mark Guardian production-ready or begin real desktop automation based solely on this reference implementation.

## Guardian red-team remediation and final verification — 2026-12-11

### Additional defects found and fixed

- Recovery correlation now uses epoch-qualified action keys. A completion in a later epoch cannot erase an earlier unresolved action with a reused request ID.
- GuardianRepository now requires durable unresolved-action history. Startup loads and validates it; missing history fails closed.
- Guardian exposes recovery-pending action keys, refuses RESUME while any prior action outcome is unresolved, and refuses DISENGAGED while a persisted unresolved action remains.
- A definitive missing reservation at the STARTED boundary is closed with a durable ACTION_ABORTED event. Uncertain errors remain unresolved.
- GuardianDispatchLifecycle now binds the same exact ValidatedOperationProposal across authorization, start and finalize; substitution is rejected.
- ShutdownEvidence rejects multiple process identities for the same PID.
- Epoch/revision counter exhaustion now fails closed without leaving an invalid in-memory snapshot.

### Red-team verdict

The complete review is recorded in `docs/GUARDIAN_RED_TEAM_2026-12-11.md`. It includes fixed findings and open production blockers across IPC/role identity, shutdown evidence providers, emergency FREEZE latency, SQLite tamper/rollback protection, backup durability, Windows path/TOCTOU security, process isolation, audit growth/rate limiting and interrupted-shutdown recovery.

### Final hosted Windows verification

Workflow run 48755011330 completed successfully on the latest tested code commit `cf9ff0b`:

- 9/9 Windows jobs passed across Python 3.11, 3.12 and 3.13, with three repetitions per version.
- Focused backup/recovery suite: 8 tests per job (72 executions).
- Guardian integration smoke suite: 113 tests per job (1,017 executions).
- Full JARVIS suite: 410 tests per job (3,690 executions).
- Real disposable Windows Job Object supervisor adapter harness: passed in all 9 jobs.

The workflow runs the focused recovery suite, smoke suite, full suite and Windows process harness in that order. This is hosted Windows CI, not a local run on the owner's Windows 11 laptop.

### Operational status

Guardian remains a tested reference safety core with a disabled default assembly. It is **not ready for operational desktop automation, process launch, or ERP access**. Authenticated IPC, OS-enforced role identity, trusted human/process evidence providers, lock-independent emergency gate closure, authenticated/anti-rollback storage, off-device disaster recovery, isolated worker execution and target-laptop validation remain open.

- RESUME now also requires the live Guardian action registry to be empty. This prevents a consumed-but-still-RESERVED action from surviving FREEZE into a new RUNNING epoch; registry errors fail closed. Regression coverage verifies abort-before-resume.

- Red-team review found the disabled action registry referenced two lifecycle decision enums without importing them. Fixed the imports and added a direct test proving it returns typed fail-closed decisions rather than raising NameError.

## Final verification after latest Guardian fixes

Workflow run 48755650227 passed all 9/9 hosted Windows jobs on Python 3.11, 3.12 and 3.13 (three repetitions each). Every job passed:
- 8 focused backup/recovery tests (72 executions across the matrix).
- 115 Guardian smoke tests (1,035 executions).
- 412 full JARVIS tests (3,708 executions).
- The real disposable Windows Job Object supervisor adapter harness.

This run includes the reserved-action RESUME gate and the typed disabled-action-adapter regression. Hosted CI only; local Windows 11 laptop execution remains outstanding.


## Follow-up diagnosis and expanded matrix — 2026-12-11

- Diagnosed documentation consistency: fixed duplicate red-team finding identifiers. Fixed findings retain RT-01 through RT-08; open blockers now use RT-09 through RT-18.
- Clarified that the earlier nine-job result is historical evidence for Python 3.11, 3.12 and 3.13, not evidence for the expanded matrix.
- Expanded the hosted Windows matrix to Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version (12 jobs).
- Java was deliberately not added: the reviewed repository contains no Java source, Java build descriptor or Java test suite. A Java CI job without Java code would be a meaningless green check.
- The next workflow run must complete before Python 3.14 compatibility or the expanded matrix can be claimed.
- Additional review item: the current controller performs synchronous persistence under its main lock, so emergency FREEZE can wait behind storage I/O. This remains an open high-priority safety/availability issue; no unsafe lock restructuring was attempted without a separately specified linearization and lock-order contract.
- Production readiness remains blocked by authenticated IPC/OS role identity, trusted providers, lock-independent emergency gate closure, authenticated/anti-rollback storage, worker isolation and local Windows 11 validation.



## Expanded Python compatibility verification — 2026-12-11

Hosted Windows workflow [48763897657](https://github.com/thupra0/JARVIS/actions/runs/48763897657) passed all 12 jobs on the current controller documentation/code revision: Python 3.11, 3.12, 3.13 and 3.14, each repeated three times. Each job passed 8 focused backup/recovery tests, 115 Guardian smoke tests, 412 full-suite tests and the real Windows Job Object supervisor adapter harness. Aggregate: 96 backup/recovery test executions, 1,380 smoke-test executions, 4,944 full-suite test executions and 12 real supervisor adapter passes.

The following run adds the previously omitted Windows supervisor failure-path harness (process-creation failure recovery, assignment-failure cleanup, exact exit-code observation, idempotent close, inherited-child containment and partial-initialization cleanup). Its result is recorded in the final verification addendum below: all 12 jobs passed. This CI evidence is hosted Windows, not the owner's local Windows 11 machine.

The repository contains no Java source/build/test project; Java testing is not applicable to this Python implementation. Do not report a Java test pass.


### Additional supervisor failure-path coverage added

- Static diagnosis found `tools/windows_job_harness/test_supervisor_failure_paths.py` was not run by the hosted workflow.
- Added it as a separate Windows CI stage after the real supervisor adapter test. It exercises failed CreateProcess recovery, failed Job Object assignment cleanup/reaping, unexpected process exit code, idempotent close, parent plus inherited child termination, and partial initialization handle cleanup.
- The 12-job run for commit `b7215888` is the authoritative verification for this new stage and is pending at the time of this log entry.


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


## Emergency FREEZE implementation and verification — 2026-12-11

### Implementation

- Added a lock-independent emergency latch set before `freeze()` attempts the controller state lock. The public `action_gate_open` property checks the latch and the non-RUNNING state before locking, so it can report a closed gate while another thread is blocked in synchronous repository I/O.
- Added a second latch check to the serialized action-gate predicate. Capability consumption and action-start paths therefore fail closed when they acquire the state lock after a pending FREEZE.
- Added a dedicated short-held emergency-signal lock and freeze-generation counter. RESUME captures the generation and refuses to commit RUNNING if a new FREEZE request arrived during human authentication.
- The signal lock is released before the controller lock is acquired by FREEZE. RESUME checks the generation under the signal lock while holding the controller lock, but does not hold the signal lock across persistence I/O.
- Added three regression tests: immediate gate closure under controller-lock contention; completed FREEZE followed by explicit RESUME; and FREEZE invalidating an outstanding RESUME authentication challenge.

### Verification

Hosted Windows workflow [48765443597](https://github.com/thupra0/JARVIS/actions/runs/48765443597) completed successfully: **12/12 jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 8 | 96 |
| Guardian integration smoke suite | 118 | 1,416 |
| Full JARVIS unittest suite | 415 | 4,980 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

This was hosted Windows CI, not local Windows 11 laptop execution.

### Remaining limitation

The latch closes the local observable gate immediately, but `freeze()` itself and peer notification can still wait behind the controller lock and persistence I/O. The latch does not terminate in-flight work and does not provide authenticated cross-process FREEZE. RT-11 is partially mitigated, not closed. Guardian remains NOT READY for real desktop automation, process launch or ERP access.


## Windows path lexical hardening and verification — 2026-12-11

### Implementation

- Added `guardian/windows_path_policy.py`, a platform-independent lexical validator used by the Windows supervisor for both executable and working-directory inputs.
- Rejected UNC/device namespaces, ADS, relative and drive-relative paths, `..` traversal, control/invalid Win32 characters, reserved DOS device names, and trailing dots/spaces that can alias a different Win32 name.
- Added seven focused unit tests and wired the validator into `guardian/windows_job.py` before filesystem checks and CreateProcess.

### Verification

Hosted Windows workflow [48766178683](https://github.com/thupra0/JARVIS/actions/runs/48766178683) passed **12/12 jobs** across Python 3.11, 3.12, 3.13 and 3.14, three repetitions per version.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 8 | 96 |
| Guardian integration smoke suite | 118 | 1,416 |
| Full JARVIS unittest suite | 422 | 5,064 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

### Remaining limitation

This is lexical path validation, not handle-bound canonicalization. Parent-directory reparse points, hard links, file identity races, ACLs, and local Windows 11 behavior remain unverified. The Windows supervisor remains standalone and is not a sandbox or production enforcement boundary.


## Windows reparse-point preflight and verification — 2026-12-11

### Implementation

- Added `reject_windows_reparse_points()` to `guardian/windows_path_policy.py`. It walks every component of the already-validated absolute local path using `os.lstat` and rejects `FILE_ATTRIBUTE_REPARSE_POINT` entries.
- Wired the preflight into `WindowsJobSupervisor` for executable and working-directory paths before `Path.resolve()` and process creation.
- Added four tests covering all-component traversal, parent reparse-point rejection, target reparse-point rejection and missing-component fail-closed behavior. The Windows path-policy module now has 11 tests.

### Verification

Hosted Windows workflow [48766947293](https://github.com/thupra0/JARVIS/actions/runs/48766947293) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 8 | 96 |
| Guardian integration smoke suite | 118 | 1,416 |
| Full JARVIS unittest suite | 426 | 5,112 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

### Remaining limitation

This is a path-based preflight, not handle-bound file identity. Replacement after validation, hard links, ACLs and local Windows 11 behavior remain unverified. The supervisor remains standalone and is not a sandbox or production enforcement boundary.

## Deep red-team follow-up: action epoch correlation, FREEZE race, backup path reparse checks — 2026-12-11

### Findings and fixes

1. **Cross-epoch action completion was not durably correlated to its original start.** A terminal record after FREEZE/DISENGAGE necessarily commits in the new Guardian state epoch. The old recovery scan matched terminal records by that event epoch, leaving a legitimately completed earlier-epoch start unresolved after restart. Added optional validated AuditEvent.action_epoch; the controller writes the original state_epoch on start/abort/completion lifecycle records. SQLite schema version advanced from 1 to 2, with a transactional v1 migration that adds a nullable action_epoch column. New records correlate by (action_epoch, request_id). Legacy ambiguous records are not guessed complete; they remain unresolved. Tests cover cross-epoch terminal completion and conservative v1 migration.
2. **Action-gate property race during emergency FREEZE.** The property could pass its initial lock-free latch check, then FREEZE could set the latch before the property acquired the controller lock. The property now reuses _action_gate_open_locked() under the lock, which checks the latch again. Added a deterministic interleaving regression test.
3. **SQLite backup path validation missed parent reparse points.** It now inspects each existing parent component and any existing destination leaf with lstat, rejecting symbolic links and Windows reparse points. Added simulated parent/leaf reparse tests. This is not handle-bound and does not eliminate replacement races.

### Hosted verification

Workflow [48773380635](https://github.com/thupra0/JARVIS/actions/runs/48773380635) passed **12/12 hosted Windows jobs** across Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 10 | 120 |
| Guardian integration smoke suite | 121 | 1,452 |
| Full JARVIS unittest suite | 432 | 5,184 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

This is hosted Windows CI, not the owner's laptop. The code remains a reference implementation, not a production security boundary. Authenticated OS IPC, role identity, anti-tamper/anti-rollback storage, handle-bound process identity, restricted worker tokens, bounded cross-process FREEZE, production evidence providers, and manual interrupted-shutdown reconciliation remain open.

## Final FREEZE-boundary and dangling reparse-point verification — 2026-12-11

- Extended FREEZE serialization: capability reservation via run_if_current and the final RESERVED-to-STARTED registry transition now hold the short emergency-signal lock while checking the latch. FREEZE sets the latch under that lock and releases it before acquiring the controller lock. This orders the in-process reservation/start boundaries against FREEZE without holding the signal lock across repository I/O.
- Added deterministic regression tests proving a FREEZE signal prevents capability reservation and prevents the final STARTED transition if it wins the signal lock.
- Backup/restore validation now calls lstat on the destination leaf even when exists()/is_symlink() would both report false, detecting dangling reparse-point entries. Added a regression test for this case.

### Final hosted verification

Workflow [48774101355](https://github.com/thupra0/JARVIS/actions/runs/48774101355) passed **12/12 Windows jobs** across Python 3.11–3.14, three repetitions each.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 11 | 132 |
| Guardian integration smoke suite | 124 | 1,488 |
| Full JARVIS unittest suite | 435 | 5,220 |
| Real Windows Job Object adapter | Pass | 12 passes |
| Windows Job Object failure-path harness | 6 | 72 |

Hosted Windows only; no claim of local Windows 11 execution. Guardian remains NOT READY for real desktop automation or ERP access.


## Unicode Windows path alias hardening — 2026-12-11

- Red-team review found that the Windows launch-path validator treated Unicode alphabetic drive prefixes as valid and did not reject Unicode bidi/zero-width format controls or lone surrogates. The reserved DOS device-name list also omitted COM¹/²/³ and LPT¹/²/³ aliases.
- Required a literal ASCII drive letter, rejected Unicode categories Cc/Cf/Cs in path strings, and added the superscript device aliases.
- Added regression tests for Kelvin-sign and accented drive confusables, bidi/zero-width/surrogate input, superscript device names, and acceptance of ordinary Unicode path components.
- The Windows path policy now has 14 tests. These tests will run as part of the full Python 3.11–3.14 Windows matrix, three repetitions per version.
- Remaining: lexical checks do not bind a path to a file handle, validate signatures/ACLs, or eliminate path replacement races. Local Windows 11 verification remains required.



## Final Unicode path alias red-team and four-version test matrix — 2026-12-11

### Changes
- Require literal ASCII drive letters, reject Unicode Cc/Cf/Cs characters in Windows process-launch paths, and reject superscript DOS device aliases COM¹/²/³ and LPT¹/²/³.
- Added regression tests for Kelvin-sign/accented drive confusables, bidi/zero-width/surrogate characters, superscript device aliases, and ordinary Unicode filenames.
- Added RT-23 to the red-team report and updated the readiness matrix.

### Verification
Hosted Windows workflow [48777859728](https://github.com/thupra0/JARVIS/actions/runs/48777859728) passed **12/12 jobs**: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.

| Stage | Per job | Across 12 jobs |
|---|---:|---:|
| SQLite backup/recovery | 11 | 132 |
| Guardian integration smoke suite | 124 | 1,488 |
| Full JARVIS unittest suite | 438 | 5,256 |
| Windows Job Object adapter | Pass | 12 passes |
| Windows supervisor failure-path harness | 6 | 72 |

All four Python versions ran the complete unittest suite and the Guardian smoke test. Hosted Windows only; local Windows 11 validation remains outstanding. Production Guardian/Executor blockers remain open.


## Guardian/Core static security boundary — 2026-12-11

- Added `tests/test_guardian_static_boundary.py` to extend the Executor's AST regression pattern to Guardian authority modules and Core's pure task-graph validator.
- The test rejects process/network imports and dynamic execution calls in the authority modules, confines ctypes imports to the dedicated Windows Job Object adapter, and verifies the built-in Guardian assembly remains FROZEN, action-gate-closed and queue-empty.
- Added an explicit named CI step before the full test suite; the full unittest discovery also runs these tests.
- This is a regression tripwire only. It does not create a process boundary or prove resistance to malicious/obfuscated code. Authenticated IPC, OS identity separation and production isolation remain unresolved.


## Authenticated IPC framing concurrency regressions — 2026-12-11

- Added parallel send testing (128 messages / 16 worker threads) to assert unique sequence allocation and correct ordered decode.
- Added a simultaneous replay race: two decoder threads contend for the same frame; exactly one must accept it and the other must reject with `SEQUENCE_MISMATCH`.
- Added a separately named Windows CI stage for authenticated framing and deterministic parser fuzz tests.
- This validates in-process framing synchronization only. A real authenticated Windows IPC transport, trusted key bootstrap, peer token verification, role identity and Guardian authorization bridge remain unimplemented.


## Final RT-24 / RT-25 hosted verification — 2026-12-11

Workflow [48779785398](https://github.com/thupra0/JARVIS/actions/runs/48779785398) passed all 12 Windows jobs across Python 3.11–3.14, three repetitions each.

Per job: 11 backup/recovery tests, 124 Guardian smoke tests, 17 authenticated protocol/fuzz tests, 3 Guardian/Core static-boundary tests, 443 full-suite tests, Windows Job Object adapter pass and 6 supervisor failure-path tests.

Aggregate: 132 backup/recovery, 1,488 smoke, 204 authenticated framing/fuzz, 36 static-boundary, 5,316 full-suite, 12 adapter and 72 failure-path executions. The full suite includes the new parallel send sequence and concurrent replay-race regressions.

Tested code/workflow SHA: `ac6f3ebb36fedd2ced43ca0d0a7d91f329b2095096debbc3b5121bfa2a5f788f`. Documentation-only commits followed. Hosted Windows only; no claim of local Windows 11 validation or production IPC/OS security readiness.


## Owner-approved same-user attacker threat model — 2026-12-11

- Owner explicitly answered **yes**: JARVIS must defend against malicious software already running under the same standard Windows user account.
- Updated `OWNER_REVIEW.md §F1` from OPEN to an accepted owner decision.
- Recorded the decision in `DECISIONS.md §9`, including explicit limitations: local administrator, kernel compromise and arbitrary code execution inside Guardian remain out of scope for this initial user-mode threat model.
- Updated the Guardian IPC threat model and role-identity options. A shared SID, PID, path, claimed role, shared secret known to Core, or inherited handles alone are not sufficient.
- OS-enforced role isolation is now a hard precondition for protected automation. AppContainer identities or a separate restricted identity plus narrow interactive broker remain candidates; no candidate is declared implemented or production-ready.
- No elevated Guardian by default. Any elevated broker must be narrowly scoped and separately reviewed.
- **Status:** owner decision recorded; implementation and adversarial proof remain outstanding.


## OS-enforced identity architecture spike — 2026-12-11

- Inspected the current role-identity options, Guardian IPC threat model, controller, process-supervision contract, Windows Job Object adapter, project rules and CI workflow at 2a73777d48a87032baf5602b89e1e7f8489cc30171b336341423e919478bfa88.
- Confirmed there is no Windows IPC server/client, service host, AppContainer launcher, peer-token verifier, or role-specific OS identity implementation in the current tree.
- Chose a concrete engineering direction for prototyping: Guardian as a restricted virtual-account Windows service; Core and Executor as distinct AppContainer principals; a narrow untrusted per-user broker for interactive operations.
- This is not production implementation and does not close the same-user threat requirement. The owner must still approve the one-time service installation/runtime privilege model in OWNER_REVIEW.md §F2.
- Microsoft platform references reviewed: AppContainer process launch via SECURITY_CAPABILITIES / PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES; restricted service SID configuration; named-pipe explicit DACL requirements; process object access rights.
- No code or runtime behavior was changed in this spike. No Windows identity claims or tests are reported as passing.
- Next implementation task: build a disposable native Windows identity/ACL probe and service/AppContainer launcher spike, then test denial cases before wiring any production Guardian IPC.
- CI status is unchanged: the last passing code/workflow run is 48779785398 on SHA ac6f3ebb36fedd2ced43ca0d0a7d91f329b2095096debbc3b5121bfa2a5f788f; the current docs-only HEAD is not newly tested.

## AppContainer identity probe implementation — 2026-12-11

- Added tools/windows_identity_harness/appcontainer_probe.py. It creates or derives two disposable per-user AppContainer profiles, launches harmless whoami processes using SECURITY_CAPABILITIES and PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, then inspects the actual child tokens for distinct package SIDs and Low integrity.
- Added a dedicated Windows CI step in guardian-policy-tests.yml. The first hosted run is queued; no pass is claimed yet.
- The probe does not test Guardian service identity, process-object DACL denial, cross-AppContainer OpenProcess/handle-duplication denial, named-pipe ACLs, or broker security. It is only the first OS-token proof point.
- No production process launch path uses this probe. No protected automation is enabled.

## AppContainer identity probe hosted verification — 2026-12-11

Workflow 48783930240 completed successfully: **12/12 Windows jobs passed** across Python 3.11, 3.12, 3.13 and 3.14, three repetitions each. The new AppContainer probe step passed in all 12 jobs. Tested code/workflow SHA: 3f51e7a6909d0908fa2c891418855e1d9821e1bba09239bd68b3298c8b0e5a84.

This confirms that on the hosted Windows runner the probe can create/derive two distinct AppContainer profiles, launch harmless child processes with the AppContainer security-capabilities attribute, and observe distinct package SIDs plus Low integrity. It does **not** prove process-object ACL denial, same-user malware resistance, Guardian service isolation, IPC ACLs, or broker safety. Local Windows 11 validation remains outstanding. Later commits after this tested SHA are documentation-only.

## Windows named-pipe peer-token verifier prototype — 2026-12-11

- Added guardian/windows_identity.py. It obtains the connected named-pipe client's impersonation token using ImpersonateNamedPipeClient + OpenThreadToken, reads the token's user SID, AppContainer package SID, AppContainer flag and integrity RID, and always attempts RevertToSelf before returning.
- Added strict comparison against Guardian-provisioned expected user/package SIDs and requires Low integrity. Caller-supplied PID, role label, path or SID is not used as identity evidence.
- Added tests/test_guardian_windows_identity.py for fail-closed contracts and wrong-user, wrong-package, non-Low-integrity and invalid-handle cases. Added a static boundary check and a focused Windows CI step.
- This is a peer-token inspection primitive, not a complete named-pipe server. Pipe creation, explicit DACL, local-only enforcement, server authentication to clients, session key provisioning, connection lifecycle, and process/service DACL isolation remain unimplemented. It is not yet wired to GuardianController and must not be treated as production IPC.
- Initial CI status is pending. The API path must be validated on hosted Windows and on the owner's Windows 11 machine before integration.

## Explicit named-pipe endpoint primitive — 2026-12-11

- Extended guardian/windows_identity.py with a protected SDDL DACL builder and a native CreateNamedPipeW wrapper.
- The endpoint is restricted to SYSTEM and the provisioned Guardian service SID for full access, plus one exact Core/Executor AppContainer package SID for generic read/write. No interactive-user or broad authenticated-user ACE is added.
- The wrapper requires the reserved local pipe namespace, sets PIPE_REJECT_REMOTE_CLIENTS, uses FILE_FLAG_FIRST_PIPE_INSTANCE to fail on pre-existing/squatted endpoints, uses message mode, limits to one instance, disables handle inheritance, and bounds buffers.
- Added tests for DACL shape, role SID separation, invalid endpoint names, buffer limits, and a Windows-only native creation/duplicate-first-instance test. Static checks assert the ACL and anti-remote/anti-squatting flags.
- This still is not a complete server: no ConnectNamedPipe/ReadFile/WriteFile framing loop, client handshake, server identity verification, key bootstrap, request dispatch, disconnect/reconnect policy or GuardianController integration. The expected service SID and AppContainer SID must come from protected provisioning. Do not expose actions.

## Bounded named-pipe connection lifecycle — 2026-12-11

- Changed Guardian pipe instances to overlapped mode and added connect_guardian_named_pipe() using ConnectNamedPipe, an event, WaitForSingleObject, CancelIoEx and GetOverlappedResult.
- Connection wait is bounded to 1–120,000 ms (default 5 seconds). Timeout cancellation waits for the overlapped operation to finish before closing its event, and handles the connect-vs-timeout race conservatively. A client that wins the race is treated as connected and must still pass peer-token verification.
- Added a Windows-only native timeout test plus strict timeout contract tests and static checks.
- Still missing: overlapped bounded ReadFile/WriteFile, frame size enforcement at transport boundary, actual client connect-and-token verification end-to-end, server authentication, key provisioning, connection concurrency policy, and controller dispatch.

## Named-pipe DACL and impersonation red-team corrections — 2026-12-11

- Microsoft documentation review found that FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE for named pipes. The previous client ACE used generic read/write and therefore granted more authority than intended.
- Replaced the client ACE with explicit 0x00100003 (SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA), excluding FILE_CREATE_PIPE_INSTANCE. Added a unit assertion and static regression guard against generic GRGW.
- Microsoft documentation also specifies that ImpersonateNamedPipeClient uses the security context associated with the last message read. Updated the adapter contract and added a bounded fixed HELLO read-before-impersonation helper. No request may be dispatched before that first-message identity check.
- AppContainer-to-full-trust-service named-pipe compatibility and namespace/session behavior remain a required Windows integration test; do not infer it from pipe creation alone.

## Stronger same-user role identity correction — 2026-12-11

- Red-team review identified that an AppContainer package SID is not a secret credential. A same-user attacker may be able to create or launch a process under the same AppContainer profile. Distinct AppContainer SIDs alone therefore cannot be accepted as the primary role-authentication boundary against the approved same-user malware threat.
- Revised engineering direction: Guardian, Core and Executor should be separate Windows services under separate virtual service accounts (NT SERVICE\JARVISGuardian, NT SERVICE\JARVISCore, NT SERVICE\JARVISExecutor), each configured with SERVICE_SID_TYPE_RESTRICTED and least-privilege service/object DACLs. AppContainer remains optional defense-in-depth for service child processes, not the sole proof of role identity.
- Added Windows service-peer token inspection: the impersonated named-pipe token must have the expected service SID as its user SID, include it in TokenGroups, and include it in TokenRestrictedSids. A same-user interactive process cannot satisfy that merely by claiming a role string or package SID.
- Added contract tests for valid service identity, wrong user, missing enabled service SID and missing restricted SID. Native service installation/token evidence remains outstanding; no actual service is installed by this repository change.
- This requires one-time administrator installation/configuration and owner approval of the service privilege/deployment model (OWNER_REVIEW.md §F2 remains OPEN). Guardian runtime must not be LocalSystem or an administrator.

## OS-assigned service SID resolution — 2026-12-11

- Added lookup_nt_service_sid(), which resolves NT SERVICE\\<service-name> through LookupAccountNameW and validates the returned NT SERVICE domain and S-1-5-80 service SID shape. It does not derive or invent service SIDs.
- Added invalid-name tests and a Windows-only lookup test against the built-in EventLog service. This verifies the account-to-SID API path, not JARVIS service installation or token restrictions.

## Restricted service SID configuration helper — 2026-12-11

- Added query_service_sid_type() using QueryServiceConfig2W and configure_jarvis_service_sid_restricted() using ChangeServiceConfig2W.
- The setter is allowlisted to JARVISGuardian/JARVISCore/JARVISExecutor, refuses to change a running service, sets SERVICE_SID_TYPE_RESTRICTED (3), verifies the stored configuration, and never starts/stops a service.
- Added a read-only EventLog service query test and contract tests that reject non-JARVIS targets. No JARVIS service was installed or modified.
- The service binaries, account assignment, service-object DACL, process DACL, service launch/stop recovery and real token verification remain unimplemented.


## Full Windows identity/IPC verification and log reconciliation — 2026-12-11

- Reviewed the current `guardian/windows_identity.py`, its focused tests, the full workflow and hosted job logs.
- Confirmed implemented primitives: service SID lookup and restricted-SID configuration; service DACL inspection/locking helper; protected local named-pipe creation; explicit client data-I/O mask excluding pipe-instance creation; bounded overlapped connect/read/write; fixed HELLO ordering; AppContainer and restricted-service peer token verification.
- Corrected the module docstring, which still claimed the adapter did not create pipes or set DACLs.
- Updated the ADR and readiness matrix to distinguish existing primitives from missing production integration and to supersede stale historical status text.
- Latest workflow [48787243421](https://github.com/thupra0/JARVIS/actions/runs/48787243421), tested SHA `f67f4768961a3bc97284938392846b121961e43d0224b26941e1e9f967f1a768`: 12/12 Windows jobs passed, Python 3.11–3.14, three repetitions each.
- Per job: 11 backup/recovery, 124 Guardian smoke, 17 authenticated framing/fuzz, 4 static boundary, 27 Windows identity/pipe, 471 full-suite tests, Job Object adapter harness, 6 supervisor failure-path tests and AppContainer identity probe.
- Aggregate full-suite executions: 5,652. Focused stages overlap with full unittest discovery and are not added to this figure.
- This run tests the prototype primitives, not installed JARVIS services or same-user access-denial enforcement. No JARVIS service was installed or modified. Local Windows 11 validation remains outstanding.
- Production verdict remains NOT READY. No automation gate was opened.


## Full-suite verification after IPC status reconciliation — 2026-12-11

- Added a repository-wide `compileall` CI stage covering `guardian`, `core`, `executor`, `protocol`, `tests` and `tools` before full unittest discovery.
- Hosted Windows workflow [48787687480](https://github.com/thupra0/JARVIS/actions/runs/48787687480) passed **12/12 jobs** on tested SHA `1211b0bba1f3074b85e388485a9e7b2b80e1913c93af63138f29540cd682698f`.
- Matrix: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.
- Every job passed: 11 backup/recovery tests; 124 Guardian smoke tests; 17 authenticated protocol/fuzz tests; 4 static-boundary tests; 27 Windows identity/pipe tests; repository-wide Python compilation; 471 full-suite tests; Windows Job Object adapter harness; 6 supervisor failure-path tests; disposable AppContainer identity probe.
- Aggregate: 5,652 full-suite test executions (471 × 12), 132 backup/recovery, 1,488 smoke, 204 authenticated protocol/fuzz, 48 static-boundary, 324 Windows identity/pipe, 72 supervisor failure-path, 12 adapter passes and 12 AppContainer probe passes. Focused suites overlap with full discovery and are listed separately only to show explicit workflow stages.
- This run validates the code and workflow on hosted Windows. It does not validate installed JARVIS services, service/process DACL enforcement, same-user access denial, production session-key provisioning, authenticated IPC/controller integration, or local Windows 11.
- No JARVIS services were installed or modified. F2 remains OPEN. The default assembly remains disabled. Production verdict remains NOT READY.


## Service SID access-check attribute red-team correction — 2026-12-11

- A deeper review found that `_token_group_sid_strings()` treated SID presence in `TokenGroups` as enabled membership. This was insufficient: Windows access checks ignore ordinary group SIDs without `SE_GROUP_ENABLED`; deny-only SIDs cannot grant access.
- Updated the parser to retain only TokenGroups entries with `SE_GROUP_ENABLED (0x00000004)` for the service-role group check. Kept `TokenRestrictedSids` parsing separate because restricting SIDs participate in the restricted token's second access check and are not ordinary TokenGroups entries.
- Added regression tests proving a deny-only service SID is rejected as enabled membership and an enabled service SID is retained.
- Corrected the Windows identity module's top-level description to match its actual pipe/service-DACL primitives and clearly state what it still does not implement.
- Microsoft references: [TOKEN_GROUPS](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_groups) and [SID Attributes in an Access Token](https://learn.microsoft.com/en-us/windows/win32/SecAuthZ/sid-attributes-in-an-access-token).
- Commits: source `bf7abb6`; regression tests `6f9a6d7`. Hosted CI and native Windows validation are pending; no passing result is claimed yet.
- Production verdict remains NOT READY. No service deployment or automation gate was enabled.


## Pending-launch termination coverage correction — 2026-12-11

- Red-team review found `WindowsJobSupervisor.terminate_all()` waited only for processes already in the Job Object. Failed launches retained in `_pending_cleanup` may not belong to that Job Object, so the method could report all exited while an unassigned process remained alive.
- Updated `terminate_all()` to explicitly request termination by each retained pending process handle and wait for both normal and pending process handles. A failed TerminateProcess call is not itself treated as proof of liveness or exit; the retained-handle wait is authoritative.
- Added a mocked Windows regression test covering timeout (must return false) and subsequent signaled exit (may return true).
- Commits: supervisor source `0fa1bea`; regression test `ddf67d1`. Hosted Windows CI is pending; no passing result is claimed yet.
- Production readiness remains NOT READY; the supervisor is still standalone and is not integrated into Guardian authorization.


## Worker launch environment and object-DACL red-team blockers — 2026-12-11

- **RT-35:** `WindowsJobSupervisor.launch()` passes a NULL `lpEnvironment` to CreateProcessW, inheriting the entire supervisor environment. This may disclose parent-only secrets and runtime/debug configuration to workers. A versioned role-specific environment allowlist and explicit Unicode environment block are required.
- **RT-36:** process and thread SECURITY_ATTRIBUTES are both NULL. Windows supplies default security descriptors based on the creator token; the adapter does not inspect or set resulting process/thread DACLs. The same-user threat model requires actual ACL capture and adversarial OpenProcess/thread-access tests before claiming isolation.
- Microsoft references: [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) and its documented default security descriptor/environment behavior.
- These are recorded as open architecture/deployment blockers, not silently papered over with guessed ACLs or an unreviewed environment allowlist. The service identity that owns worker creation must be resolved first.
- Production verdict remains NOT READY; no automation gate was opened.


## Verification after RT-33 / RT-34 code corrections — 2026-12-11

- The first hosted attempt exposed a test-fixture error in the new native token-buffer tests: the mocked value was a ctypes Structure rather than the byte buffer returned by GetTokenInformation. The implementation was not relaxed; the test fixture was corrected to provide a real ctypes string buffer.
- Hosted Windows workflow [48799260645](https://github.com/thupra0/JARVIS/actions/runs/48799260645) then completed successfully: **12/12 jobs passed** on tested commit `98a5c727d39cfa3d1b97cf5afd6e455fd7f74e15caeb9945af4945feb2e9b9f4`.
- Matrix: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.
- Per job: 11 backup/recovery tests; 125 Guardian smoke tests; 17 authenticated protocol/fuzz tests; 4 static-boundary tests; 29 Windows identity/pipe tests; repository-wide compileall; 474 full-suite tests; Windows Job Object adapter harness; 6 supervisor failure-path tests; AppContainer identity probe.
- Aggregate: 5,688 full-suite executions (474 × 12), 132 backup/recovery, 1,500 smoke, 204 authenticated framing/fuzz, 48 static-boundary, 348 Windows identity/pipe, 72 supervisor failure-path, 12 Job Object adapter passes and 12 AppContainer probe passes. Focused stages overlap full discovery.
- This hosted run verifies the enabled TokenGroups filter and pending-launch termination accounting. It does not validate real JARVIS service identities, same-user process/service ACL denial, sanitized environment inheritance, server authentication, production IPC/controller integration or local Windows 11 behavior.
- Documentation-only commits after the tested code SHA record RT-35/RT-36. Main remains untouched. Default assembly remains disabled; production verdict remains NOT READY.


## Impersonation revert fail-stop review — 2026-12-11

- Microsoft documentation states that if `RevertToSelf()` fails, the application continues running in the client's security context and should shut down.
- Current `inspect_named_pipe_client()` and `inspect_named_pipe_service_client()` raise `REVERT_TO_SELF_FAILED`, but do not terminate the hosting process. A caller that catches the exception could reuse an impersonating thread or continue service operation under the client context.
- Recorded RT-37 as a Critical open blocker. Production host must fail-stop the entire service process and rely on SCM recovery; no subsequent request may be dispatched.
- Reference: [Microsoft RevertToSelf](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself).
- No unsafe process-exit behavior was inserted into this low-level library without the production service-host design. The fail-stop contract must be implemented and integration-tested with the service host.


## Bounded overlapped-I/O cancellation review — 2026-12-11

- The pipe helpers wait up to the configured event timeout, call `CancelIoEx`, then wait with `GetOverlappedResult(..., TRUE)`.
- Microsoft documents that CancelIoEx marks requests for cancellation but does not wait for completion and cannot guarantee every underlying operation is cancellable. GetOverlappedResult with `bWait=True` waits until completion. Therefore the initial event timeout does not by itself prove a hard upper bound on the full helper call.
- Recorded RT-38 as a High availability/shutdown-reliability blocker. Use a bounded completion wait such as GetOverlappedResultEx; if the operation remains pending, retain kernel-referenced state and fail-stop the service rather than freeing the OVERLAPPED/event/buffer or reusing the worker.
- References: [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex), [Canceling Pending I/O Operations](https://learn.microsoft.com/en-us/windows/win32/fileio/canceling-pending-i-o-operations), [GetOverlappedResultEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex).


## Offline restore coordination gap — 2026-12-11

- `restore_verified_backup()` documents that Guardian must be stopped before restoring over its active database, but the helper itself does not prove service STOPPED, process exit, absence of open writers, or exclusive restore ownership.
- Recorded RT-39 as a High production blocker. A production restore coordinator must stop the service, verify process exit, acquire an exclusive restore lock, restore and revalidate the database, advance protected anti-rollback state, and restart FROZEN/recovery-required.
- Existing atomic-replacement and integrity tests do not establish safe restore while a live Guardian or another writer exists.
- Production readiness remains NOT READY.


## Verification after impersonation fail-stop contract clarification — 2026-12-11

- Updated the Windows identity adapter docstring/comment to state the actual Microsoft requirement: if `RevertToSelf()` fails, the process continues in the client context and the hosting process must shut down.
- Hosted Windows workflow [48799890237](https://github.com/thupra0/JARVIS/actions/runs/48799890237) passed **12/12 jobs** on code/documentation commit `962cc94600b7cc5668157ddcaa0fa3ee6bb32281e44d448bdffdb1a54cf65fcd`.
- This run repeated the 474-test full suite and all focused stages across Python 3.11–3.14, three repetitions each. It is a regression/compile confirmation only; it does not implement process-fatal handling in a production service host.
- RT-37, RT-38 and RT-39 remain open. No production service host or restore coordinator exists. Default assembly remains disabled.


## 16. Worker environment inheritance removed — RT-35 — 2026-12-11

- Code correction: worker launches now pass an explicit Unicode environment block and set CREATE_UNICODE_ENVIRONMENT. Omitting the environment passes an empty block, not the supervisor's environment.
- Callers must explicitly select every variable a worker needs; secrets and debug variables are not silently inherited.
- Validation rejects non-dict input, empty/invalid names, '=' in names, NULs, invalid UTF-16, case-insensitive duplicate names and blocks exceeding the Windows limit.
- Regression coverage added for sorting/termination, empty default, malformed values, duplicate casing, invalid Unicode, size limits and the actual CreateProcessW environment pointer/flag.
- Hosted Windows workflow [48804139680](https://github.com/thupra0/JARVIS/actions/runs/48804139680) passed **12/12 jobs** on tested source/test SHA `185065af6cf8b41d9b7503166265ced19047037fed575d311200b347544ef118`.
- Python 3.11–3.14, three repetitions each; 478 full-suite tests passed in every job (5,736 full-suite executions total), along with compileall, Job Object adapter, six supervisor failure-path tests and AppContainer identity probe.
- Explicit caller-provided values can still be unsafe or secret-bearing. A role-specific allowlist and service identity policy remain required before production. Hosted CI does not test the actual deployed JARVIS service or the owner's Windows 11 machine.
- RT-35 is partially mitigated; production readiness remains NOT READY.


## 17. Native worker environment-isolation verification — RT-35 — 2026-12-11

- Extended the real Windows Job Object harness to set a secret-like sentinel in the parent environment, launch a child with only explicit JARVIS_ALLOWED and SystemRoot values, and require the child to confirm the allowed value is present and the parent sentinel is absent.
- The harness restores the parent's sentinel value even if supervisor cleanup raises.
- Workflow [48804651525](https://github.com/thupra0/JARVIS/actions/runs/48804651525) passed **12/12 Windows jobs** on tested code/workflow SHA `81914e85edf0225e51345ec2feffc1039d6f92fff38755f7df9c03a100751aa2`.
- Matrix: Python 3.11–3.14, three repetitions each; 478 full-suite tests passed per job (5,736 full-suite executions), compileall passed, the real Job Object adapter passed, six supervisor failure-path tests passed, and the AppContainer identity probe passed.
- This is hosted Windows evidence for explicit child environment behavior. It is not a deployed JARVIS service test, not a proof of role-specific secret policy, and not local validation on the owner's Windows 11 laptop.
- RT-35 remains partially mitigated; production readiness remains NOT READY.


## 18. DISENGAGED recovery path — initial implementation — 2026-12-11

- Owner explicitly approved policy A: one dedicated, permanent master recovery password.
- Added typed DisengagedRecoveryEvidence and DisengagedRecoveryCoordinator contracts. Recovery evidence is bound to the exact DISENGAGED epoch and requires all old workers stopped, launch gate closed, action reconciliation/no unresolved actions, storage integrity and anti-rollback checks, old capability invalidation, fresh Core and Executor identity establishment, and peer reauthentication.
- Added HumanAuthorizationVerifier.verify_disengaged_recovery() as a separate authorization operation. It is not the ordinary FROZEN resume verifier.
- Added GuardianController.recover_disengaged(master_password=...). A successful attempt commits DISENGAGED -> FROZEN only, advances the epoch, leaves startup recovery required, clears notification readiness and requires the existing independent FROZEN resume authorization/peer handshake before RUNNING.
- Added focused tests for successful recovery-to-FROZEN, denied password, incomplete evidence, unresolved actions, provider failure, wrong source state and malformed credential input.
- **Important implementation boundary:** the repository currently has no production master-password enrollment/storage/verifier, no durable lockout/rate-limit adapter, and no production implementation of DisengagedRecoveryCoordinator. These are not faked. The new method fails closed when the coordinator is absent. The credential provider must store only a salted password hash in protected OS-backed storage, enforce durable throttling/lockout and audit attempts without logging the password.
- The evidence object is a typed contract, not proof by itself. Until trusted Windows process/service/identity/storage adapters actually produce it and are adversarially tested, this is an orchestration seam, not a production recovery capability.
- Hosted workflow for the new recovery tests is pending at time of this entry: https://github.com/thupra0/JARVIS/actions/runs/48807279875. No pass is claimed yet.
- Operational verdict remains **NOT READY**.


## 19. Master recovery password KDF and adversarial tests — 2026-12-11

- Added `guardian/recovery_password.py`: fixed-parameter standard-library scrypt v1 hashing (N=32768, r=8, p=1), random 128-bit salt, 256-bit derived key, strict versioned record parser and constant-time digest comparison.
- Added a verifier adapter that refuses non-DISENGAGED snapshots, reserves attempts through a durable attempt-guard port, reads the encoded hash through a protected credential-store port, and clears failure state only after successful verification. Storage/guard errors fail closed.
- Added eight focused tests covering unique salts, correct/wrong passwords, malformed records, enrollment input validation, attempt guard use, wrong-password attempt accounting, lockout before store access, storage errors and wrong-state denial.
- No password or hash was committed. No concrete protected credential store, durable lockout backend, enrollment CLI/UI or HumanAuthorizationVerifier wiring exists yet. Those are explicit production blockers, not silently substituted by an ordinary file or SQLite database.
- The previous recovery-only full suite passed 489 tests on Windows across the 12-job matrix at SHA `84be6cd0932396f877351dec23e7c3fd626ac7d412ae8e57d9bc128b709ba69f`; the scrypt additions require their own subsequent matrix run before acceptance.


## 20. Separate authorization composition and additional negative tests — 2026-12-11

- Added `CompositeHumanAuthorizationVerifier`: normal resume and DISENGAGE confirmation delegate to the existing UI/auth provider; only DISENGAGED recovery reaches the scrypt master verifier.
- Added tests proving the three authorization paths remain separate, truthy non-boolean attempt-guard responses are rejected, and failure to durably clear lockout after a correct password still denies recovery.
- The current Windows matrix for the composition and extra attack tests is running; no result claimed until complete.
- Protected credential storage, durable attempt guard, enrollment UI/CLI and real Windows recovery evidence provider remain open blockers.


## 21. Final DISENGAGED recovery code matrix — 2026-12-11

- Workflow [48808504837](https://github.com/thupra0/JARVIS/actions/runs/48808504837) passed **12/12 Windows jobs** on tested code/test SHA `6f0b8224f10973b16a36af59a0587a3d8f6451a52f961a45f9d4b6ba6e1d4a5b`.
- Matrix: Python 3.11–3.14, three repetitions each. Each job passed the full **500-test** suite (6,000 full-suite executions total), focused backup/recovery tests, Guardian smoke test, authenticated IPC fuzz/concurrency/replay tests, static boundary tests, Windows pipe identity tests, compileall, real Job Object adapter, supervisor failure-path tests and AppContainer identity probe.
- Recovery-focused tests cover separate authorization composition, scrypt salt/hash verification, malformed credential records, lockout gate behavior, attempt-guard truthiness rejection, lockout-reset failure, wrong state, denied credentials, incomplete/stale evidence, unresolved actions, provider failures and commit failure.
- This is hosted Windows CI, not proof of a deployed service, protected credential store, durable lockout adapter, real process/identity evidence provider or owner-laptop behavior.
- RT-40 remains OPEN. Production readiness remains **NOT READY**.


## 22. Final recovery concurrency/audit verification — 2026-12-11

- Added a single-flight lock so concurrent DISENGAGED recovery attempts cannot race credential verification, evidence collection or the final state commit. A second simultaneous request returns `DISENGAGED_RECOVERY_ALREADY_IN_PROGRESS` without invoking authentication or evidence collection.
- Successful master authentication is now durably audited as `DISENGAGED_RECOVERY_AUTHORIZED` before evidence collection. The evidence provider receives a fresh snapshot after that audit revision change. Audit failure prevents evidence collection and recovery.
- Updated the controller lifecycle contract to clarify that DISENGAGED remains terminal for ordinary resume; only the explicit master recovery path can move it to FROZEN.
- Workflow [48810856661](https://github.com/thupra0/JARVIS/actions/runs/48810856661) passed **12/12 Windows jobs** on code/test SHA `4a109ea654bd61d8bfe40e61503df647c5db23f46c99e4fa722bc0af758d64cf`. Python 3.11–3.14, three repetitions each; the **501-test full suite passed in every job (6,012 full-suite executions)**. Compileall, Guardian smoke, IPC fuzz/concurrency/replay, pipe identity, real Job Object adapter, supervisor failure-path and AppContainer probe all passed.
- This is hosted Windows CI evidence. It does not prove a deployed Guardian service, OS-protected master credential storage, durable lockout backend, actual process/identity recovery coordinator, anti-rollback anchor or the owner's laptop.
- RT-40 remains Critical/Open; operational readiness remains **NOT READY**.

## 23. Named-pipe connect wait-failure cleanup — 2026-12-11

- A second-pass review of `guardian/windows_identity.py` found that `connect_guardian_named_pipe()` handled timeout cancellation but not an unexpected `WaitForSingleObject()` result. The function could release its event and stack-owned `OVERLAPPED` while `ConnectNamedPipe()` remained pending.
- Patched the unexpected-wait-result path to request cancellation and drain the specific operation before releasing the event/OVERLAPPED. Cancellation and completion errors are surfaced.
- Added a mocked Windows-API regression test that forces `WAIT_FAILED` and verifies cancel -> completion drain -> event close ordering.
- This is a narrow cleanup fix. The completion drain remains unbounded, so RT-38 remains OPEN; no hard upper bound is claimed.
- Hosted Windows workflow [48842795540](https://github.com/thupra0/JARVIS/actions/runs/48842795540) passed **12/12 jobs** on code/test SHA `939d87292d6ce2935af5641a4f3d50cad33c2fe760b3d60a0dffb119753ff73e`. Python 3.11–3.14, three repetitions each; all focused stages, compileall, the **502-test full suite in every job (6,024 full-suite executions)**, real Job Object adapter, supervisor failure-path tests and AppContainer identity probe passed.
- This is hosted Windows CI, not owner-laptop validation or proof of a deployed service. Production IPC integration, authenticated server-to-client identity, process/service isolation, credential storage and recovery providers remain open. Operational readiness remains **NOT READY**.

## 24. Named-pipe read/write wait-failure channel teardown — 2026-12-11

- Second-pass review found that unexpected `WaitForSingleObject()` failures in named-pipe read/write paths drained pending I/O but left the message-mode pipe connected. A partial/oversized read or ambiguous write could leave the channel unsafe to reuse.
- Updated both branches to disconnect after the operation is drained and surface cancellation/completion failures.
- Added mocked API regressions for both directions; each asserts cancel -> drain -> disconnect -> event close.
- Workflow [48843311691](https://github.com/thupra0/JARVIS/actions/runs/48843311691) passed **12/12 Windows jobs**, Python 3.11–3.14 x three repetitions. The **504-test full suite passed in every job (6,048 full-suite executions)**; compileall, Guardian smoke, authenticated IPC fuzz/concurrency/replay, pipe identity, real Job Object adapter, supervisor failure-path and AppContainer identity stages all passed.
- This is hosted Windows CI, not owner-laptop validation or proof of a deployed service. RT-38 remains OPEN because the completion drain is still unbounded. Production readiness remains **NOT READY**.

## 26. Fail-stop on Windows impersonation revert failure — 2026-12-11

- Reviewed both named-pipe peer inspection functions. The previous RevertToSelf() failure path raised an ordinary exception, which a higher-level request loop could catch while the server thread remained impersonating the peer.
- Changed both paths to invoke os._exit(0xC0000001) on revert failure. The host process terminates immediately; it cannot return to the request loop under the client token. This is intentionally harsher than a recoverable error.
- Added two mocked regression tests, one for client identity inspection and one for service identity inspection. Both assert the process-exit primitive is invoked with STATUS_UNSUCCESSFUL.
- Code commits: 3491bebc6c6f032cbd519a9ce2eeedc09c6f22d649c26f13217343c75cc8cd46 (implementation) and 6d4960efd7b0c74c3f6cc20c92f4ee9507af89bde7e083f04c94b8c883510b9d (tests).
- Hosted Windows workflow [48846100907](https://github.com/thupra0/JARVIS/actions/runs/48846100907) is pending. Do not claim this change is verified until all jobs complete successfully.
- A native subprocess test of actual os._exit behavior remains desirable. This does not close authenticated IPC, bounded I/O cancellation, OS role isolation, recovery credential storage, or local Windows 11 validation. Operational readiness remains **NOT READY**.

## 27. Native fail-stop test exposed Windows exit-code signedness — 2026-12-11

- The first mocked fail-stop tests passed across all 12 hosted Windows jobs (workflow 48846100907, code/test SHA 6d4960efd7b0c74c3f6cc20c92f4ee9507af89bde7e083f04c94b8c883510b9d).
- Added a native Windows subprocess test to prove the host actually exits. The test failed across all 12 jobs because os._exit() received unsigned 0xC0000001, outside the signed C-int range accepted by the Python runtime; the child therefore exited with code 1 instead of the intended NTSTATUS.
- Corrected the argument to -1073741823, the signed 32-bit representation of 0xC0000001. Updated mocked assertions and retained the native subprocess check.
- The failing evidence is workflow [48846591197](https://github.com/thupra0/JARVIS/actions/runs/48846591197). The corrected implementation/test commit is `c77d8a779556d007eab995ab74d5552c32c30ba99e4f28f7ad27e652b30b0704`; its hosted matrix is [48846833717](https://github.com/thupra0/JARVIS/actions/runs/48846833717), currently pending at log time.
- Do not call RT-37 verified until the corrected native subprocess test passes. Service-host SCM restart into FROZEN remains unimplemented. Operational readiness remains **NOT READY**.

## 28. Bounded named-pipe cancellation completion — 2026-12-11

- Replaced all six cancellation-drain calls across named-pipe connect/read/write with a shared helper using GetOverlappedResultEx and a 5,000 ms completion deadline.
- CancelIoEx remains a cancellation request, not proof of completion. The helper checks the actual completion result. If GetOverlappedResultEx returns WAIT_TIMEOUT, the host process fail-stops rather than releasing event/OVERLAPPED/buffer memory that may still be referenced by the kernel.
- Added the required ctypes signature for GetOverlappedResultEx. Existing cancellation-race mocks now target the bounded API; added a fault-injection test for drain timeout and fail-stop.
- Microsoft documents GetOverlappedResultEx as Windows 8 / Server 2012 minimum and notes its timeout does not include low-power time. It is supported on the Windows 11 target, but is not a strict wall-clock SLA across sleep.
- Code commit: `b2cc46df46a8481a11c66141ae967b1505950bd4cdce841716de92e359c0f530`; focused test commit: `a65eccb78899742882966eca8e13de21eaf855bdf30e0d580e983db28deb9d73`. Later workflow [48847522379](https://github.com/thupra0/JARVIS/actions/runs/48847522379) passed 12/12 Windows jobs with 509 full-suite tests per job. Bounded completion is hosted-CI verified.
- Native driver-level delayed-cancellation fault injection and service-host restart into FROZEN remain outstanding. Operational readiness remains **NOT READY**.

## 29. Native Windows process-fail-stop verification passed — 2026-12-11

- Workflow [48846839061](https://github.com/thupra0/JARVIS/actions/runs/48846839061) passed 12/12 hosted Windows jobs on the signed-exit-code correction and test commit `95cdc6188b7f05efdd71bda6b172071b908568d91f417772fcb7d748c75d01d1`.
- Python 3.11, 3.12, 3.13 and 3.14 were each repeated three times. Both mocked RevertToSelf fail-stop tests passed, and the native Windows subprocess test confirmed the child process exits with NTSTATUS 0xC0000001.
- RT-37's code-level process-fatal behavior is verified. Production service host behavior, SCM restart into FROZEN, and proof that no later request is handled remain open.
- This verification does not imply the overall Guardian is production-ready. Operational readiness remains **NOT READY**.

## 30. Bounded cancellation matrix verification passed — 2026-12-11

- Hosted workflow [48847522379](https://github.com/thupra0/JARVIS/actions/runs/48847522379) passed 12/12 Windows jobs across Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.
- Each job passed the 509-test full suite, the 129-test Guardian smoke suite, 37 focused Windows identity/pipe tests, compileall, the real Job Object adapter and the six-case supervisor failure-path harness.
- The focused pipe tests include GetOverlappedResultEx cancellation drain, injected WAIT_TIMEOUT fail-stop, cancellation race handling, and native Windows subprocess verification of the process exit code.
- This is hosted Windows verification. Driver-level stuck I/O, system-sleep timing behavior, actual service-host SCM restart into FROZEN, and local Windows 11 owner-laptop validation remain outstanding. RT-38 implementation is verified but production integration remains open. Operational readiness remains **NOT READY**.

## 31. Disconnect ambiguous named-pipe message operations — 2026-12-11

- Expanded protocol teardown beyond unexpected wait failures: short writes now disconnect the channel, empty messages disconnect the peer, and oversized reads disconnect whether ERROR_MORE_DATA occurs immediately or after a pending operation's cancellation completion.
- Added regression tests for short-write teardown, empty-message teardown, immediate oversized-message teardown, and oversized-message detection after cancellation.
- Removed a duplicate test method name in the Windows identity suite. Python had silently overwritten the earlier method at class definition time; the duplicate slot now tests the distinct CancelIoEx ERROR_NOT_FOUND completion race instead.
- Prior hosted workflow [48847690276](https://github.com/thupra0/JARVIS/actions/runs/48847690276) passed 12/12 Windows jobs with 511 full-suite tests and 39 focused Windows identity/pipe tests per job. This run includes short-write and empty-message regressions; it predates the two new oversized-message tests.
- The new oversized-message test commit is `57a647e929933fa091269ca7b9bd7bb259b3ba2abfb61fc3b9982c7d0ef38ad2`; workflow [48847996724](https://github.com/thupra0/JARVIS/actions/runs/48847996724) passed 12/12 Windows jobs, with 513 full-suite tests and 41 focused Windows identity/pipe tests per job. Both immediate and cancellation-time oversized-message tests passed.
- RT-38 bounded completion is hosted-CI verified, but native stuck-driver behavior and owner-laptop validation remain open. Production authenticated IPC remains unimplemented. Operational readiness remains **NOT READY**.

## 32. Disconnect peers after failed OS identity verification — 2026-12-11

- Red-team review found that `receive_guardian_hello_and_verify()` and `receive_guardian_service_hello_and_verify()` propagated a failed peer-token/role check without disconnecting the pipe. A caller catching the error could accidentally retain an unauthenticated connected session.
- Both wrappers now disconnect after any peer identity verification exception. If disconnect succeeds, the original identity error is re-raised. If disconnect fails, the teardown failure is surfaced with the original error as its cause.
- Added separate AppContainer and restricted-service identity failure tests. Existing native Windows wrong-service-identity handshake test remains in the suite.
- One intermediate hosted run caught a test-decorator placement mistake (the new test inherited decorators intended for the following wrong-HELLO test). Another intermediate run caught an assertion that masked the underlying identity error. Both were corrected; the final run is the evidence below.
- Workflow [48856994971](https://github.com/thupra0/JARVIS/actions/runs/48856994971) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 515 full-suite tests and 43 focused Windows identity/pipe tests. The native wrong-service-identity handshake test and both new disconnect-on-authentication-failure tests passed.
- This patch does not add Guardian-to-client server authentication, session key establishment, production request dispatch, or GuardianController transport integration. Service-loop handling and local Windows 11 validation remain OPEN. Operational readiness remains **NOT READY**.

## 33. Disconnect failed pipe accept completion races — 2026-12-11

- If ConnectNamedPipe completes successfully after WaitForSingleObject returns an unexpected result, the server now disconnects the newly connected client before reporting the wait failure. This prevents a caller from accidentally retaining an accepted but unauthenticated peer on a handle whose accept operation was reported as failed.
- If the accept event is signaled but GetOverlappedResult reports a completion error, the pipe is disconnected before the error is surfaced.
- Added regression coverage for successful completion after WAIT_FAILED, the CancelIoEx ERROR_NOT_FOUND race, and event-signaled completion error.
- The latest comprehensive Windows workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 jobs across Python 3.11–3.14, three repetitions each; each job passed 522 full-suite tests and 49 focused Windows identity/pipe tests.

## 34. Disconnect ambiguous read/write failures — 2026-12-11

- Read and write helpers now disconnect after immediate non-pending I/O errors, cancelled I/O timeouts, and completion errors. A timed-out or failed write can leave uncertainty about whether a partial protocol message reached the peer; the message-mode pipe is not reused.
- Successful writes still require the exact requested byte count. Short writes disconnect. Successful reads still reject empty and oversized messages.
- Added regression tests for immediate ReadFile/WriteFile failure and cancelled read/write timeout. Existing tests cover wait failure, oversized message, empty message, short write and cancellation races.
- Workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 hosted Windows jobs. Every job passed 522 full-suite tests and 49 focused Windows identity/pipe tests; all new read/write and connect completion teardown cases passed.
- This is hosted Windows verification only. Native driver-level delayed cancellation, local Windows 11 owner-laptop testing and service-loop integration remain outstanding.

## 35. Serialize DISENGAGED recovery KDF work — 2026-12-11

- Added a process-wide nonblocking lock around scrypt verification in ScryptMasterRecoveryVerifier. One Guardian process performs at most one memory-hard KDF at a time; concurrent requests are denied before durable attempt reservation or credential-store access.
- The lock releases in finally on success, denial, or exceptions. Cross-process lockout remains the responsibility of the required durable atomic attempt guard.
- Added a concurrency test using two verifier instances in one process and a store-failure retry test proving the lock is not stranded after exceptions.
- Workflow [48857935682](https://github.com/thupra0/JARVIS/actions/runs/48857935682) passed 12/12 Windows jobs with 517 full-suite tests per job. The later comprehensive workflow [48858381544](https://github.com/thupra0/JARVIS/actions/runs/48858381544) passed 12/12 with 522 full-suite tests and 49 focused pipe tests per job.
- No production protected credential store, enrollment workflow, durable cross-process attempt guard, or audit provider is implemented. Python cannot guarantee zeroization of immutable password strings. Operational readiness remains **NOT READY**.

## 36. Harden Core task-graph validation against hostile objects — 2026-12-11

- Replaced permissive isinstance checks with exact dataclass type checks for TaskGraph, TaskNode and TaskGraphLimits, before reading caller-controlled fields.
- Registry input is now restricted to immutable built-in tuple/frozenset snapshots containing exact strings. Custom iterators, mutable list/set inputs, and str subclasses are rejected before custom iteration/hash/equality/string methods can execute.
- Purpose strings now reject Unicode Cc/Cf/Cs categories, including DEL/C1 controls, bidi formatting controls and surrogate code points. Task IDs, node IDs, operation IDs and dependency IDs already use bounded ASCII patterns.
- Added hostile dataclass subclasses with raising attribute access, a hostile iterator, a str subclass with an overridden method, mutable registry containers, and Unicode control/bidi/surrogate tests.
- Hosted workflow [48859339991](https://github.com/thupra0/JARVIS/actions/runs/48859339991) passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each. Each job passed 526 full-suite tests and 49 focused Windows identity/pipe tests (6,312 full-suite executions total).
- Core graph validation remains planner hygiene only. Guardian must independently validate and authorize every operation; no production action authority is granted by a ValidatedTaskGraph. Operational readiness remains **NOT READY**.

## 37. Snapshot Executor protocol input and enforce frame size before serialization — 2026-12-11

- `validate_message()` now snapshots exact built-in dict/list containers and primitive JSON values before validation and encoding. The encoder serializes the owned snapshot, not the caller's mutable object graph.
- Top-level keys are captured via a bounded tuple snapshot, checked before deep copy, and checked again on the owned snapshot. Concurrent dictionary mutation during snapshot returns stable CONCURRENT_MUTATION rather than leaking RuntimeError.
- Added compact JSON UTF-8 byte accounting during snapshot. The estimator includes escaped strings, UTF-8 bytes, object keys, punctuation and primitive values; frames larger than 65,536 bytes are rejected before `json.dumps` allocates the complete payload.
- Added tests for deep snapshot independence, exact size accounting for quotes/backslashes/control characters/Unicode, and early rejection before serialization. Existing deterministic protocol fuzz tests cover 200 seeded round trips.
- An intermediate CI run [48860456668](https://github.com/thupra0/JARVIS/actions/runs/48860456668) caught an accidental undefined size-budget reference in the old validation helper during the first implementation. Removed the stray reference, retained the budget only in the snapshot helper, and reran the full matrix.
- Final workflow [48860578274](https://github.com/thupra0/JARVIS/actions/runs/48860578274) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each. Every job passed 529 full-suite tests and 49 focused Windows identity/pipe tests (6,348 full-suite executions total).
- The codec still provides no peer authentication, key exchange, Guardian capability validation or OS isolation. Operational readiness remains **NOT READY**.
