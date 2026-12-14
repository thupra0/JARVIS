# JARVIS Current Project Status

## 2026-12-12 — Guardian authenticated IPC preflight and same-user red-team update

- Latest verified branch snapshot: `56f740a33cd53d1496be6da111f703479e1cc49e35a6f48e4eae0e5ababb9ca2` on `chatgpt-work`. The Guardian implementation baseline is `f2ddcfa5482707772cbd48c612f056e3c43a3c6f286cd03c41d974308807f511`; the later harness-only change clarifies the production service boundary.
- Latest verified hosted Windows Actions run [48964900906](https://github.com/thupra0/JARVIS/actions/runs/48964900906) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each. Every job passed the **688-test full suite**, focused Windows identity and pipe tests, Guardian/Executor lifecycle tests, Job Object harnesses, and native AppContainer launch/pipe probes.
- End-to-end action lifecycle remains deny-by-default: Guardian validates and authorizes, the Executor handler runs only after authenticated Guardian ACTION_STARTED, and ambiguous acknowledgements remain unresolved. The new FREEZE-versus-consumed-capability/STARTED race test proves the synthetic handler is not called when FREEZE wins before the serialized STARTED boundary.
- Guardian IPC prototype now derives the expected Executor Windows session from the supervisor's retained process handle, builds the AppContainer pipe namespace for that target session, checks the session reported by the connected pipe handle, and binds the client to PID plus process-creation FILETIME.
- The server now authenticates the connected process token through a query-limited process handle **before waiting for HELLO**, then performs message-bound impersonation as a second check. A native same-user full-trust process can open the pipe path due the user-SID ACE, but the server rejects it as non-AppContainer before HELLO and before issuing the HMAC session bootstrap. This is authentication rejection, not pipe-open ACL isolation. Repeated connection-flood/rate-limit behaviour remains open.
- The native AppContainer probe passed: the legitimate disposable worker connected, sent HELLO and matched the expected PID, creation FILETIME and session. The process-object DACL probe denied the individually tested sensitive rights to same-user standard-token and same-package AppContainer attackers.
- The FREEZE/STARTED race regression and pre-HELLO same-user rejection tests are prototype-level evidence. They do not prove all Guardian rules against production processes or prove zero side effects for every possible operation.
- Still not production: Guardian is not installed or started through SCM; actual restricted service identity and service-object DACLs are not verified; Session 0 to interactive-session pipe binding is not validated with a real service; production role/key provisioning and rotation are absent; authenticated cross-process FREEZE/RESUME is absent; SQLite is not authenticated or anti-rollback protected; full process creator-death/descendant accounting, independent terminal evidence, and production crash recovery remain open.
- Same-user attacker availability remains a concern because the user-SID ACE permits connection attempts. A bounded connection-flood/rate-limit design and service-responsiveness stress test remain required.
- Owner laptop Windows 11 acceptance has not been run in this session. No service was installed, no administrator elevation was performed, no protected operation was enabled, and no real desktop/browser/ERP action was executed.
- Operational verdict: **NOT PRODUCTION-READY**. Both primary Guardian acceptance goals remain open: validate rules against real running production components, and prove that no unauthorized action can bypass Guardian with zero side effects.

## Current priority queue

1. Complete same-user connection-flood, endpoint-squatting and service-availability tests.
2. Prove real Session 0 Guardian service to interactive-session Executor named-pipe communication on the owner's Windows 11 laptop.
3. Finalize production service identity, SCM/service-object DACLs and separately scoped owner-authorized maintenance.
4. Decide and implement protected production identity/key provisioning and rotation.
5. Implement authenticated cross-process FREEZE/RESUME and complete disconnect/restart recovery.
6. Complete authenticated persistence, anti-rollback, process creator-death/descendant accounting and independent operation-specific terminal evidence.
7. Complete integrated independent red-team review and owner-laptop acceptance before enabling any protected operation.

See `docs/GUARDIAN_COMPLETION_WORKLIST.md` for the detailed checklist and `NEXT_ACTIONS.md` for the engineering queue.



## 2026-12-12 — Session 0 desktop-launch fail-closed hardening

- Independently reviewed `docs/reviews/CLAUDE_APPCONTAINER_FEASIBILITY_REVIEW.md` against the exact `chatgpt-work` source baseline `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`.
- Confirmed the key K1 issue: `WindowsJobSupervisor.launch_appcontainer()` uses `CreateProcessW`, which inherits the creator's session. It cannot be treated as a Session 0 Guardian-to-interactive-user launcher.
- Added `guardian/session_policy.py` and a public current-process session query. The AppContainer launch path now refuses Session 0 before creating a worker process, binds expected identity to the creator's nonzero session, and verifies the child process session before resuming its primary thread.
- Added seven platform-independent tests in `tests/test_guardian_session_policy.py` covering Session 0 denial, valid interactive IDs, malformed values, exact-session match and mismatch.
- Added `docs/reviews/CLAUDE_REVIEW_RECONCILIATION_2026-12-12.md` to distinguish confirmed findings, stale review status and unresolved hypotheses. Current `DECISIONS.md` §11 approves the Guardian service identity model; it does not select Core/Executor identities or authorize service installation here.
- Validation status at documentation time: hosted CI for this branch is pending; Windows-specific launcher execution is not yet performed. No local Windows 11 experiment, service install, elevation, process experiment, or production action occurred.
- This is a fail-closed guard, not an interactive-session launcher. Production Session 0 IPC, service DACLs, production role/key provisioning, authenticated emergency control, anti-rollback storage, full process containment, operation-specific terminal evidence and local Windows 11 acceptance remain open. Guardian remains NOT PRODUCTION-READY; protected operations remain disabled.



## 2026-12-12 — Session boundary, standard-user isolation and IPC availability hardening

- Session 0 launch guard: `WindowsJobSupervisor.launch_appcontainer()` now refuses Session 0 before AppContainer profile/temp/process work, binds the expected identity to the creator's nonzero session, and verifies the child session before resuming its primary thread. This blocks misuse of `CreateProcessW` as a service-to-desktop launcher; it does not implement a cross-session launcher.
- Standard-user adversarial job: added a disposable hosted-runner-only local standard account and ran the integrated AppContainer/process-object/pipe probe under that non-administrator token. The probe explicitly asserts the token is not an administrator. Run [48984011146](https://github.com/thupra0/JARVIS/actions/runs/48984011146) passed 13/13 jobs, including this standard-user job and the 12-job Python 3.11–3.14 matrix.
- IPC availability hardening: added a thread-safe nonblocking token bucket to `GuardianExecutorPipeService` (five initial connection attempts, then one token refilled per second). Failed peer authentication consumes budget; rate-limiter failure returns a fail-closed result and releases the service lock. No sleeping or attacker-controlled queue is introduced.
- Tests: seven session-policy tests, seven token-bucket tests, three service integration tests, and two static launch-order contract tests. The latest full suite reported **707 tests** per Python matrix job; the explicit IPC rate-limit step ran 10 tests. Compileall, Job Object adapter/failure-path harnesses and AppContainer probes passed.
- Hosted evidence: Windows Server 2025 hosted runners, not the owner's Windows 11 machine. The standard-user account is a temporary local account on the disposable CI runner only.
- Intermediate red CI runs exposed two defects in the new fake-clock test timeline and floating-point refill boundary. Corrected the test timeline and added a tiny numerical tolerance to prevent a token from being starved by floating-point rounding. The final run 48984011146 passed 13/13.
- No Windows 11 local test, production service installation, elevation, Job Object experiment on the owner's laptop, system-wide security change, or protected operation occurred.
- Remaining production blockers: actual SCM service and service/process DACL validation; real Session 0-to-interactive-session launch and pipe binding; production role/key provisioning; authenticated cross-process FREEZE/RESUME; authenticated anti-rollback persistence; creator-death/descendant/handle containment; operation-specific cancellation and independent terminal evidence; sustained flood/endpoint-squatting/availability tests; independent security review; and owner Windows 11 acceptance. Guardian remains **NOT PRODUCTION-READY**; protected actions remain disabled.


## 2026-12-14 — Session launch feasibility work

- Reviewed the current PR branch implementation and owner gates before further changes.
- Found and fixed a real cross-session namespace bug: `GetAppContainerNamedObjectPath` returns a path containing the caller's session, and the old resolver retained that session whenever it was already present. A Session 0 Guardian could therefore still create the pipe in Session 0 despite receiving an interactive target session. `_qualify_appcontainer_local_pipe_name` now always rewrites the API-returned path through `_bind_appcontainer_object_path_to_session` to the expected Executor session. The regression test mocks an API path in Session 1 and requests Session 9; the final path must use Session 9. The server continues to verify the kernel-reported pipe client session.
- Confirmed the remaining blocker is the exact process-instance binding at the service composition boundary: `GuardianExecutorPipeService.for_managed_executor()` requires a supervisor-retained process handle, while the Session 0 service cannot use the interactive-session `CreateProcessW` launcher.
- Windows API feasibility review: `WTSQueryUserToken` requires LocalSystem and `SeTcbPrivilege`; `CreateProcessAsUser` requires additional privileges. Both conflict with silently preserving the F2 restricted service identity if used directly by Guardian. The legacy interactive-service model is not an acceptable workaround.
- Follow-up research identified a narrower candidate: Guardian could impersonate a same-user interactive launch-pipe client, duplicate that client's primary token, validate user/session/integrity, and use `CreateProcessAsUserW` only for fixed AppContainer binaries. This would let Guardian retain the exact process handle, but depends on the actual virtual service token's `SeImpersonatePrivilege`/`SeIncreaseQuotaPrivilege`/`SeAssignPrimaryTokenPrivilege`, desktop ACL handling, and Windows 11 proof of the AppContainer creation attributes. No such privilege or API use is approved; proposed F8 now asks for that decision.
- Added `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md` and proposed OPEN owner gate F8. No owner decision was changed.
- Added twelve tests across the new static/synthetic boundary module and Guardian IPC service tests. They cover session-qualified pipe path rewrite, target-session binding, Session 0 launch rejection ordering, service launch API denylist, exact process/session checks, and rejection of Session 0 service/pipe bindings. The existing pipe-path test now asks for Session 9 even though the mocked API base path contains Session 1, proving the rewrite targets the requested session.
- Hosted run [49186748208](https://github.com/thupra0/JARVIS/actions/runs/49186748208) passed **13/13 jobs**: twelve Python matrix jobs (3.11–3.14, three repetitions each) with **719 full-suite tests per job**, plus the dedicated standard-user AppContainer/process-object/pipe job. The new session-boundary suite passed 11 tests; the additional service-constructor Session 0 rejection test also passed. This is hosted Windows Server evidence, not Windows 11 local acceptance. No Windows 11 multi-session service test, service installation, elevation, Task Scheduler registration, privileged broker, or real process launch on the owner's laptop occurred.
- The production session launch boundary remains BLOCKED until a reviewed process-instance binding is available. Protected operations remain disabled.

## 2026-12-14 — Guardian production-hardening continuation

- Owner confirmed they are safe and delegated technical decision-making to the assistant. Decisions selected under that delegation are recorded in DECISIONS.md §12; this is not a claim of production acceptance.
- Created isolated branch chatgpt/guardian-production-hardening from PR #9 head e66407b47f5b0978a9ff3c65f208e4119f4ae7dc46a5a735ec2bf380f55d3a7f and draft PR [#11](https://github.com/thupra0/JARVIS/pull/11). No other branch or PR was modified; no merge performed.
- Fixed GuardianExecutorChannel teardown: the previous implementation could close a shared native pipe handle while a concurrent overlapped send/read still owned operation state. The channel now closes admission, pins active I/O, drains both directions, and closes the native handle only after the active count reaches zero. Close errors are retained and surfaced; I/O failures preserve their original exception.
- Added tests/test_guardian_windows_ipc.py regression that blocks concurrent send and receive, begins close, verifies the handle is not closed early, rejects new I/O, then releases both operations and verifies one native close.
- PR #11 code-validation run 49225223855 completed successfully: 13/13 hosted Windows jobs passed, including all 12 Python matrix jobs and the dedicated standard-user AppContainer probe. This run validates the code/test snapshot at commit 1d6ae32581ea340ca1212ef7bbfe7b9d733909635c666180a5e9734b3cde747d. Later commits in the same branch are documentation-only. A separate run for the latest documentation head 4528299cc5ba5be0446a3afe99f69e1e2ef9d4f99522088f994e3ba2d797a3bf was pending when last checked; do not claim that latest-head run passed.
- Reconfirmed latest PR #9 hosted baseline run 49187363734 passed 13/13 jobs and 719 tests per each of 12 Python matrix jobs, plus the hosted standard-user AppContainer probe. This does not validate the new code or Windows 11 local acceptance.
- Selected policy: named pipes; exact one-use capabilities; WebAuthn for human resume/DISENGAGE; explicit operation cancellation classes; no new Guardian service privileges; authenticated state records plus protected monotonic anchor. See DECISIONS.md §12. Implementation and Windows 11 acceptance remain open.
- No local service install, elevation, privilege assignment, AppContainer/Job Object experiment, protected operation, real desktop/browser/ERP action, or main/base merge occurred.
- Verdict remains NOT PRODUCTION-READY. The current patch is one hardening step, not completion. Protected operation registries remain empty.


## 2026-12-14 — WebAuthn and authenticated persistence design work

- Added docs/GUARDIAN_WEBAUTHN_DESIGN.md: Windows WebAuthn API flow, Guardian-generated one-use transition challenges, user-verification-required assertions, credential enrollment/revocation, trusted display requirements, rate limits and synthetic/Windows 11 acceptance matrix.
- Added docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md: CNG ECDSA P-256/SHA-256 record signing, canonical record format, append-only audit chain, TPM-backed Platform Crypto Provider preference, Software KSP fallback constraints, protected HKLM monotonic anchor, crash-ordering and fail-closed backup recovery.
- Updated DECISIONS.md §12.6 to select ECDSA P-256/SHA-256 with CNG/KSP and a signed audit chain. This is a design decision, not an implementation result.
- Added further IPC close red-team tests for concurrent close callers and sticky native close failure. Hosted run 49225771038 was in progress at the time of this update; no result is claimed yet.
- No WebAuthn adapter, CNG key provider, registry anchor, service install, privilege grant or local Windows 11 test has been implemented/performed. Protected actions remain disabled.


## 2026-12-14 — FREEZE policy enforcement and repository secret-sweep CI

- GuardianOperationSpec now requires an explicit FREEZE policy classification; omission defaults to OUTCOME_UNKNOWN. GuardianActionPolicy denies unknown and currently unsupported policy classes. GuardianActionGateway admits only CANCEL_BEFORE_SIDE_EFFECT until termination/safe-point evidence adapters are implemented.
- Added synthetic tests for default/unclassified policy denial, invalid policy rejection and denial of TERMINATE_AND_VERIFY/FINISH_TO_SAFE_POINT even with human approval. One hosted run exposed two old reference fixtures without explicit classification; those fixtures were updated. A later run exposed one additional capability-ledger fixture; that fixture was also updated.
- Added the limited PowerShell credential scanner from the IPC review branch and a dedicated CI job with full-history checkout. The bounded scan job passed in run 49227168549; this covers selected credential patterns only, not a complete secret/privacy audit.
- Added a synthetic scanner redaction test to verify current-file and reachable-history findings print only path/line information and never the synthetic credential value. Its new workflow run is pending.
- Added RT-49 and RT-50 to the Guardian red-team record and updated IPC threat-model and Windows transport comparison documentation.
- No production cancellation mechanism, WebAuthn adapter, CNG/registry persistence, service install, privilege grant or owner Windows 11 acceptance is complete. Protected actions remain disabled.


## 2026-12-14 — Verified FREEZE classification and bounded credential sweep

- Hosted run [49227168549](https://github.com/thupra0/JARVIS/actions/runs/49227168549) passed **14/14 jobs**: 12 Python 3.11–3.14 matrix jobs, the standard-user AppContainer probe and the bounded repository credential sweep. Each Python matrix job passed **724 full-suite tests** (8,688 full-suite executions across the 12 jobs).
- The credential sweep checked six selected formats (AWS access keys, GitHub tokens, private-key headers, Slack tokens, Google API keys and OpenAI-style keys) in tracked text files and reachable Git history. It reported no matches. This is a limited regex sweep, not a complete secret/privacy audit.
- Guardian FREEZE policy code now defaults missing operation classification to OUTCOME_UNKNOWN and denies all unsupported classes. The current action gateway only accepts CANCEL_BEFORE_SIDE_EFFECT; TERMINATE_AND_VERIFY and FINISH_TO_SAFE_POINT remain disabled until their actual supervisor/evidence providers exist.
- Hosted run 492271 validates the code/test snapshot ending at commit 413dbf8786ab24b59ddf8b7eda0dd0f844f17bc3d481d1bf888ca7149e94e869. Subsequent commits add documentation and the synthetic redaction workflow test; run 49227389748 is pending for that latest head.
- The previous CI failures were not hidden: run 49226523917 exposed two reference-flow fixtures missing the explicit FREEZE classification; run 49226683665 exposed one additional capability-ledger fixture. All three fixtures were updated and the later 492271 run passed.
- No production cancellation mechanism, WebAuthn adapter, CNG/registry persistence, service install, privilege grant or owner Windows 11 acceptance is complete. Protected operations remain disabled.


## 2026-12-14 — Credential scanner synthetic-test correction

- The bounded main-repository credential scan passed under Windows PowerShell 5.1 in run 49229338443: all six selected patterns reported no matches in tracked files and reachable Git history.
- The synthetic redaction substep in that run failed because the temporary fixture file was not being added to its isolated Git repository. This was a CI harness defect, not a credential finding. The harness now passes an explicit RepositoryRoot, uses explicit Set-Content parameters, force-adds a non-ignored fixture.md, and tests allowlisted, current-file-positive and historical-positive cases.
- Latest branch commit after this correction: bd47316f65892e09534e79d859b5d708b6a15eea879ea50fa7286d0e63f2deaf. No workflow result for that exact head had been returned at the time of this update. Do not claim synthetic scanner validation passed.


## 2026-12-14 — Latest credential-sweep harness correction

- Run 49229544108 passed all 12 Python matrix jobs and the standard-user AppContainer job; each Python job passed the full 724-test suite. The bounded main-repository credential scan also passed under Windows PowerShell 5.1 and reported no matches for its six selected patterns in tracked files or reachable Git history.
- The synthetic test then failed only because the outer PowerShell step retained the expected child scanner exit code of 1 after validating it. The harness now explicitly resets LASTEXITCODE after capturing each expected child exit code.
- Latest full workflow run 49229861365 is queued/running for the corrected scanner harness and current branch head. Its result is not yet known.


## 2026-12-14 — Latest complete Guardian CI validation

- Hosted run [49229861365](https://github.com/thupra0/JARVIS/actions/runs/49229861365) passed **14/14 jobs** on Windows Server 2025: 12 Python 3.11–3.14 matrix jobs, standard-user AppContainer isolation probe, and bounded repository credential sweep.
- Each Python matrix job passed **724 full-suite tests**; total **8,688 full-suite executions** across the 12 jobs.
- The credential-sweep job passed under Windows PowerShell 5.1 and its synthetic tests passed under PowerShell 7: exact allowlisted fixture ignored, positive current-file and historical findings detected, and values suppressed from output.
- The six selected patterns (AWS access key, GitHub token, private-key header, Slack token, Google API key, OpenAI-style key) had no matches in tracked text files or reachable Git history. This is a bounded regex sweep, not a complete secret/privacy audit.
- This run validates code/workflow head 7520e290b6b2eacb1860efc6af12d88957f142d25f16763d8ea5f41bb60b9c60. Commits after that head are documentation-only.
- No local Windows 11 acceptance, real Guardian service installation, privilege grant, WebAuthn/CNG/registry production adapter, real desktop action or protected operation occurred. Guardian remains NOT PRODUCTION-READY.

## 2026-12-14 — Scanner hardening update

The bounded repository scanner no longer contains a synthetic-value allowlist. The earlier exception could hide one exact AWS-shaped value anywhere in tracked content or reachable history. The CI fixture now tests that exact former exception value as a positive match in both current files and history, and checks that logs redact the value.

Latest scanner commits are `272e427cf4a7e46400a790741e5b2461c3a35966f6cc1b821e1fe8855b76eac1` and `883dfb5d024554e25802b8a646bf83c9d9ac3b78319bafe12dbe29005df689a6`. Validation of these commits is pending: the earlier 14/14 run 49229861365 predates them, and no new workflow run was returned by the queried commit/event lookup. The scanner remains limited to six credential patterns and is not a full secret/privacy audit.

Guardian remains **NOT PRODUCTION-READY**. Protected actions remain disabled pending the production service/identity boundary, cross-session IPC, key custody, human authentication, authenticated anti-rollback persistence, emergency-control transport/recovery, complete process containment, operation-specific cancellation, independent red-team review and owner Windows 11 acceptance.

## 2026-12-14 — Scanner history finding investigation

- [x] Run latest scanner/no-allowlist change in hosted CI: runs 49244685321, 49244874761 and 49245145455 all passed the 12 Python matrix jobs and standard-user AppContainer probe, but the repository-history scanner step failed.
- [x] Confirm current tracked-file scan reports no matches for the six configured patterns.
- [x] Confirm the history finding is an AWS-pattern match attributed to `.github/workflows/guardian-policy-tests.yml`; the scanner suppresses values and reports only pattern/path.
- [x] Add commit provenance to history findings and ensure the Git log format actually includes commit IDs (`--format='commit %H'`).
- [ ] Inspect the exact historical commit/line behind the AWS-shaped workflow match. Do not restore a global value allowlist. If it is a synthetic test fixture, use a narrowly scoped, auditable exception tied to the exact fixture provenance and add a negative test proving the same value elsewhere is still detected.
- [ ] Verify run 49245441557 on the latest scanner commit; its jobs were not yet available when this note was written.

The failure is not proof of a live credential. It is an unresolved historical pattern match and must be investigated, not silently suppressed. All other jobs in runs 49244685321, 49244874761 and 49245145455 completed successfully. Guardian remains NOT PRODUCTION-READY.

## 2026-12-14 — Scanner hardening verification checkpoint

- [x] Remove the global synthetic credential-value allowlist; current tracked-file scanning never exempts that value.
- [x] Identify the historical AWS-pattern matches as synthetic fixtures introduced in five reviewed immutable commits: three workflow-fixture commits and two temporary scanner-source commits. The exception is now limited to the AWS pattern in those exact commit/path pairs only; it cannot suppress the same value in current files, another path, another commit, or another credential pattern.
- [x] Keep the fixture value constructed from fragments in the current scanner source so the scanner does not match its own test metadata.
- [x] Run hosted scanner main sweep and isolated synthetic current-file/history detection plus redaction checks successfully in Actions run 49246407277.
- [ ] Finish the remaining 12-Python-matrix (3.11–3.14, three repetitions each) and standard-user AppContainer jobs in run 49246407277 before recording the whole workflow green.

The scanner is still a bounded six-pattern sweep, not a complete secret/privacy audit. Guardian remains NOT PRODUCTION-READY pending the production Guardian and Windows 11 acceptance gates.

## 2026-12-14 — Scanner and Guardian prototype CI green

- [x] Verify GitHub Actions run 49246407277 completed **14/14 jobs successfully** on the PR head containing the scanner allowlist removal and narrowly scoped historical-fixture exception.
- [x] Verify all 12 Windows Python matrix jobs (Python 3.11–3.14, three repetitions each) passed; each full suite passed **724 tests** (8,688 full-suite executions total).
- [x] Verify the dedicated standard-user AppContainer/process-object/pipe probe passed.
- [x] Verify the Windows PowerShell 5.1 tracked-file/reachable-history sweep passed and the PowerShell 7 synthetic current-file/history detection plus value-redaction checks passed.

This validates the tested hosted Windows Server 2025 prototype paths only. It does not validate the owner's Windows 11 installation, a real restricted SCM Guardian service, real Session 0 to interactive Executor transport, production key custody, WebAuthn enrollment/verification, authenticated anti-rollback persistence, production cross-process emergency controls, full descendant termination evidence, or same-user integrated red-team. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — Python 3.15 and repository-wide CI verified

- [x] Verify Python 3.15 workflow implementation commit `598310675df5f655d44da5636e7a66a1a408b5a07b8ae00538fdc6fad4999cf0` in run [49248272984](https://github.com/thupra0/JARVIS/actions/runs/49248272984), then verify the final documentation-updated PR head in run [49293660803](https://github.com/thupra0/JARVIS/actions/runs/49293660803), also **17/17 jobs passed**.
- [x] Confirm all **17/17 hosted Windows jobs passed**: 15 Python matrix jobs (3.11–3.15, three repetitions each), the standard-user AppContainer isolation probe, and the bounded repository credential sweep.
- [x] Confirm all three Python 3.15 jobs passed focused Guardian/IPC/Executor checks, `python -m compileall -q .`, the full JARVIS unit suite (**724 tests per run**), Job Object supervisor tests and AppContainer probes.
- [x] Confirm Python 3.15 run 1/3 job logs explicitly report `Ran 724 tests` and `OK`; the other two Python 3.15 jobs report successful full-suite and compile steps.
- [x] Correct the previous status note: the earlier SHA/event-specific lookup returned an empty list while the run was not yet visible to that query; the canonical Actions run listing now confirms the completed successful run. No workflow trigger change was necessary.

This is hosted Windows runner evidence, not owner Windows 11 acceptance. The credential sweep remains limited to six selected patterns, not a comprehensive secret/privacy audit. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


- Final PR-head CI confirmation: documentation-updated head `f30deda42ac8c8acfdb921f3a155bdb015a7cf2e4624d3e0afa05a4b4325a3f6` passed **17/17 jobs** in run [49293660803](https://github.com/thupra0/JARVIS/actions/runs/49293660803). All three Python 3.15 matrix jobs, repository-wide compile, full suites, standard-user AppContainer probe and bounded credential sweep passed.


## 2026-12-14 — Guardian descendant-drain and authorization red-team hardening

- [x] Add `WindowsJobSupervisor.terminate_all_and_verify()` and make public `terminate_all()` delegate to it. The shutdown path latches the supervisor against new launches/resumes, terminates the Job Object, waits for retained direct process handles, records exit codes, releases retained process/thread handles, and requires `QueryInformationJobObject(JobObjectBasicAccountingInformation).ActiveProcesses == 0` before returning success.
- [x] Preserve truthful `wait()` results after process handles are released using a bounded cache of captured exit codes.
- [x] Add mocked tests for nonzero active-process timeout, zero-count drain, retained-handle release, cached exit-code reads, one-way shutdown and unassigned failed-launch cleanup.
- [x] Add a real Windows harness case with one harmless parent and four inherited child processes. Verify all children joined the Job Object, terminate, and require kernel accounting to report `ActiveProcesses=0`.
- [x] Expand authenticated action-gateway red-team tests for non-channel input, wrong channel direction, forged peer-identity construction, malformed envelopes, schema/type confusion, same connection ID with a different principal, and expired grants.
- [x] Verify latest PR-head hosted run [49301735888](https://github.com/thupra0/JARVIS/actions/runs/49301735888): **17/17 jobs passed** across Python 3.11–3.15 (three repetitions each), standard-user AppContainer isolation and bounded credential sweep.
- [x] Verify Python 3.15 run 1/3 passed repository-wide `python -m compileall -q .`, **747 full-suite tests**, and 131 focused Guardian smoke tests. The native Windows harness explicitly reported parent/descendant drain with `ActiveProcesses=0`.

### Remaining production gates
The supervisor drain adapter is still not wired into GuardianController's complete shutdown-evidence provider. Job accounting covers only processes associated with that Job Object; it does not resolve the CreateProcessW/JOB_LIST creator-death window, processes created outside the Job Object, or non-process resource release. Real restricted SCM service startup, service-object DACLs, Session 0 to interactive IPC, production key custody, WebAuthn, authenticated anti-rollback persistence, cross-process emergency controls, independent same-user review and owner Windows 11 acceptance remain open. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — Real AppContainer Guardian pipe integration verified

- [x] Add a standard-user-only end-to-end harness that launches a separate Python Executor inside a disposable AppContainer, suspended and assigned to its Job Object before resume.
- [x] Run the real `GuardianExecutorPipeService`, named-pipe transport, authenticated session handshake, `GuardianActionGateway`, `ExecutorGuardianClient` and `GuardianBoundExecutor` across the process boundary.
- [x] Server verifies the actual AppContainer peer process identity (PID + creation FILETIME + user/session/package identity) before accepting the authenticated session.
- [x] Execute one synthetic bounded READ_ONLY operation. Exactly one Executor handler invocation occurred.
- [x] Verify four authenticated attacks were denied: unregistered `process.launch`, `ACTION_EXECUTE` without a grant, replay of a consumed capability, and forged `ACTION_COMPLETE` without a started action.
- [x] Verify Guardian pending grants and in-flight action state are empty after the client disconnects.
- [x] The same-user standard-token probe also rejected unauthenticated pipe connections before HELLO/session establishment.
- [x] Verify latest PR-head hosted run [49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895): **17/17 jobs passed**. Python 3.15 run 1/3 passed repository-wide compilation, **747 full-suite tests**, **131 Guardian smoke tests**, and the Job Object drain harness (`ActiveProcesses=0`).

### Explicit limits of this integration evidence
The E2E server runs as a standard-user test process, not the installed `NT SERVICE\\JARVISGuardian` account. The harness deliberately substitutes the server's service-SID verification and the client-side service-SID check; the test client binds to the expected live server PID and same user SID. The server-side AppContainer client identity verification and authenticated IPC handshake are real. The controller/repository fixture is in-memory and the handler is a synthetic bounded read-only fixture, not real filesystem automation. This does not validate the restricted SCM service identity, service-object DACL, Session 0 to interactive-session IPC, production persistence, owner Windows 11, or real side effects. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — Extended same-user IPC red-team passed

The real AppContainer pipe E2E now also proves:
- [x] Same-user endpoint squatting: an attacker creates the exact pipe name first; Guardian's first-instance pipe creation fails closed before any authenticated session.
- [x] Same-package process impersonation: a second AppContainer process has the same user SID, package SID and session as the provisioned Executor but a different PID and creation FILETIME. Guardian rejects its HELLO before session bootstrap.
- [x] One-use capability replay while the original action is already in-flight is denied.
- [x] Replay after completion remains denied; execute without a grant and forged completion without a started action remain denied.
- [x] Only the single authorized read-only handler invocation occurs; pending grants and in-flight action state are empty after disconnect.

Latest PR-head run [49309691999](https://github.com/thupra0/JARVIS/actions/runs/49309691999) passed **17/17 jobs**. This remains a hosted standard-user harness with service-SID verification deliberately substituted; it is not SCM service or owner Windows 11 acceptance.


## 2026-12-14 — Canonical authenticated persistence codec/verifier prototype

- [x] Add `guardian/authenticated_records.py` with domain-separated canonical binary formats for audit events, state records and monotonic anchors.
- [x] Add strict bounded decoders that reject unsupported schema versions, unknown state/event values, invalid optional flags, non-ASCII identifiers, truncation, overlong fields and trailing bytes.
- [x] Add SHA-256 record digests and an ordered audit-chain verifier that checks sequence continuity, previous-digest links, event digests and per-record signatures.
- [x] Bind the signed state record to the exact audit sequence, previous audit digest and current audit head.
- [x] Add a monotonic-anchor verifier that requires exact revision, runtime ID, state digest, audit sequence/head and key ID equality. Missing or mismatched anchors fail closed; there is no repair or rollback path.
- [x] Add tests for key rotation across audit events, tampering, signature failure, sequence gaps/duplicates/reordering, broken digest links, anchor rollback/advance, unknown keys, malformed encodings and empty first-install audit state.
- [x] Latest code-head run [49312046112](https://github.com/thupra0/JARVIS/actions/runs/49312046112): **17/17 jobs passed**; Python 3.15 full suite **769 tests**, repository-wide compile passed, and the real standard-user AppContainer Guardian/Executor E2E red-team remained green.

### Explicit limits
The test signer is an HMAC test double only. No production CNG ECDSA-P256 key provider, key ACL/provisioning/rotation, protected HKLM monotonic-anchor DACL, SQLite transaction integration, crash-consistency recovery or Windows 11 acceptance is implemented by this codec. It is a pure canonical-format and verification foundation; it must not be used as authoritative production persistence until those adapters and acceptance tests exist.


## 2026-12-14 — Generic Job Object launch path hardened

- [x] Replace generic CreateProcessW then AssignProcessToJobObject with PROC_THREAD_ATTRIBUTE_JOB_LIST creation-time assignment.
- [x] Verify membership through the retained process handle before resume.
- [x] Register retained process/thread handles before resume; retain unresolved cleanup and report cleanup failure.
- [x] Add regression coverage for attribute binding and registry-before-resume ordering; update the Windows failure harness for membership-verification failure.
- [ ] Resolve creator death while inside CreateProcessW/JOB_LIST; the public contract and current evidence do not establish atomic rollback/cleanup.
- [ ] Integrate the reviewed supervisor with GuardianController and the real restricted service, with complete process/resource evidence.

This is reference-adapter hardening only. No local Windows 11 harness was run in this environment. No service installation, privilege grant, machine change, real automation or merge was performed. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


## 2026-12-14 — Creation-time Job Object launch hardening CI green

- [x] Final PR-head hosted Windows run [49327878641](https://github.com/thupra0/JARVIS/actions/runs/49327878641) passed **17/17 jobs**.
- [x] All 15 Python jobs (3.11–3.15, three repetitions each) passed; each full suite passed **777 tests** (11,655 full-suite executions total).
- [x] Each Python job passed 132 focused Guardian integration smoke tests, repository-wide compile, real Windows Job Object supervisor adapter and failure-path harness.
- [x] Python 3.15 run 1/3 logs explicitly report 132 focused smoke tests and 777 full-suite tests; native Job Object adapter reports ActiveProcesses=0.
- [x] Standard-user AppContainer/IPC E2E, process-object checks, launch/DACL probe and bounded credential sweep passed.
- [ ] Still blocked: creator termination while inside CreateProcessW/JOB_LIST; actual restricted SCM service and Session 0 interactive launch; CNG key provisioning/HKLM anchor; WebAuthn enrollment/verification/trusted display; complete process/resource coverage; owner Windows 11 acceptance and independent review.

This is hosted Windows Server evidence for a reference adapter, not production Guardian acceptance. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


## 2026-12-14 — WebAuthn challenge lifecycle prototype added

- [x] Add guardian/webauthn_challenge.py with one-use challenge binding for RESUME and DISENGAGE.
- [x] Bind challenge to purpose, runtime, epoch, revision, state, request ID and canonical confirmation-summary digest.
- [x] Enforce 60-second expiry, one outstanding challenge per purpose, concurrent verification reservation, live snapshot rechecks and five-invalid-attempt cooldown.
- [x] Add 21 synthetic tests and include them in the focused Guardian smoke suite.
- [ ] Native Windows WebAuthn API, credential enrollment/storage/revocation, assertion signature and origin verification, trusted display, durable lockout and GuardianController integration remain open.

The prototype uses an injected verifier and synthetic RP ID/origin. It is not production authentication and does not authorize RESUME or DISENGAGE. Guardian remains NOT PRODUCTION-READY.


## 2026-12-14 — WebAuthn challenge lifecycle prototype CI green

- [x] Final code-head run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438) passed **17/17 hosted Windows jobs**.
- [x] Focused Guardian smoke passed **152 tests**, including 20 WebAuthn challenge lifecycle tests.
- [x] Python 3.15 full suite passed **797 tests**; all 15 Python matrix jobs passed (11,955 full-suite executions total).
- [x] Repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.
- [ ] Native WebAuthn assertion verification, protected credential enrollment/storage, trusted display, durable attempt guard and GuardianController integration remain open. RESUME/DISENGAGE remain disabled.


### F5 concurrent cooldown race fix — 2026-12-14

- [x] Atomic final-consumption cooldown recheck prevents a successful assertion that began before lockout from clearing a cooldown triggered by concurrent invalid assertions.
- [x] Added deterministic concurrency regression coverage; challenge-ledger suite now has 21 tests.
- [x] Latest hosted Windows run [49331947011](https://github.com/thupra0/JARVIS/actions/runs/49331947011) passed 17/17 jobs across Python 3.11–3.15 (three repetitions per version), including focused smoke, full suite, repository-wide compile and Windows harnesses.
- [x] Python 3.15 run 1/3 reports 153 focused smoke tests and 798 full-suite tests.
- [ ] Native WebAuthn, credential enrollment/storage/revocation, trusted confirmation display, durable lockout, GuardianController integration and owner Windows 11 same-user acceptance remain open. No protected transition enabled.


## 2026-12-14 — CNG key ACL principal-policy hardening and CI green

- [x] CNG ACL checks require both the Guardian service SID and an explicit, distinct maintenance SID.
- [x] Remove implicit SYSTEM trust; the only allowed principals are the two explicit configured identities.
- [x] Require protected DACL, exactly two simple allow ACEs and trusted owner; status field is key_acl_principals_verified.
- [x] Add 11 pure policy tests and include them in focused Guardian smoke.
- [x] Hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed **17/17 jobs**; focused smoke passed **164 tests**, Python 3.15 full suite **810 tests**.
- [ ] ACE access-mask semantics are not validated; no KSP-specific generic mapping is assumed. Actual Windows 11 provider/token ACL validation remains blocking.
- [ ] Key provisioning, authenticated SQLite integration, HKLM monotonic anchor and crash/recovery acceptance remain open.

The CNG change is principal-identity hardening only, not production key custody. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


### CNG key ACL principal-policy foundation — 2026-12-14

- [x] Require explicit, distinct Guardian service and owner-authorized maintenance SIDs when ACL inspection is enabled.
- [x] Require protected DACL, exact two-principal allow-list and trusted owner; SYSTEM is not implicitly trusted.
- [x] Expose only key_acl_principals_verified. ACE access masks and provider-specific KSP generic mapping are not verified.
- [x] Add 11 pure policy tests and include them in focused Guardian smoke.
- [x] Hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17 jobs; Python 3.15 smoke 164, full suite 810.
- [ ] Establish Microsoft Platform Crypto Provider/Software KSP access-mask behavior and validate actual service/maintenance tokens on owner Windows 11. No production key provisioned or used.


## 2026-12-14 — Authenticated SQLite repository reference adapter added

- [x] Add guardian/authenticated_sqlite_repository.py with signed state/audit records and an injected atomic monotonic-anchor CAS interface.
- [x] Full verification on reads; explicit FROZEN first-install only; no silent adoption/repair.
- [x] Reverify full snapshot under SQLite write lock; SQLite-first/anchor-second commit; in-transaction full readback before reporting success.
- [x] Bound audit history and reject malformed SQLite column types/lengths.
- [x] Add trigger-tamper, malformed-column, oversized-history and concurrent-writer tests.
- [ ] Concrete protected HKLM anchor, production CNG key provisioning/ACL, crash/power-loss and backup recovery, GuardianController integration and owner Windows 11 acceptance remain open. Test anchor and signer are synthetic; this is not authoritative production persistence.


## 2026-12-14 — Authenticated SQLite prototype hosted CI green

- [x] Final repository code-head run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937) passed **17/17 hosted Windows jobs**.
- [x] Focused Guardian smoke passed **187 tests**; Python 3.15 full suite passed **833 tests**.
- [x] All 15 Python matrix jobs (3.11–3.15, three repetitions each), repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.
- [ ] The authenticated SQLite adapter uses a synthetic HMAC signer and in-memory anchor test double. No production HKLM anchor, CNG key provisioning/access-mask verification, controller integration, crash/power-loss acceptance or owner Windows 11 validation exists.
- [ ] CNG ACL code verifies exact principals only, not access masks. Do not treat it as production key custody.


## 2026-12-14 — Windows HKLM monotonic-anchor adapter prototype added

- [x] Add guardian/windows_registry_anchor.py implementing a pre-provisioned HKLM anchor store with cross-process named-mutex CAS.
- [x] Use a random Global mutex name from the protected key; mutex DACL limited to the Guardian service SID and a distinct maintenance service SID.
- [x] Flush and read back each REG_BINARY anchor write; fail closed on timeout, malformed values, release/flush/readback and cleanup failures.
- [x] Require maintenance identity to be a dedicated NT SERVICE SID, not the interactive user SID.
- [x] Add fake Win32/registry API tests and authenticated repository integration.
- [ ] Registry/mutex ACE masks are not yet validated; current descriptor checks are principal-only. Actual provisioning, DACL rights, real service tokens, owner Windows 11 acceptance and crash/power-loss recovery remain open. No HKLM or service configuration was changed.
