## 2026-12-12 — Continuation checkpoint: implementation paused for owner questions

- Confirmed latest `chatgpt-work` head: `c40a91ef183301edd5709bc06b0bc87a5b67006489e174e1f51d05111299b0bc`. The preceding implementation record and readiness matrix already describe the Guardian/Executor lifecycle work and its limitations; this entry records the exact pause point.
- Rechecked hosted Windows Actions run [48960057844](https://github.com/thupra0/JARVIS/actions/runs/48960057844): **12/12 jobs passed**, Python 3.11–3.14 with three repetitions each; **662 tests per job** plus focused Windows process, Job Object, AppContainer, IPC and Executor lifecycle probes.
- The latest commit after the implementation baseline is a static-boundary test adjustment for the Guardian gateway's keyword-only constructor arguments. No production service deployment or mutating operation was enabled by that change.
- Implementation order reached: (1) AppContainer process/thread DACL and Job Object launch prototype; (2) authenticated local named-pipe peer binding and HMAC framing; (3) handler-free Guardian action gateway; (4) phased Executor authorize/STARTED/handler/completion reference runtime; (5) adversarial lifecycle tests.
- Remaining hard boundaries: Guardian is not installed/launched by SCM; production role/key provisioning and rotation, Session 0 to interactive-session IPC, real Core/Executor product processes, cross-process FREEZE/RESUME, crash reconciliation, handle theft/inheritance, compromised Executor containment and independent completion evidence remain unresolved.
- Default Guardian/Executor registries remain empty. Only a synthetic read-only operation is used in the reference test. Mutating/external-side-effect operations remain disabled.
- **Both primary acceptance items remain OPEN**: validate every rule against real running production components; prove no unauthorized action can bypass Guardian with zero side effects. Hosted prototype CI does not prove either.
- Work is paused here for owner questions. Resume on `chatgpt-work` only; do not touch other branches or claim production readiness.

---

## 2026-12-12 — Move action execution out of Guardian and verify the Executor lifecycle

- Replaced the initial Guardian handler-map gateway with a handler-free `GuardianActionGateway`. Guardian now validates and reconstructs the action, issues and consumes the one-use grant, crosses the controller STARTED boundary, and tracks pending/in-flight work. There is no Guardian-owned Executor handler map.
- Added `ACTION_ABORT` for grants that have not crossed STARTED and `ACTION_COMPLETE` for bounded Executor completion attestations. Disconnect revokes unused grants while preserving STARTED reservations; an unknown result is not treated as proof of cancellation or completion.
- Reworked `ExecutorGuardianClient` into distinct authorize, start, abort and completion phases. The client consumes its local grant before transport writes and never retries after ambiguous STARTED or COMPLETION responses.
- Added `executor/guardian_runtime.py` as a bounded reference runtime around the existing Executor dispatcher. It invokes its local handler only when Guardian returns a valid, authenticated `ACTION_STARTED` response. Lost start acknowledgements do not run the handler; lost completion acknowledgements produce `AUTHORITY_UNRESOLVED` without retry.
- Added adversarial lifecycle tests for authorization/start denial, freeze between authorize and start, replay, cross-connection grant misuse, abort-before-start, completion-before-start, bad completion proof, oversized receipts, disconnect, lost STARTED response, lost completion response, and one-time grant use.
- Hosted Windows run [48960057844](https://github.com/thupra0/JARVIS/actions/runs/48960057844) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each. Each job passed the **662-test full suite**, the focused Guardian/IPC/Executor lifecycle tests, Windows Job Object tests, and native AppContainer process/thread/pipe probes.
- Hosted probe evidence includes same-user standard-token and same-package AppContainer denials for the individually tested sensitive process/thread rights; creation-time Job Object membership before worker resume; and a native AppContainer client connecting to the LOCAL pipe, sending HELLO, and matching exact PID + process creation FILETIME.
- Important limitation: the Executor completion message is an authenticated Executor attestation, not independent proof of arbitrary side-effect termination. The initial registries remain empty by default and only the synthetic read-only test operation is admitted. Mutating/external-side-effect operations are rejected.
- Deployment is still prototype-only: no real SCM-installed Guardian service, owner-approved maintenance installer/service-control DACL, production SID/key provisioning or rotation, real product Core/Executor process loop, cross-process FREEZE/RESUME, complete restart/reconciliation path, local Windows 11 rerun, or verified Session 0 Guardian-to-interactive-session AppContainer pipe binding.
- Both primary Guardian acceptance items remain **OPEN**. This run validates the tested prototypes; it does not prove that every production action is mediated or that every unauthorized execution path has zero side effects. Operational status remains **NOT READY** for desktop automation or ERP.

---



## 2026-12-12 — ChatGPT continuation: repository verification and documentation reconciliation

- Re-read the current GitHub branch versions of `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `NEXT_ACTIONS.md`, `PROJECT_STATUS.md` and the existing session log before editing.
- Verified current `chatgpt-work` head from `PROJECT_STATUS.md`: `c40a91ef183301edd5709bc06b0bc87a5b67006489e174e1f51d05111299b0bc`.
- Verified GitHub Actions run [48960599218](https://github.com/thupra0/JARVIS/actions/runs/48960599218) completed successfully with 12/12 jobs. The jobs cover Python 3.11–3.14, three repetitions each, the 662-test full suite, focused IPC/Gateway/Executor tests, Windows Job Object tests, and native AppContainer/pipe/process probes.
- Inspected current Guardian recovery-password, SQLite backup/repository, Windows identity/named-pipe, authenticated framing, Guardian IPC service, action-gateway and Executor client/registry sources, plus the Guardian and Executor red-team reports and identity-isolation ADR. This was a remote static review only; no local checkout or Python test execution occurred in this session.
- Verified branch divergence using GitHub compare: `chatgpt-work` is reported 1,310 commits ahead and 11 behind `main`; histories are diverged. Current `main` head is `af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b`. No merge, rebase, cherry-pick, force-push, or main-branch change was performed.
- Updated `NEXT_ACTIONS.md` with a current, prioritized queue and explicit prototype-only readiness verdict. Historical checklist entries were preserved.
- Updated `README.md` to reflect the current named-pipe/IPC/gateway/Executor prototypes and the latest verified hosted run, correcting stale claims that no IPC transport prototype existed.
- No source code, owner decisions, security settings, service configuration, or production operation registry was changed. No protected action was enabled.
- Remaining blockers include Session 0/interactive-session pipe binding, production service installation and DACL/maintenance design, protected key/SID provisioning, cross-process emergency control, authenticated anti-rollback storage, ambiguous action recovery, process creator-death/descendant accounting, handle theft/inheritance, independent review, and local Windows 11 validation. Operational verdict remains NOT READY.


## 2026-12-12 — Guardian completion worklist, IPC red-team and verification checkpoint

### Repository baseline and rules
- Re-read the current GitHub branch versions of PROJECT_RULES.md, ARCHITECTURE.md, DECISIONS.md, OWNER_REVIEW.md, NEXT_ACTIONS.md, PROJECT_STATUS.md and the relevant Guardian implementation before changes.
- Worked only on chatgpt-work. No merge, rebase, cherry-pick, force-push or main modification was performed.
- Latest tested Guardian implementation baseline: f2ddcfa5482707772cbd48c612f056e3c43a3c6f286cd03c41d974308807f511. Latest verified branch snapshot: 6ef6962aad16bbe4d8cc57ac135da5379cdb3c4b8d62007aac90f8a724e62f66; later commits in this documentation reconciliation update status and tracking files.

### Implementation and adversarial tests
- Added test_freeze_racing_consumed_capability_before_started_denies_without_handler in tests/test_guardian_executor_end_to_end.py. It deterministically freezes Guardian between capability consumption and the serialized STARTED boundary and asserts the Executor handler is never called, the reservation is cleared and Guardian remains FROZEN.
- Added target-session binding to the Windows IPC prototype:
  - guardian/windows_job.py derives the expected Executor session from the supervisor's retained process handle.
  - guardian/windows_identity.py validates the session identifier, binds the AppContainer object path to the target session, checks the connected pipe client's actual session, and pins PID plus creation FILETIME.
  - guardian/windows_ipc.py and guardian/windows_ipc_service.py pass and require the expected target session.
  - tests/test_guardian_windows_identity.py and tests/test_guardian_windows_ipc_service.py cover session binding and mismatch rejection.
- Added a native same-user full-trust pipe-open probe in tools/windows_identity_harness/guardian_appcontainer_launch_probe.py. Hosted Windows evidence showed a same-user standard process can open the pipe path because the DACL includes the user SID. The server rejects the standard token as non-AppContainer before establishing an authenticated session; no HMAC session bootstrap is issued.
- Added pre-HELLO process-token preflight in guardian/windows_identity.py: query the pipe client PID, open a query-limited process handle, inspect the AppContainer token and process creation FILETIME, check the session reported by the pipe handle, recheck the PID, then read HELLO and perform message-bound impersonation as a second check. This prevents a same-user non-AppContainer client from holding the single pipe instance while Guardian waits for HELLO.
- Added tests for process-token preflight, wrong-session peers, exited-handle/PID lookup races, unauthorized rejection before HELLO and the exact preflight-before-HELLO ordering.
- Updated the static security-boundary test to account for the additional process-handle authentication path and assert the preflight occurs before HELLO is read.

### CI evidence and corrections
- Run 48963742011: 12/12 hosted Windows jobs passed; 686 full-suite tests per job.
- Run 48963898578: 12/12 hosted Windows jobs passed; 686 tests per job; native same-user pipe-open attempt confirmed and rejected before authenticated session establishment.
- The first pre-HELLO implementation attempted to derive the connected peer's session through PID-to-session lookup after opening the process. Native testing exposed a false "process exited" result for the short-lived pipe client. Corrected the preflight to use GetNamedPipeClientSessionId from the connected pipe handle for the client's session, while retaining process-handle session lookup only when the supervisor creates the expected identity.
- Updated static assertions after the new preflight added a third OpenProcess site.
- Run 48964478504: 12/12 jobs passed, Python 3.11–3.14, three repetitions each, 688 full-suite tests per job. The native harness confirmed:
  - same-user standard-token client rejected before HELLO/session establishment (TOKEN_SID_MISSING);
  - legitimate AppContainer worker connected, sent HELLO and matched PID, creation FILETIME and session;
  - tested same-user and same-package process/thread access rights denied.
- Run 48964626110: repeat verification of the harness scope update, 12/12 jobs passed, 688 full-suite tests per job.

### Documentation updated
- ARCHITECTURE.md
- README.md
- PROJECT_STATUS.md
- NEXT_ACTIONS.md
- docs/GUARDIAN_COMPLETION_WORKLIST.md (created)
- docs/GUARDIAN_IPC_THREAT_MODEL.md
- docs/GUARDIAN_READINESS_MATRIX.md
- tools/windows_identity_harness/guardian_appcontainer_launch_probe.py (harness scope statement also clarified)

### Exact source/test files modified
- guardian/windows_identity.py
- guardian/windows_job.py
- guardian/windows_ipc.py
- guardian/windows_ipc_service.py
- tests/test_guardian_executor_end_to_end.py
- tests/test_guardian_windows_identity.py
- tests/test_guardian_windows_ipc_service.py
- tests/test_guardian_static_boundary.py
- tools/windows_identity_harness/guardian_appcontainer_launch_probe.py

### Remaining gates and readiness
- The same-user user-SID ACE allows connection attempts. Preflight rejects them before HELLO, but connection floods, simultaneous opens, endpoint squatting, rate limiting and service availability under attack remain open.
- The prototype now binds the pipe namespace to the target session, but the actual Session 0 Guardian service to interactive-session Executor boundary is not validated with an installed service or on the owner's Windows 11 laptop.
- No SCM service was installed, no administrator elevation was performed, no production service DACL/maintenance principal was configured, and no production key material was provisioned.
- Cross-process FREEZE/RESUME, protected key provisioning/rotation, authenticated anti-rollback persistence, complete crash recovery, creator-death/descendant accounting, independent terminal evidence and integrated independent red-team review remain open.
- Default Guardian and Executor operation registries remain empty. No protected action, real desktop automation, browser automation or ERP access was enabled.
- Operational readiness remains NOT PRODUCTION-READY. Hosted prototype CI is not proof of the complete production trust boundary or the required zero-side-effect acceptance criterion.


## 2026-12-12 — Repeat same-user IPC attempt validation

- Extended the native AppContainer launch/pipe harness to perform three sequential same-user full-trust pipe-open attempts against fresh disposable pipe instances before connecting the legitimate AppContainer worker.
- Hosted Windows run [48964900906](https://github.com/thupra0/JARVIS/actions/runs/48964900906) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each, with **688 full-suite tests per job**.
- Inspected a completed job log: all three standard-token attempts were rejected before HELLO/session establishment (TOKEN_SID_MISSING); the legitimate AppContainer worker then connected, sent HELLO and matched its PID, creation FILETIME and session.
- This is three sequential attempts only. Sustained/concurrent connection floods, service rate limiting, endpoint starvation and emergency-control responsiveness remain open.
- Latest tested branch snapshot for this harness change: 56f740a33cd53d1496be6da111f703479e1cc49e35a6f48e4eae0e5ababb9ca2. Documentation commits after it update the worklist, readiness matrix, threat model, README, project status and next actions.
- No SCM service was installed, no administrator elevation was performed, no production key material or service DACL was provisioned, and no protected operation was enabled.


## Final repository safety check — 2026-12-12

- Final GitHub comparison reports chatgpt-work and main are diverged: chatgpt-work is 1,374 commits ahead and 11 behind.
- The main branch head remains af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b.
- No merge, rebase, cherry-pick, force-push or main-branch change was made. All implementation and documentation work remains on chatgpt-work.
- The latest Guardian worklist and project status explicitly retain NOT PRODUCTION-READY status and the owner-laptop/owner-decision gates.



## 2026-12-12 — Claude review reconciliation and Session 0 fail-closed guard

- Re-read `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `NEXT_ACTIONS.md` and the Guardian completion/readiness documents before implementation.
- Verified GitHub `chatgpt-work` head at `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`. Created isolated branch `chatgpt/guardian-session-boundary-hardening`; no main change, merge, rebase, force-push or destructive history operation.
- Read Claude's full feasibility report from `claude/appcontainer-feasibility-review`. Confirmed K1 from source: the current AppContainer worker launcher uses `CreateProcessW`, which inherits the caller's Windows session. It was unsafe to describe this as a service-to-interactive-session launcher.
- Added `guardian/session_policy.py`: rejects Session 0 for this desktop-worker launcher and requires exact session match.
- Added `inspect_current_process_session_id()` to `guardian/windows_identity.py`.
- Modified `guardian/windows_job.py`: reject Session 0 before launch-side work, bind the expected AppContainer peer identity to the creator's session, and verify the child process handle's actual session before resuming the primary thread.
- Added `tests/test_guardian_session_policy.py` with seven deterministic, platform-independent tests.
- Added `docs/reviews/CLAUDE_REVIEW_RECONCILIATION_2026-12-12.md`. Corrected stale review statement: `DECISIONS.md` §11 already approves the Guardian restricted service identity model; it does not approve Core/Executor identities or installation. Also noted client-side service-token verification helpers exist, while their full production call-path wiring and cross-session access remain unverified.
- Updated architecture/worklist/readiness language to make the new guard's narrow effect explicit. It blocks the wrong Session 0 launch path; it does not implement a cross-session launcher.
- Hosted CI for this branch is pending at the time of this log. No Windows-specific execution, local Windows 11 test, service installation, elevation, Job Object experiment, AppContainer provisioning, or protected action was performed.
- Remaining readiness blockers unchanged: actual SCM service and DACL validation; interactive-session launcher and Session 0 IPC; production role/key custody; authenticated cross-process FREEZE/RESUME; authenticated anti-rollback storage; creator-death/descendant/handle containment; operation-specific cancellation/terminal evidence; availability flood testing; independent review and owner Windows 11 acceptance.



## 2026-12-12 — Final hosted validation: standard-user isolation and IPC rate limiting

- Added a disposable standard-user runner script `tools/windows_identity_harness/run_standard_user_probe.ps1`. On the hosted runner only, it creates a temporary non-administrator local account, runs the integrated AppContainer/process-object/pipe probe with `JARVIS_REQUIRE_STANDARD_USER=1`, and removes the account in a finally block. The probe asserts `IsUserAnAdmin()` is false before running the attack checks.
- Added the `standard-user-appcontainer` workflow job. The job compiles the native named-pipe peer helper and runs the integrated probe as the temporary standard user. It passed in run 48984011146.
- Confirmed the integrated probe's existing checks include same-user standard-token sensitive process/thread access denials, a second process impersonating the exact same AppContainer package token against the retained target process/thread, three unauthenticated same-user pipe attempts rejected before HELLO/session establishment, and a legitimate AppContainer pipe peer authenticated against exact process instance/session. Passing the probe means its assertions completed successfully; it remains prototype evidence, not full malware resistance.
- Added `guardian/rate_limit.py`, a thread-safe nonblocking token bucket. Wired it into `GuardianExecutorPipeService` with capacity 5 and one token refill per second. All attempts, including failed peer authentication, consume budget. Rate-limiter exceptions return `RATE_LIMITER_UNAVAILABLE` and release the service lock.
- Added `tests/test_guardian_rate_limit.py` (7 cases) and `tests/test_guardian_ipc_rate_limit.py` (3 integration cases), plus two static assertions that the Session 0 launch guard precedes profile/process creation and child session verification precedes resume.
- Intermediate hosted runs exposed a test-only fake-clock timeline error and floating-point refill boundary. Corrected the test clock sequence and applied a 1e-12 comparison tolerance; the final run passed.
- Final hosted run [48984011146](https://github.com/thupra0/JARVIS/actions/runs/48984011146): **13/13 jobs passed** (12 Python 3.11–3.14 matrix repetitions plus one standard-user AppContainer job). Each matrix job passed **707 full-suite tests**; the focused IPC rate-limit step passed **10 tests**; compileall, Guardian smoke, Windows Job Object adapter and failure-path harnesses, AppContainer identity/process-object and integrated pipe probes passed.
- This is hosted Windows Server 2025 evidence. It is not Windows 11 local acceptance and does not test a real SCM-installed Guardian service in Session 0. No owner laptop tests, elevation, service installation, system-wide security changes, or protected actions occurred.
- Production readiness remains blocked by the real service/session boundary, service/process DACL acceptance, production key custody and role identity, cross-process FREEZE/RESUME, authenticated anti-rollback persistence, creator-death/descendant/handle containment, per-operation cancellation and independent terminal evidence, sustained flood/endpoint-squatting testing, independent review and local Windows 11 acceptance.


## 2026-12-14 — Session 0 / interactive-session launch feasibility

- Re-read the owner project rules and current PR branch implementation. Reviewed `guardian/windows_job.py`, `guardian/windows_ipc.py`, `guardian/windows_ipc_service.py`, `guardian/windows_identity.py`, `guardian/session_policy.py`, the IPC threat model, role identity options, readiness matrix, and F2/F7 owner review.
- A targeted regression run caught a real defect in the pipe path: `GetAppContainerNamedObjectPath` returns the caller's session path, but `_qualify_appcontainer_local_pipe_name()` previously kept that `Sessions\\N` prefix instead of rewriting it to the supplied Executor session. For a Session 0 service, this could create the pipe under Session 0. Fixed the resolver to always call `_bind_appcontainer_object_path_to_session(object_path, session_id)`. The existing test now mocks Session 1 from the API and requests Session 9, asserting the resulting path is Session 9. The server independently checks `GetNamedPipeClientSessionId`.
- The actual unresolved composition is process-instance binding. `GuardianExecutorPipeService.for_managed_executor()` obtains PID + creation FILETIME from a supervisor-owned `ManagedProcess`. A Session 0 Guardian cannot use the existing `CreateProcessW` path to create an interactive worker; the launcher now refuses Session 0. A bootstrap-supplied PID or metadata cannot replace the retained process handle as proof.
- Official Microsoft API review: `CreateProcessW` uses caller security context; `WTSQueryUserToken` requires LocalSystem and `SeTcbPrivilege`; `CreateProcessAsUser` typically requires `SeIncreaseQuotaPrivilege` and may require `SeAssignPrimaryTokenPrivilege`; Windows interactive services are not recommended for new code. Sources are linked in `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md`.
- Further Windows API research identified a better candidate to prototype first: Guardian can impersonate a same-user interactive launch-pipe client, duplicate its primary token, validate the actual user/session/integrity facts, and call `CreateProcessAsUserW` for only a fixed AppContainer Executor. Guardian would retain the exact process handle, avoiding broker-supplied PID trust and LocalSystem/SeTcb. This requires inspecting the actual virtual service token for `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege` and `SeAssignPrimaryTokenPrivilege`; `CreateProcessAsUserW` also requires interactive desktop ACL handling and the AppContainer attribute combination needs real Windows 11 proof. No privilege/API approval is assumed. The user-session bootstrap remains a fallback, not the preferred first experiment.
- Added `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md`, proposed OPEN owner review F8, and twelve new tests across `tests/test_guardian_session_launch_boundary.py` and `tests/test_guardian_windows_ipc_service.py`. The service constructor and pipe factory also reject Session 0, and a static contract test ensures the namespace resolver actually rewrites the API-returned session. The Guardian IPC service constructor and Executor pipe factory now reject Session 0 before service identity lookup or pipe creation. Updated the existing AppContainer pipe namespace test to request Session 9 while the mocked API returns a Session 1 base path, proving the path rewrite targets Session 9.
- Added an explicit workflow step for the new session-boundary tests. The first run exposed that the namespace resolver kept the API-returned Session 1 path instead of targeting Session 9; fixed it to always rebind. A subsequent run exposed a test-ordering assumption about service identity inspection; the constructor now validates the expected interactive session first, then verifies its own restricted service identity.
- Final hosted run [49186748208](https://github.com/thupra0/JARVIS/actions/runs/49186748208) passed **13/13 jobs**: 12 Python matrix jobs across 3.11–3.14 (three repetitions each) and one dedicated standard-user AppContainer job. Every matrix job passed **719 full-suite tests**. The session-boundary suite passed 11 tests; the service-constructor Session 0 rejection test passed in the IPC service tests. The integrated standard-user AppContainer/process-object/pipe probe passed. Hosted OS was Windows Server 2025, not the owner's Windows 11.
- No service was installed, no privilege was added, no LocalSystem change, no Task Scheduler task, no owner-laptop process launch, and no protected operation. Production readiness remains blocked.

## 2026-12-14 — Production-hardening continuation

- User confirmed immediate safety and delegated technical choices for JARVIS to the assistant. This delegation was applied conservatively and recorded in DECISIONS.md §12. It does not authorize service installation, elevation, new service privileges, machine-wide security changes, protected actions, or a merge.
- Re-fetched PR #9 and PR #10 metadata, current source files, workflow and latest hosted results. PR #9 remains draft/open; PR #10 remains draft/open. Created a separate branch chatgpt/guardian-production-hardening from PR #9 head and draft PR #11 targeting chatgpt-work.
- Found an additional native IPC lifetime race by reviewing PR #10's patch and current GuardianExecutorChannel implementation: concurrent full-duplex I/O could still be using the shared pipe handle when another thread closed it. Applied the drain-before-close fix and added deterministic regression coverage.
- PR #11 hosted workflow run 49225223855 completed 13/13 jobs successfully. It validates the code/test snapshot at 1d6ae32581ea340ca1212ef7bbfe7b9d733909635c666180a5e9734b3cde747d; subsequent commits are documentation-only. Latest documentation-head run 49225582868 was pending with no jobs yet returned when last checked.
- No local Windows 11 access, SCM installation, elevation, privilege change, Job Object stage, real desktop action or ERP pilot occurred.
- Next: verify CI, review the new channel code and tests, then continue with the highest-risk offline Guardian gaps: protected key/anti-rollback adapter design, exact service launch preconditions, WebAuthn challenge contracts, and operation-specific cancellation evidence. Keep all protected operations disabled.


## 2026-12-14 — Additional Guardian security design work

- Researched Microsoft WebAuthn API and CNG/KSP references. Confirmed native WebAuthNAuthenticatorGetAssertion accepts an HWND, RP ID, client data and assertion options; the options include an explicit user-verification requirement. Microsoft documents that the assertion signature represents authenticator consent to a specific transaction.
- Added docs/GUARDIAN_WEBAUTHN_DESIGN.md with challenge and assertion verification requirements, credential enrollment/revocation, UI trust caveats, rate limiting and Windows 11 acceptance cases.
- Added docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md with CNG ECDSA P-256/SHA-256 record signing, a signed audit chain, TPM-backed provider preference, software KSP fallback, protected HKLM monotonic anchor and cross-store crash semantics.
- Updated DECISIONS.md §12.6 to specify ECDSA P-256/SHA-256 and audit-chain signing.
- Extended IPC channel teardown tests to cover concurrent close callers and sticky native close failure. Run 49225771038 was in progress when this log entry was written.
- These are design and test changes only. No WebAuthn/CNG/registry implementation, local service install, elevation, privilege change or owner Windows 11 acceptance occurred.


## 2026-12-14 — FREEZE policy and repository hygiene hardening

- Added GuardianOperationSpec.freeze_policy with explicit values CANCEL_BEFORE_SIDE_EFFECT, TERMINATE_AND_VERIFY, FINISH_TO_SAFE_POINT and OUTCOME_UNKNOWN. The default is OUTCOME_UNKNOWN. Guardian policy denies unknown and all currently unsupported classes; the action gateway permits only CANCEL_BEFORE_SIDE_EFFECT until the actual supervisor/evidence providers exist.
- Added regression coverage for missing classification, invalid values and unsupported policy classes. Hosted runs 49226523917 and 49226683665 failed because older synthetic reference-flow/capability-ledger fixtures did not explicitly declare the new policy. Updated both fixtures; do not hide those failures in the history.
- Added tools/Scan-JARVIS-Secrets.ps1, a limited value-suppressing pattern scan, and a dedicated Windows CI job using full reachable history. The scanner job passed in 49227168549. Added a synthetic current-file/history fixture that asserts values are suppressed; latest workflow result is pending.
- Integrated the Session 0 namespace regression fixture, RT-49/RT-50 red-team entries and named-pipe/RPC/AF_UNIX/TCP transport comparison from the separate IPC review branch.
- No real cancellation mechanism, production service, WebAuthn, CNG/registry anchor or local Windows 11 acceptance was performed.


## 2026-12-14 — Hosted FREEZE policy and credential-sweep validation

- Run 49227168549 passed 14/14 hosted jobs: 12 Python matrix jobs, standard-user AppContainer probe and bounded repository credential sweep.
- Each Python job passed 724 full-suite tests; 8,688 full-suite test executions across the 12 jobs.
- The bounded scan reported no matches for its six selected credential patterns in tracked text files or reachable Git history. It explicitly states that it is not a complete secret/privacy audit.
- Freeze policy enforcement is validated: missing classification defaults to OUTCOME_UNKNOWN, unknown/unsupported classes are denied, and current gateway allows only CANCEL_BEFORE_SIDE_EFFECT.
- The preceding two failed CI runs were caused by synthetic test fixtures missing the new explicit policy. All affected fixtures were updated; no failure was suppressed.
- The current workflow adds synthetic current-file/history redaction tests; run 49227389748 was pending for the latest head when this entry was added.


## 2026-12-14 — Credential scanner CI harness follow-up

- Run 49229338443 confirmed the main bounded credential scan passes on Windows PowerShell 5.1 with no matches for the six selected patterns in tracked files or reachable history.
- The same job's synthetic test failed because the fixture file was not being tracked in the temporary repository. Earlier synthetic iterations also exposed a literal test key in the workflow and a PowerShell working-directory assumption. These were harness issues, not detected real credentials.
- Reworked the scanner to accept an explicit RepositoryRoot and use git -C for both tracked files and history. Reworked the synthetic workflow to construct fake values at runtime, test exact allowlisting, current-file detection and history detection, and force-add fixture.md.
- Latest branch head bd47316f65892e09534e79d859b5d708b6a15eea879ea50fa7286d0e63f2deaf had no returned workflow result yet.


## 2026-12-14 — Final scanner harness exit-code fix

- Run 49229544108: 12/12 Python matrix jobs and the standard-user AppContainer job passed; each Python job passed 724 tests. The main repository scanner passed under Windows PowerShell 5.1 and reported no selected-pattern matches.
- Synthetic redaction assertions reached the end of their checks, but the outer PowerShell workflow step exited 1 because the expected child scanner exit code remained in LASTEXITCODE. The harness now captures and resets LASTEXITCODE after each expected child result.
- Run 49229861365 is queued/running against the corrected workflow head. No pass is claimed yet.


## 2026-12-14 — Complete latest hosted Guardian validation

- Run 49229861365 passed 14/14 hosted Windows jobs: 12 Python matrix jobs, standard-user AppContainer probe and bounded credential sweep.
- Each Python job passed 724 full-suite tests (8,688 full-suite executions across the matrix).
- Secret-sweep job passed under Windows PowerShell 5.1. Synthetic tests under PowerShell 7 passed: exact synthetic allowlist, current-file positive detection, historical positive detection and value redaction.
- No matches for six selected credential patterns in tracked text files or reachable Git history. The scanner explicitly states it is not a complete secret/privacy audit.
- The code/workflow snapshot tested is 7520e290b6b2eacb1860efc6af12d88957f142d25f16763d8ea5f41bb60b9c60. Later commits are documentation-only.
- Windows Server 2025 hosted evidence only; owner Windows 11 acceptance and all production Guardian gates remain open.

## 2026-12-14 — Scanner false-negative hardening

Reviewed the latest scanner implementation on `chatgpt/guardian-production-hardening` after the synthetic fixture CI work. Found that the scanner's global `$knownSyntheticValues` exception suppressed one exact AWS-shaped value in every tracked file and every reachable history diff. Even though the value was synthetic, a global exception creates an avoidable false-negative rule.

Changed:
- `tools/Scan-JARVIS-Secrets.ps1`: removed all value allowlisting. Every match of the six configured patterns is now reported by path/line only, with values suppressed.
- `.github/workflows/guardian-policy-tests.yml`: the fixture starts clean, commits the former allowlisted AWS-shaped value as the positive sample, verifies current-tree detection and value redaction, then removes it and verifies reachable-history detection and redaction.

Commits:
- Scanner: `272e427cf4a7e46400a790741e5b2461c3a35966f6cc1b821e1fe8855b76eac1`
- Workflow fixture: `883dfb5d024554e25802b8a646bf83c9d9ac3b78319bafe12dbe29005df689a6`

Validation status: source writes were accepted by GitHub. No new Actions run was returned for either `pull_request` or `push` event when queried by the latest commit SHA. The previous run `49229861365` passed 14/14 jobs but predates this change and is not evidence for the new scanner. New scanner + full matrix validation is PENDING. No local PowerShell runtime was used in this environment.

Security boundary unchanged: no SCM service installation, elevation, privilege changes, protected action, real desktop/ERP action, or merge. No claim of production readiness. `main`, `chatgpt-work`, PR #9 and PR #10 were not intentionally modified.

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


## 2026-12-14 — Python 3.15 CI completion

- Re-fetched PR #11, its workflow, and the project rules/architecture/decisions before reconciling CI status.
- Confirmed workflow commit `598310675df5f655d44da5636e7a66a1a408b5a07b8ae00538fdc6fad4999cf0` is the current PR #11 head.
- GitHub Actions run [49248272984](https://github.com/thupra0/JARVIS/actions/runs/49248272984) completed successfully: **17/17 jobs**. This includes 15 Python jobs across 3.11–3.15 (three repetitions per version), the standard-user AppContainer probe and bounded credential sweep.
- Verified all three Python 3.15 jobs passed repository-wide `python -m compileall -q .`, full unit suite, focused security/IPC/Executor tests, Job Object tests and AppContainer probes. Retrieved the Python 3.15 run 1/3 job log; it explicitly reports **724 tests** and **OK**. The other Python 3.15 repetitions also show successful compile and full-suite steps.
- The previous commit-specific run lookup had returned an empty list, but the canonical Actions run listing subsequently exposed the completed run. No workflow trigger modification was needed; the run was a `pull_request` event for PR #11.
- Updated continuity documentation and PR #11 validation summary. No source code or workflow changes were needed beyond the already-committed Python 3.15 matrix and repository-wide compile step.

Hosted runners are Windows Server, not the owner's Windows 11 laptop. The six-pattern scanner is not a comprehensive secret/privacy audit. No service installation, elevation, privilege change, protected action, real desktop/ERP action or merge occurred. `main` remains untouched; Guardian remains **NOT PRODUCTION-READY**.


## 2026-12-14 — Guardian descendant-drain and bypass red-team implementation

### Source review and implementation
- Re-read the active branch's project rules, architecture, decisions, owner review, Guardian completion worklist, process-supervision contract, Guardian action gateway/policy/capability/controller, Executor runtime/client, Windows IPC identity/service adapters, and existing Windows Job Object harnesses before changing code.
- Identified a gap in the Windows supervisor: the old termination result waited for retained direct process handles but did not independently verify the entire Job Object had drained. A parent process exiting is not enough to prove all inherited descendants have exited.
- Added a Job Object accounting query through `QueryInformationJobObject(JobObjectBasicAccountingInformation)`. The verified path waits on direct retained handles, captures exit codes, releases those process/thread handles, then polls the kernel's `ActiveProcesses` count to zero under one bounded deadline.
- Made public `terminate_all()` delegate to the verified-drain path. The supervisor latches shutdown-only mode as soon as termination begins and refuses later launches/resumes. Cached exit codes keep `wait()` truthful after the original process handles are released.
- Added a real Windows parent-plus-four-child harness test; it verifies each child joined the Job Object before terminating and requires `ActiveProcesses == 0`.
- Expanded Guardian gateway abuse tests to cover unauthenticated/non-channel input, wrong channel direction, forged peer identity rejected at channel construction, malformed envelope fields, schema/type confusion, same connection ID with a different principal, and expired capabilities.

### Exact files modified in this work
- `guardian/windows_job.py`
- `tests/test_guardian_windows_job_reference.py`
- `tools/windows_job_harness/test_supervisor_failure_paths.py`
- `tools/windows_job_harness/test_supervisor_adapter.py`
- `tests/test_guardian_action_gateway.py`
- `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`
- `PROJECT_STATUS.md`
- `NEXT_ACTIONS.md`
- `TASK_BOARD.md`
- `SESSION_LOG.md`

### Hosted validation
- Latest PR-head commit: `6ba87dc1e6877a72a4e679db09257f082120b7ba02cc8e6ceb173beae61734fc`.
- GitHub Actions run [49301735888](https://github.com/thupra0/JARVIS/actions/runs/49301735888): **17/17 jobs passed**.
- Matrix: Python 3.11–3.15, three repetitions each; plus standard-user AppContainer isolation and bounded credential sweep.
- Python 3.15 run 1/3 log: repository-wide `python -m compileall -q .` passed, full suite **747 tests**, focused Guardian smoke **131 tests**.
- Native Windows supervisor harness: parent plus four inherited children were terminated and Job Object accounting reached `ActiveProcesses=0`; cached parent exit code was verified after the original handle was released.
- The scanner remains limited to six selected credential patterns; it is not a comprehensive secret/privacy audit.

### Readiness and limits
This closes a specific process-supervisor evidence gap in the reference adapter and adds gateway-level bypass regression tests. It does **not** close the full Guardian completion goals. The supervisor is not wired into GuardianController's complete shutdown evidence, and Job Object accounting cannot prove processes created outside the Job Object or non-process resource release. The CreateProcessW/JOB_LIST creator-death window, real restricted SCM service, service DACL, cross-session service IPC, CNG/TPM + HKLM persistence, WebAuthn, cross-process emergency controls, independent review and owner Windows 11 acceptance remain open. No service installation, privilege grant, elevation, protected action, real desktop/ERP action or merge occurred; `main` remains untouched.


## 2026-12-14 — Real AppContainer Guardian/Executor pipe E2E

### Integration work
- Added `tools/windows_identity_harness/guardian_pipe_e2e_probe.py` and `guardian_pipe_e2e_client.py`. The parent creates a disposable AppContainer profile, packages a minimal Python runtime and JARVIS modules into that profile's LocalState, launches a separate AppContainer Executor suspended and Job Object-assigned, then starts the real Guardian pipe service adapter.
- The integration uses the actual `GuardianExecutorPipeService`, named-pipe creation/connection, authenticated session bootstrap/READY/ACCEPTED handshake, `GuardianActionGateway`, `ExecutorGuardianClient` and `GuardianBoundExecutor`.
- The server binds to the exact managed AppContainer process and verifies the real client PID, creation FILETIME, user SID, session and package SID before accepting the channel.
- A bounded synthetic `files.read` operation completed through the real pipe. The Executor handler ran exactly once.
- Over the same authenticated channel, four attacks were attempted and denied: unknown `process.launch`, execute with no capability, replay of a consumed capability, and forged completion without a started action.
- After client disconnect, the Guardian gateway had no pending grants or in-flight request IDs, and the controller action registry had no in-flight actions.
- The standard-user probe also rejected same-user non-AppContainer pipe connections before HELLO/session establishment.

### Test-only identity boundary
This is deliberately not represented as a production service test. The server host is a standard-user process; the harness patches `verify_current_process_service_identity` and substitutes the client-side service-SID verification. The client connector binds the pipe to the expected server PID and same user SID; it does not prove the server is running as `NT SERVICE\\JARVISGuardian`. The server-side AppContainer peer authentication and HMAC session protocol are real. The controller repository is an in-memory test fixture and the handler is a synthetic read-only fixture, not real filesystem access.

### Latest validation
- Latest PR-head commit: `781733add3535b27b552b99a440bddd600103cdb72d2425358d77bfe1aa23287`.
- GitHub Actions run [49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895): **17/17 jobs passed**.
- Standard-user job logs explicitly report the real AppContainer Executor → named pipe → Guardian service adapter → GuardianActionGateway → Executor runtime flow, one handler invocation, all four attack denials, exact AppContainer peer authentication, and empty Guardian pending/in-flight state after disconnect.
- Python 3.15 run 1/3: repository-wide `python -m compileall -q .` passed, full suite **747 tests**, focused Guardian smoke **131 tests**.
- Job Object parent/four-child harness verified `ActiveProcesses=0`; cached parent exit code remained available after handle release.
- The credential scanner remains a six-pattern bounded sweep, not a comprehensive secret/privacy audit.

### Remaining blockers
Actual restricted SCM service identity, service-object DACL, Session 0 to interactive IPC, production persistent repository/key custody, WebAuthn, cross-process emergency controls, launch-coverage/creator-death closure, independent same-user review and owner Windows 11 acceptance remain open. No service installation, elevation, privilege change, protected action, real desktop/ERP action or merge occurred; `main` remains untouched.


### Additional files for the real AppContainer pipe E2E
- `tools/windows_identity_harness/guardian_pipe_e2e_probe.py` — disposable AppContainer profile/runtime setup, real Guardian pipe service host, server thread, action gateway assertions and cleanup.
- `tools/windows_identity_harness/guardian_pipe_e2e_client.py` — AppContainer-side Executor client, test-only server PID/user binding, real authenticated channel, valid dispatch and unauthorized replay/forgery attempts.
- `tools/windows_identity_harness/guardian_appcontainer_launch_probe.py` — invokes the pipe E2E only when running under the dedicated standard-user probe environment.
- `tools/windows_identity_harness/run_standard_user_probe.ps1` — captures standard-user stdout/stderr for diagnosis while retaining the short encoded child command.
- `.github/workflows/guardian-policy-tests.yml` — extends the standard-user AppContainer job timeout for the runtime-copy and real process-boundary probe.
- `tests/test_executor_dispatcher.py` — replaces a 10 ms wall-clock timing assertion with a deterministic fake monotonic clock after an intermediate CI run exposed scheduling flakiness.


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


## 2026-12-14 — Generic Job Object launch containment hardening

Inspected the current PR #11 branch implementation and process-supervision contract. The generic WindowsJobSupervisor.launch() still used CreateProcessW(CREATE_SUSPENDED) followed by AssignProcessToJobObject, unlike the AppContainer path which already used PROC_THREAD_ATTRIBUTE_JOB_LIST. This left a deterministic creator-death interval after process creation returned and before assignment.

Changed guardian/windows_job.py so generic launch uses PROC_THREAD_ATTRIBUTE_JOB_LIST, creates suspended with extended startup info, registers retained process/thread handles before resume, verifies IsProcessInJob through the retained process handle, and uses the existing fail-closed retained-handle cleanup path. Cleanup wait/handle-close failure now remains recorded and raises rather than silently returning from the abort path.

Updated tests/test_guardian_windows_job_reference.py with a mocked contract test for exact JOB_LIST binding, the supervisor's Job Object handle, extended startup info, membership check and registry-before-resume ordering. Updated tools/windows_job_harness/test_supervisor_failure_paths.py to inject a failed creation-time membership verification instead of a now-removed post-creation assignment failure.

Files modified in this checkpoint: guardian/windows_job.py, tests/test_guardian_windows_job_reference.py, tools/windows_job_harness/test_supervisor_failure_paths.py, docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md, docs/GUARDIAN_COMPLETION_WORKLIST.md, ARCHITECTURE.md, PROJECT_STATUS.md, NEXT_ACTIONS.md, TASK_BOARD.md.

Validation is pending on the updated PR head. No Windows runtime was available in this environment. The existing AppContainer path already used JOB_LIST; this change brings the generic reference path into alignment. It does not resolve creator death while inside CreateProcessW, does not wire the supervisor into GuardianController/SCM, and does not prove process-creation coverage or resource release. No local Windows 11 execution, service installation, elevation, privilege change, protected action or merge occurred.


## 2026-12-14 — Creation-time Job Object launch hardening validated

Final PR-head run [49327878641](https://github.com/thupra0/JARVIS/actions/runs/49327878641) completed **17/17 hosted Windows jobs successfully**. All 15 Python matrix jobs (3.11–3.15, three repetitions each) passed the focused Guardian smoke, full unit suite, repository-wide compile, real Windows Job Object supervisor adapter, supervisor failure-path harness and AppContainer probes. Python 3.15 run 1/3 logs explicitly report **132 focused smoke tests** and **777 full-suite tests**. The native supervisor adapter reports Job Object ActiveProcesses=0; the failure-path harness confirms failed creation-time membership verification is terminated/reaped or remains retained as unresolved. Standard-user AppContainer/IPC E2E and bounded credential sweep also passed.

The first iterations exposed three test/implementation integration defects (cleanup helper rename, mocked native handle representation and assertion indentation/error text); each was corrected from actual CI logs, and the final exact PR head passed. The previous failed runs are retained in GitHub Actions history and are not represented as passing.

This remains hosted Windows Server evidence. The generic launch path's post-return/pre-assignment gap is removed by JOB_LIST, but creator termination while CreateProcessW itself is in progress remains unresolved. The supervisor is not wired into the production GuardianController or installed restricted SCM service. No owner Windows 11 harness, service installation, elevation, privilege change, protected action, real desktop/ERP action or merge occurred.


## 2026-12-14 — WebAuthn challenge lifecycle prototype

Added guardian/webauthn_challenge.py and tests/test_guardian_webauthn_challenge.py. The in-memory ledger issues 32-byte random challenges for RESUME and DISENGAGE, binds them to purpose/runtime/epoch/revision/state/request ID and a canonical confirmation-summary digest, expires them after 60 seconds, allows one outstanding challenge per purpose, reserves concurrent verification, rechecks the current snapshot before and after an injected verifier, and applies the selected five-invalid-attempt/60-second cooldown. Added 21 synthetic tests and included the module in tools/guardian_smoke_test.py.

This does not call Windows WebAuthn, parse or verify native assertions, provision credentials, establish trusted display, persist cooldown state, or integrate with GuardianController. Synthetic RP ID/origin are test-only. It does not close F5 and cannot authorize RESUME/DISENGAGE. CI validation is pending.


## 2026-12-14 — WebAuthn challenge lifecycle CI green and API blockers researched

Added the pure in-memory WebAuthn challenge ledger, 21 synthetic tests, and smoke-suite inclusion. The ledger binds one-use challenges to purpose/runtime/epoch/revision/state/request/confirmation digest, enforces 60-second expiry and five-invalid-attempt cooldown, prevents concurrent double consumption, and rechecks the live Guardian snapshot before and after the injected verifier.

Hosted run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438) passed **17/17 jobs**. The focused Guardian smoke passed **152 tests**; Python 3.15 full suite passed **797 tests**. All 15 Python matrix jobs, repository-wide compile, native Job Object harnesses, AppContainer/IPC E2E and bounded credential sweep passed.

Researched Microsoft's CreateProcessAsUserW contract: the caller typically needs SeIncreaseQuotaPrivilege and may need SeAssignPrimaryTokenPrivilege; interactive winsta0\default launch also requires DACL changes to both the window station and desktop. F8 forbids granting those privileges and no desktop ACL mutation path is approved. The route may be infeasible under the restricted service identity; actual token inventory is mandatory, and absent privileges mean fail closed.

Researched native WebAuthNAuthenticatorGetAssertion: its HWND is the window used to display the UI. A Session 0 service cannot assume an interactive HWND, and the HWND parameter does not prove that the exact transition details were shown securely. Trusted interactive display and same-user spoof/overlay acceptance remain blocking. No service installation, elevation, privilege change, owner Windows 11 experiment, protected action or merge occurred.


## 2026-12-14 — WebAuthn concurrent cooldown race closure

A review of the in-memory challenge ledger identified a race: a successful assertion could begin verification before the invalid-attempt threshold was reached, then complete after a concurrent set of invalid assertions triggered cooldown. The success path previously cleared the cooldown. The ledger now rechecks cooldown under its lock at final challenge consumption and refuses success if cooldown became active. Added a deterministic concurrency regression test and corrected the verifier-infrastructure-error test name. Challenge-ledger tests: 21.

Hosted Windows validation for final code head: run [49331947011](https://github.com/thupra0/JARVIS/actions/runs/49331947011), 17/17 jobs passed. Python 3.11–3.15 matrix, three repetitions per version. Python 3.15 run 1/3 passed 153 focused Guardian smoke tests, 798 full-suite tests, repository-wide compile, Job Object supervisor adapter and failure-path harness. Dedicated AppContainer isolation and bounded credential-sweep jobs passed.

Still not production WebAuthn: verifier remains injected, no native assertion parsing/signature/credential validation, trusted display, protected credential store, durable cross-process lockout or GuardianController integration. Owner Windows 11 acceptance and service identity constraints remain blockers. No protected transitions enabled.


## 2026-12-14 — CNG key ACL principal-policy hardening

Reviewed guardian/windows_cng.py against DECISIONS.md §12.6 and found the existing ACL policy implicitly allowed SYSTEM plus the Guardian service SID, while the selected design calls for Guardian plus an owner-authorized maintenance identity. Changed the signer to require an explicit, distinct maintenance SID whenever protected ACL checks are enabled. The owner and exact two allowed ACE principals must be either the Guardian service SID or configured maintenance SID; SYSTEM is not silently added. Renamed the status field to key_acl_principals_verified.

Reviewed guardian/windows_identity.py and found that the descriptor inspector parses ACE types/flags and SIDs but not ACE access-mask semantics. Its docstring now explicitly states this limitation. Microsoft documentation does not provide an authoritative KSP generic mapping in the references reviewed, so the code does not guess. This is principal-structure validation only, not proof of signing-only access, key non-deletion or immutable ACL. Production key custody remains blocked.

Added tests/test_guardian_windows_cng_policy.py with 11 pure policy tests, updated the Windows CNG test to require the maintenance SID, and included the pure policy suite in the focused Guardian smoke.

Hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed **17/17 jobs**. Focused Guardian smoke passed **164 tests**, Python 3.15 full suite passed **810 tests**, and all 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.

No key provisioning, registry anchor, SQLite integration, service installation, privilege change, local Windows 11 experiment, protected action or merge occurred.


## 2026-12-14 — CNG key ACL principal-policy hardening

The CNG signer now requires an explicit distinct Guardian service SID and maintenance SID when ACL checks are enabled. It requires a protected DACL with exactly those two simple allow principals and owner equal to one of them; SYSTEM is no longer an implicit trusted principal. The result field is deliberately named key_acl_principals_verified. The descriptor inspector rejects deny/inherited/unsupported ACE types and duplicate principals, but does not validate ACE access masks or provider-specific rights. No claim is made that the service ACE is signing-only or cannot alter/delete the key.

Added 11 pure policy tests in tests/test_guardian_windows_cng_policy.py and included them in tools/guardian_smoke_test.py. Hosted Windows run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17 jobs. Python 3.15 run 1/3 passed 164 focused Guardian smoke tests and 810 full-suite tests; all 15 Python matrix jobs passed.

Production CNG key custody remains blocked pending authoritative KSP access-mask semantics and owner Windows 11 verification under the actual restricted Guardian service and maintenance identities. No key provisioning, privilege changes or production persistence integration occurred.


## 2026-12-14 — Authenticated SQLite reference repository and red-team review

Added guardian/authenticated_sqlite_repository.py, implementing the GuardianRepository contract over signed state/audit rows and an injected monotonic-anchor CAS protocol. It requires explicit FROZEN first-install, verifies the complete signed chain and anchor on reads, bounds history and column types, re-verifies under BEGIN IMMEDIATE, commits SQLite before advancing the external anchor, poisons on ambiguous anchor failure, and verifies the exact snapshot inside the write transaction against the proposed anchor before SQLite COMMIT.

A review identified two additional attack surfaces and closed them in the adapter: SQLite triggers can mutate a row during commit, and dynamically typed SQLite columns can return TEXT/other values in nominal BLOB columns. in-transaction readback before SQLite COMMIT now rejects trigger-induced tampering, and row types/lengths are checked before decoding. Added concurrent-writer coverage to prove two repository instances cannot both commit from the same snapshot. The authenticated SQLite test suite contains 23 tests; the Windows registry anchor suite contains 23 tests.

This is still an offline adapter: the anchor store is an injected protocol with an in-memory test implementation, the signer is a synthetic HMAC test double, and there is no protected HKLM anchor, production CNG key provisioning/ACL, power-loss acceptance, GuardianController integration or Windows 11 owner acceptance. CI validation for the latest persistence hardening is pending.


## 2026-12-14 — Authenticated SQLite repository prototype validated

Final repository code-head hosted run [49339805688](https://github.com/thupra0/JARVIS/actions/runs/49339805688) passed **17/17 jobs**. Focused Guardian smoke passed **212 tests**; Python 3.15 full suite passed **859 tests**. All 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.

The authenticated SQLite adapter now has regression coverage for explicit FROZEN first install, signed state/audit writes, stale revision, unresolved-action reconciliation, anchor loss/rollback/CAS failure, state/audit/anchor tampering, malformed SQLite storage types, bounded history, malicious SQLite triggers, in-transaction readback before SQLite COMMIT and concurrent writers. The concurrency test confirms one winner and uses a fresh reader to verify the single fully anchored snapshot; a writer that observes the intentional SQLite-first/anchor-second intermediate state may poison itself and fail closed.

This remains a reference adapter. Tests use synthetic HMAC and in-memory anchor; no real HKLM registry anchor, atomic cross-process CAS, CNG key provisioning/access-mask verification, protected DB DACL, power-loss/backup recovery, GuardianController integration or owner Windows 11 acceptance exists. No service installation, elevation, privilege change, protected action or merge occurred.


## 2026-12-14 — HKLM monotonic-anchor adapter and same-user hardening

Added guardian/windows_registry_anchor.py as a reference Windows adapter for a pre-provisioned HKLM monotonic anchor. It opens but never creates or ACL-modifies the registry key, verifies key and mutex owner/principal structure, reads a random Global mutex name from a protected value, serializes compare-and-swap with a named mutex, flushes the hive and reads back the anchor. It fails closed on malformed values, timeout, unexpected mutex status, release/flush/readback failure and cleanup failure. Failed mutex handles remain retained for explicit close retry.

A same-user threat-model review found that accepting an arbitrary maintenance SID could accidentally grant the interactive user's own SID access to the anchor and mutex. Both CNG and registry anchor prototypes now require a distinct NT SERVICE maintenance SID. This is a deliberate least-privilege constraint; no user SID, admin group or SYSTEM fallback is accepted implicitly.

Added fake Win32/registry tests and a composition test using the authenticated SQLite repository. The ACL inspector currently validates exact principals/owner/protected DACL only, not registry-specific ACE masks. No actual HKLM key, DACL, service, privilege or machine setting was created or changed. Windows 11 service-token and access-mask acceptance remain blocking. Hosted validation for the latest anchor changes passed in run 49339805688 (17/17 jobs).
