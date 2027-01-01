## Latest repository verification — 2027-01-01

- Latest code/test snapshot: `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779` (hosted verification below). Latest documentation tip before this continuity refresh: `15f856c929d9c3e9ff8fe32c3257a0690cf1f128da7e2e8bc29aaf00c6fd9832`. The code snapshot includes the named-pipe admission-limiter correction: every identified untrusted attempt, including per-process-rejected attempts, consumes the aggregate rate budget.
- Safety-core run [53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182): **12/12 Windows jobs passed**, Python 3.11–3.14 × 3. The inspected Python 3.13 job passed **982 full-suite tests**, including `test_per_process_rejections_also_consume_aggregate_attempt_budget`; compileall, Job Object tests, AppContainer probes, native SCM callback self-tests and the integrated AppContainer launch probe passed.
- Full-history secret scan [53017922246](https://github.com/thupra0/JARVIS/actions/runs/53017922246): passed on the same commit. The workflow-audit commit also passed safety-core [52963100499](https://github.com/thupra0/JARVIS/actions/runs/52963100499), full-history scan [52963100620](https://github.com/thupra0/JARVIS/actions/runs/52963100620), and Gemini tooling validation [52963100693](https://github.com/thupra0/JARVIS/actions/runs/52963100693).
- The earlier run [52961636679](https://github.com/thupra0/JARVIS/actions/runs/52961636679) exposed a missing import in a new regression test; corrected in `2108d82`, followed by the passing 12/12 matrix above.
- GitHub API confirms old remote refs `chatgpt-work` and `chatgpt-resume-2026-12-30` return 404. Keep issue #14 open until the owner-clone `git ls-remote` check is completed.
- Repository hygiene audit: 177 tree entries, 166 blobs, no duplicate blob hashes or confirmed disposable tracked files. No deletion was justified.
- Main remains unchanged. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.
---

# JARVIS — Next Actions

Last updated: 2027-01-01
Status: ACTIVE — GUARDIAN COMPLETION ONLY (owner instruction 2026-12-31)
Active branch: work (renamed from chatgpt-work on 2026-12-31; see AGENTS.md)
Branch reconciliation: PR #15 merged both divergent-but-identical working-branch histories into `work` without changing the Git tree; PRs #5–#12 now target `work`. The old remote `chatgpt-work` ref has been deleted. See `SESSION_LOG.md`.

## Current owner authorization — 2026-12-31

The owner explicitly authorized continued work to finish Guardian. This supersedes earlier suspension wording only for the Guardian completion scope. It does **not** authorize service installation, elevation, unapproved native Windows test stages, production key/anti-rollback provisioning, protected-action enablement, real ERP access, appointment of an independent reviewer, or a merge to main. General Core/Executor feature development remains paused; only narrowly necessary peer-boundary work may be considered when required to validate Guardian security.

## Reconciliation note — 2026-12-31 (maintenance review; historical context)

Older sections below are kept as historical record. Where they disagree with this header or `DECISIONS.md`, the header and decisions apply.

- Unchecked "owner decides/selects" items about same-user attacker scope, Guardian privilege, IPC transport, human authentication, resume, DISENGAGE confirmation and recovery UX are answered at design level by `DECISIONS.md` §9, §11, §12 and §13. Implementation and acceptance remain open. The Core/Executor identity mechanism is still not selected (§10).
- The earlier suspension statement below records the status at that time; the current Guardian-only authorization above supersedes it for Guardian completion work.
- `chatgpt-resume-2026-12-30` was not present on `origin` when checked on 2026-12-31. The last hosted CI run listed for it was on `6ef4894`, which was the tip of `chatgpt-work`, so no commits appear to be lost. The preservation instruction below is retained for the record.

## Active Guardian completion queue — 2026-12-31

- [x] Perform a bounded independent adversarial review of the current Guardian/IPC/Executor security-critical source paths and reconcile test/CI evidence. Report: `docs/GUARDIAN_INDEPENDENT_RED_TEAM_AUDIT_2027-01-01.md`.
  - Reviewed source at code commit `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`; current documentation tip `ebd86e3cbe44f87aa410c5af9d5315964cb1b84c6769d08c5f61d4529ee04e06`.
  - No new confirmed source-level authorization bypass was established in the bounded paths. Multiple critical production integration/acceptance blockers remain open; this is not an external human audit or exhaustive all-lines review.

- [x] Static review and narrow availability fix for the Windows named-pipe service/client admission path.
  - Reviewed the service loop, handshake, OS identity preflight, tests and threat/availability plans at the pre-fix `work` tip.
  - Fixed aggregate limiter accounting so per-process-rejected identified attempts also consume global budget; added regression coverage for repeat attempts and PID churn. Report: `docs/GUARDIAN_NAMED_PIPE_STATIC_REVIEW_2026-12-31.md`.
  - Hosted verification passed: safety-core [53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182), **12/12 Windows jobs** (Python 3.11–3.14 × 3); inspected Python 3.13 job passed **982 full-suite tests**, compileall, Job Object tests, AppContainer probes, native SCM callback self-tests and integrated AppContainer launch probe. Full-history secret scan [53017922246](https://github.com/thupra0/JARVIS/actions/runs/53017922246) passed on code commit `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`. This does not constitute native flood testing or production acceptance.

- [x] Implement a non-installing native Windows SCM service-host prototype: real StartServiceCtrlDispatcherW/ServiceMain/HandlerEx/SetServiceStatus boundary, native atomic/event-only callback signalling, and worker-side status lifecycle. Keep it separate from production Guardian composition; no service installation, elevation, DACL changes, production key provisioning, or protected operations.
  - Claimed: ChatGPT — native SCM service-host prototype (2026-12-31). Scope is compile/testable prototype code and documentation only; native runtime acceptance remains separately gated.
  - Completed in `tools/windows_service_host/guardian_scm_host.c`; the hosted Windows safety-core run [53013965898](https://github.com/thupra0/JARVIS/actions/runs/53013965898) passed 12/12 jobs on code commit `fd51a597`. Both MSVC builds passed, and the inspected Python 3.11 job passed 37 native callback self-test assertions plus the 971-test full suite. The exact current branch tip's full-history scan [53014084463](https://github.com/thupra0/JARVIS/actions/runs/53014084463) passed.
  - Limitation: this is an isolated SCM shell only. No service installation, live SCM runtime test, Guardian composition, persistence, authenticated IPC, process supervision, production cleanup evidence or owner Windows 11 acceptance was performed. Keep the production service and protected-action gates OPEN.

- [x] Draft `docs/GUARDIAN_SERVICE_LIFECYCLE_DESIGN.md`; initial static review recorded the distinction between SCM STOP and authenticated DISENGAGE. Owner and independent security review remain required.
- [x] Fix the transient emergency-freeze latch left by FREEZE requests received in DISENGAGED/DISENGAGING; add regressions for both recovery paths. Commits `a556440`, `6b0c0ab`, `96c55c2`; hosted Windows safety-core run `52823784264` passed 12/12 jobs.
- [x] Executor peer-boundary fix: the authenticated client exposes a waitable transport-close signal; one runtime monitor closes admission and signals every active dispatch cancellation token on disconnect. Added a mid-handler regression proving no later side effect or completion is reported. Cooperative only; non-cooperative code is not preempted. Commits `6efd418`, `6e29841`, `8da3b3f`, `102303a`, `b700398`; hosted Windows safety-core run `52824619641` passed 12/12 jobs.
- [x] Add `GuardianController.signal_emergency_freeze()` for a future SCM callback. It sets the emergency latch without the controller state lock or storage/IPC work; the worker must subsequently persist and notify through `freeze()`. Commit `568efdd`; regression `test_signal_only_emergency_freeze_does_not_wait_for_state_lock_or_persist` added. Not yet wired to an SCM callback.
- [x] Compare Session 0-to-interactive Executor launch options in `docs/EXECUTOR_INTERACTIVE_SESSION_LAUNCHER_OPTIONS.md`. Recommendation: prototype a Task Scheduler logon task plus a minimal untrusted user-session launcher, conditional on race-free Guardian-owned containment. No launcher is selected; owner decision required.
- [x] Draft `docs/GUARDIAN_HUMAN_CONTROL_CHANNEL_DESIGN.md`: separate Session 0 control endpoint, untrusted helper, typed request-only protocol, Guardian-side Windows Hello/recovery verification, replay/state binding, and append-only reconciliation. Critical trusted-display and protected credential-entry path remains unresolved; no endpoint/helper implemented.
- [x] Specify human-authorized, append-only reconciliation and add a protocol-driven reference policy/journal plus regression tests. Red-team hardening adds canonical collision-resistant action keys and synchronized snapshots/appends (`ae867d5`), with regression tests (`e603d49`). Hosted Windows runs `52829341388` and `52829898772` passed 12/12 jobs each (909 full-suite tests/job); later runs `52830044216` and `52830545434` passed 12/12 jobs (919 and 920 full-suite tests/job respectively). Full-history secret scans `52829341446`, `52829898683`, `52829966417`, `52830044231`, `52830545495`, and `52830625740` passed. Test-only in-memory journal, not production-wired.
- [x] Record runtime ID and canonical action digest on action starts (SQLite schema v3, covered by the audit MAC; older rows stay unresolved).
- [x] Independently statically review Claude's schema-v3 action identity change; record exact files, findings, and limits in `docs/GUARDIAN_ACTION_START_IDENTITY_REVIEW_2026-12-31.md`.
- [x] Verify hosted safety-core run `52911094056` (12/12 Windows/Python jobs; 925 full-suite tests in the inspected job log) and full-history secret scan `52911094102` (Gitleaks passed).
- [ ] Integrate reconciliation with the authenticated Guardian audit chain and controller startup/recovery. The start record now carries the action identity; still needed: typed reconciliation events, durable atomic append, and controller in-memory refresh before production use.
  - Verification 2027-01-01: the claimed typed-event implementation is not present on current `work`; `AuditEventType`, `GuardianRepository` and SQLite unresolved-action reconstruction still lack reconciliation events/append. The cited `claude/fix-restore-leftover-journal` branch is 0 commits ahead / 147 behind and has the same in-memory policy blob. See `docs/GUARDIAN_ACTION_RECONCILIATION_REVIEW_2027-01-01.md`.
  - Keep `OUTCOME_UNKNOWN` as an operational recovery blocker even if it is administratively dispositioned; human approval is not independent side-effect evidence.
  - Reference-policy hardening (2027-01-01): `OUTCOME_UNKNOWN` now remains in `pending_actions`; repeat disposition returns `ALREADY_DISPOSITIONED`; duplicate append is rejected. Regression tests added for unknown-pending, duplicate disposition and observed terminal classifications. Code commit `bf2174d`; test commit `4605acf`. Hosted safety-core and full-history scans were triggered for these commits and are pending at time of writing. This is still in-memory reference behavior, not durable integration.
- [x] Select delegated lifecycle defaults in `DECISIONS.md` §14 and `docs/GUARDIAN_SERVICE_LIFECYCLE_DESIGN.md`: Manual start; bounded restart after unexpected failures (5/30/120 seconds, then stop after three attempts per 24-hour reset window); normal DISENGAGED exit does not restart; FREEZE on suspend/hibernate, lock/logoff/disconnect and reassert on resume; unlock/logon never auto-resumes. Design only; no SCM settings or machine state changed.
- [x] Fix SCM bridge lost-request failure: `process_pending()` previously consumed the only pending FREEZE signal before persistence succeeded. It now retains pending work when the worker raises or `closed_state_is_durable()` remains false, without leaving the wake event set; regressions `test_failed_freeze_persistence_keeps_worker_request_pending` and `test_worker_exception_keeps_freeze_pending_for_bounded_retry` (added in `07b5faf`; both passed in final safety-core run `52937879692`, 12/12 Windows jobs). Commits `19f85c3` (initial fix), `398fe4d` (initial test), `4e2f4df` (no-spin correction), `a83f5be` (updated persistence test), `07b5faf` (worker-exception test), `38b066c` and `177465d` (prototype documentation). Final hosted safety-core run `52937879692` passed 12/12 Windows jobs (Python 3.11–3.14 × 3); inspected Python 3.13 job log confirms both SCM retry regressions and 943 full-suite tests. Full-history secret scan `52938084644` passed on final `work` tip.
- [x] Fix SCM status ordering after accepted STOP/SHUTDOWN worker failure: report STOP_PENDING before worker persistence/notification and re-check pending flags after exceptions/races. Regression: `test_worker_exception_does_not_leave_accepted_stop_reported_running`; commits `3eeaa1d` and `c7e28c9`. Hosted safety-core run [52944816474](https://github.com/thupra0/JARVIS/actions/runs/52944816474) and full-history secret scan [52944897999](https://github.com/thupra0/JARVIS/actions/runs/52944897999) completed successfully. Fake SCM model only; no native SCM acceptance.
- [x] Add a deterministic capped exponential retry policy for the SCM worker; retained FREEZE work must retry without a busy-wake and reset backoff only after durable closure.
  - Claimed: ChatGPT — SCM worker retry policy model (2026-12-31).
  - Implemented `GuardianServiceWorkerRetryPolicy` (1/2/4/8/16/30s capped) and `freeze_pending` in `guardian/service_host_prototype.py`; regressions in `tests/test_guardian_service_host_prototype.py`; docs in `docs/GUARDIAN_SERVICE_HOST_PROTOTYPE.md`. Code/test commit `7ff6412`; safety-core run [52958243484](https://github.com/thupra0/JARVIS/actions/runs/52958243484) passed 12/12 Windows jobs, with 950 full-suite tests in the inspected Python 3.13 job. Full-history scan [52958243470](https://github.com/thupra0/JARVIS/actions/runs/52958243470) passed. Latest-tip scan [52958339374](https://github.com/thupra0/JARVIS/actions/runs/52958339374) also passed. The two commits after the code/test snapshot are documentation-only. This remains a scheduling policy model; the worker loop and native SCM host are not implemented.
- [x] Align fake SCM callback status ordering with Windows HandlerEx requirements: accepted STOP/SHUTDOWN must report STOP_PENDING before the handler returns; persistence and cleanup remain on the worker.
  - Claimed: ChatGPT — SCM callback STOP_PENDING ordering correction (2026-12-31).
  - Implemented in `guardian/service_status_model.py` with `test_stop_callback_reports_stop_pending_before_worker_cleanup` and SHUTDOWN coverage. Native HandlerEx must call `SetServiceStatus`; the Python bridge uses locks and is explicitly not native-callback-safe. Code commits `404d4e5` and `02c305d`; safety runs [52960947794](https://github.com/thupra0/JARVIS/actions/runs/52960947794) and [52961117456](https://github.com/thupra0/JARVIS/actions/runs/52961117456) passed 12/12 Windows jobs. The inspected 529609 Python 3.13 job ran 950 tests.
- [x] Retain SCM worker FREEZE work when local closure is durable but the peer FREEZE notification is pending or unavailable; retry notification without a busy-wake.
  - Claimed: ChatGPT — SCM peer FREEZE-notification retry (2026-12-31).
  - `process_pending()` now retains the request when the peer coordinator is PENDING/UNAVAILABLE, unknown completion reasons occur, or durable-state verification raises. `GuardianScmLifecycleModel.complete_stop()` refuses STOPPED while `freeze_pending` remains true. Regressions cover notification retry, durability-check exceptions and STOPPED gating. Code/test commits `575dc15`, `0d2ec93`, `2108d82`. Safety run [52961819538](https://github.com/thupra0/JARVIS/actions/runs/52961819538) passed 12/12 Windows jobs; inspected Python 3.13 job ran 953 tests. Full-history scan [52961819495](https://github.com/thupra0/JARVIS/actions/runs/52961819495) passed. An earlier run failed only because the lifecycle regression omitted its enum import; fixed in `2108d82` and verified by the passing run.
- [x] Prevent human RESUME from reopening the current Guardian runtime after SCM STOP/SHUTDOWN is accepted; make service-stop intent one-way for the process lifetime and keep the action gate closed.
  - Claimed: ChatGPT — Guardian SCM stop/RESUME race guard (2026-12-31).
  - Added one-way `GuardianController._service_stop_latch`; `signal_service_stop()` closes the emergency gate and invalidates in-flight RESUME, `action_gate_open` and `_action_gate_open_locked` stay closed, and `resume()` returns `SERVICE_STOP_PENDING`. The bridge uses it only for STOP/SHUTDOWN; power/session FREEZE remains normally resumable. Regressions cover STOP, SHUTDOWN, RESUME racing human authentication, and ordinary power-FREEZE. Commit `23e8b23`; safety-core run [52962425684](https://github.com/thupra0/JARVIS/actions/runs/52962425684) passed 12/12 Windows jobs, with 957 tests in the inspected Python 3.13 job. Full-history scan [52962425609](https://github.com/thupra0/JARVIS/actions/runs/52962425609) passed.
- [x] Verify hosted CI for SCM lifecycle failed-startup durability and successful-worker callback-race hardening.
  - Safety-core run [52953665224](https://github.com/thupra0/JARVIS/actions/runs/52953665224) passed 12/12 Windows jobs (Python 3.11–3.14 × 3); inspected Python 3.13 job reports 947 full-suite tests, compileall and Windows Job Object/AppContainer probes passed. Full-history scan [52954146902](https://github.com/thupra0/JARVIS/actions/runs/52954146902) passed on the documentation-updated work tip. Code/test commits: `d39ec22`, `926c04d`, `b2c4619`, `b080af6`, `ec8f9eb`. No local/native SCM acceptance.
- [x] Fix failed-startup cleanup bypass: generic `complete_stop()` now rejects while the original startup failure code is pending; the dedicated cleanup path preserves the nonzero exit code. Regression: `test_failed_startup_cannot_use_generic_stop_completion`. Commits `df7d19f` (fix), `8a81c2e` (test), `caa3664`, `76ead82`, `b68220b`, `27ca384` (documentation). Hosted safety-core run [52932148326](https://github.com/thupra0/JARVIS/actions/runs/52932148326) passed 12/12 Windows jobs (Python 3.11–3.14 × 3); the inspected job log reports 941 full-suite tests and all compile/harness steps passed. Full-history secret scan [52932148410](https://github.com/thupra0/JARVIS/actions/runs/52932148410) passed.
- [x] Add portable fake SCM lifecycle/status model in `guardian/service_status_model.py` with deterministic tests. It models handler-before-status ordering, pending checkpoints, accepted-control states, callback/worker separation, persisted-FREEZE gating, failed-startup cleanup gating and the distinction between SCM STOPPED and Guardian DISENGAGED. It uses no native SCM API and its cleanup flag is test-only, not production evidence. Initial run `52911495840` exposed an incorrect test expectation (the test expected startup progress to fail while still START_PENDING); corrected in `f43acda`. Those earlier runs were superseded by commit `10f9789c` and safety-core run [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765), which passed 12/12 jobs with 940 full-suite tests per job.
- [x] Complete Windows TPM/CNG key-custody and anti-rollback feasibility design, including key rotation/recovery and crash-consistent anchor protocol.
  - Completed: `docs/GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md`. Candidate only; no provider selected or implemented. `OWNER_REVIEW.md` §H records the separate read-only inventory, disposable NV-index experiment and production-provisioning approval gates.
- [x] Add a crash-window regression for external anchor advancement followed by SQLite COMMIT failure; prove the database rolls back and the anchor mismatch fails closed.
  - Completed in `tests/test_guardian_authenticated_sqlite.py`, commit `2bfcf26`. Safety-core run [52956282990](https://github.com/thupra0/JARVIS/actions/runs/52956282990) passed 12/12 Windows jobs; inspected Python 3.13 job ran 948 full-suite tests. Full-history scan [52956282953](https://github.com/thupra0/JARVIS/actions/runs/52956282953) passed. This proves the current fail-closed behavior; it does not implement a production TPM provider.
- [x] Add a regression for an anchor provider that increments successfully but loses its response; ensure the repository fails closed rather than retrying blindly.
  - Completed in `tests/test_guardian_authenticated_sqlite.py`, commit `4ab3121`. Safety-core run [52956757283](https://github.com/thupra0/JARVIS/actions/runs/52956757283) passed 12/12 Windows jobs; inspected Python 3.14 job ran 949 full-suite tests. Full-history scan [52956757256](https://github.com/thupra0/JARVIS/actions/runs/52956757256) passed. This verifies fail-closed behavior with the in-memory test anchor only.
- [ ] Design and owner-approve real Session 0 Guardian ↔ interactive Executor acceptance; separately approve each native Windows test stage.
- [ ] Wire process supervision into the production Guardian only after service identity, containment, handle ownership and recovery designs are reviewed.
- [ ] Appoint an independent human security reviewer and complete the zero-unauthorized-side-effect acceptance matrix.

## Open owner and repository gates

- [ ] Owner: decide required approving reviews/reviewers and required CI checks for `main`; the active ruleset currently requires zero approvals and no status checks. Decide whether `work` should also be protected. No settings were changed.
- [x] Review `chatgpt/guardian-scanner-exception-tests-2026-12-15` against current `work`; see `docs/SCANNER_EXCEPTION_BRANCH_REVIEW_2026-12-31.md`. It contains substantial unique authenticated-persistence/CNG/registry-anchor/WebAuthn/session-launch/scanner work. Recommendation: keep it read-only for reference; do not merge wholesale or delete. No hosted CI run was found for its tip.
- [ ] Owner: confirm which `OWNER_REVIEW.md` §A6 stage, if any, covers the owner-reported Job Object harness runs; §A6 still says no stage is approved.

Historical status note (2026-12-30): the owner clarified that JARVIS remained paused at that time. The earlier assistant-created resumption wording was incorrect. This note is retained as history; the owner's 2026-12-31 instruction now authorizes Guardian completion only, subject to all existing security and machine-approval gates.

The owner explicitly authorized Gemini AI Studio API use, subject to Google's current eligibility and service terms. No key has been created or used, and no API calls or data transfers have occurred. Do not activate integration until eligibility, permitted purpose and privacy constraints are confirmed.

Historical instruction to preserve `chatgpt-resume-2026-12-30` is superseded: the owner explicitly deleted it on 2026-12-31 after confirming it duplicated `chatgpt-work`. Do not merge to main.

---

## 2026-12-20 — ChatGPT independent review of RT-50/RT-51/RT-52

- [x] Independently inspect Claude's code/test diff and handoff; current RT-50/51/52 source matches the new focused tests on static review.
- [x] Verify hosted run 1160 (12/12 jobs, 762 full-suite tests/job) and establish that it predates RT-50/51/52.
- [x] Verify hosted Windows safety-core run 1164 (`50585747748`) on branch-tip handoff commit `3625768`, two commits after code/test commit `81dd0c7`: 12/12 Windows jobs passed; inspected job log confirms 29 service tests, 771 full-suite tests and 131 Guardian smoke tests.
- [x] Confirm no run/status is attached directly to `81dd0c7` or `9fac2c2`; the later branch-tip run includes the code/test commit in its ancestry and is the applicable hosted verification.
- [x] Owner selected a one-hour absolute authenticated-session lifetime and no in-session rekey in protocol v1 on 2026-12-20; the multiplexer/service/client reference path is implemented and hosted-tested. HMAC key provisioning/rotation and production client recreation remain open.
- [ ] Owner-approved Windows-only O2/O6 validation using the staged matrix in `docs/GUARDIAN_IPC_AVAILABILITY_NATIVE_TEST_PLAN_2026-12-20.md`: process churn, endpoint squatting, slow clients, concurrent opens, legitimate Executor connection and FREEZE latency. The persistent-handle candidate is test-only until separately reviewed.
- [ ] Design the production accept loop and reconnect policy (O1/O3) before any SCM integration; O4 reference cancellation is implemented, but native stop-race acceptance remains open.
- [ ] Preserve NOT PRODUCTION-READY status; no service install, elevation, protected action or merge to `main` without owner approval and acceptance evidence.

## 2026-12-30 — Resumed engineering queue

- [x] Re-read PROJECT_RULES.md, ARCHITECTURE.md and DECISIONS.md from the repository branch.
- [x] Create isolated `chatgpt-resume-2026-12-30` branch; preserve `main` and `chatgpt-work`.
- [x] Verify the latest relevant hosted Guardian/Windows CI result and inspect the preceding failure/follow-up fix.
- [x] Research official Gemini API pricing, quotas and Additional Terms; block integration until use is confirmed permitted and privacy controls are designed.
- [x] Reconcile Guardian/Core implementation state and document the focused static source review in `docs/GUARDIAN_CORE_STATIC_REVIEW_2026-12-30.md`.
- [ ] Design the Guardian SCM service lifecycle and narrowly scoped maintenance principal; stop before installation or DACL changes without owner approval.
- [ ] Obtain explicit owner approval for a read-only target-device TPM/CNG/TBS capability inventory. No TPM writes, provisioning, elevation, service installation or policy changes.
- [ ] Only after that review, obtain separate owner approval for a disposable non-production TPM NV-counter experiment and crash/recovery acceptance.
- [ ] Design and acceptance-test real Session 0 Guardian ↔ interactive Executor IPC on owner Windows 11; separately approve native test stages.
- [ ] Wire process supervision into production Guardian only after service identity, containment and recovery designs are reviewed.
- [ ] Advance Core's provider-neutral orchestration and fake-provider tests; keep all model outputs untrusted and action-free.
- [ ] Appoint an independent human security reviewer and complete the zero-unauthorized-side-effect acceptance matrix.
- [ ] Verify main-branch protection and required CI settings directly; API metadata was insufficient to confirm the effective ruleset.

---

# JARVIS — Next Actions

Last updated: 2026-12-30
Status: SUSPENDED UNTIL FURTHER NOTICE
Working branch: `chatgpt-resume-2026-12-30`

> **Superseded (noted 2026-12-31):** this second header and the paragraph below are historical. The active branch is `work` (then `chatgpt-work`) and the project is suspended; see the top of this file.

This is the execution queue, not approval to perform gated actions. Continue safe documentation, static analysis and non-invasive tests proactively. Pause at genuine owner, external-reviewer or local-machine approval gates.


## 2026-12-20 — Current queue after owner-delegated design decisions

This section supersedes earlier OPEN design-question wording where the same issue is covered. The full selected policies and remaining gates are in docs/JARVIS_COMPLETE_OWNER_DECISION_CATALOGUE_2026-12-20.md. Design decisions do not constitute production approval or native test approval.

### P0 — Implement selected Guardian design policies
- [x] Add bounded, provider-neutral Core conversation interface and tests (text-only, volatile, no provider SDK/network/tool or action authority); hosted run 50595227102 passed 12/12 Windows jobs and 824 full-suite tests/job.
- [x] Implement one-hour absolute IPC session enforcement in the Guardian/Executor multiplexer; clamp reads, writes and request waits; reject frames and queued dispatch after expiry.
- [x] Bind a Guardian-created monotonic session expiry to the authenticated Executor connection; cap capability TTL and reject issue/consume, RESERVED-to-STARTED and Executor completion receipts after expiry.
- [x] Add a sequential Guardian IPC accept loop with bounded retry delay and stop-event handling; it does not install or register the SCM service.
- [x] Add regression tests for capped receive deadlines, activity not extending the lifetime, post-expiry request rejection, capability expiry, and session expiry at STARTED/completion boundaries.
- [x] Hosted Windows matrix passed on code checkpoint c76eae7ac6a037c032290ff7fe476800bd15fa1f21e7354680510831fbdfbb7c: run 50588866915, 12/12 jobs, Python 3.11–3.14, three repetitions each; full 786-test suite and hosted Job Object/AppContainer harness steps passed. Full-history secret scan 50588866875 passed.
- [ ] Integrate explicit client-session recreation after expiry without retrying old actions; preserve outcome-unknown started actions for independent reconciliation.
- [ ] Implement trusted reconciliation for already-STARTED actions after session loss; an expired Executor completion receipt is intentionally rejected.
- [x] Bind one-use grants to exact Executor process/role + connection, request, operation/schema, canonical target/parameters, Guardian runtime, epoch and expiry; atomic consumption/reservation precedes STARTED and the Executor client never retries an ambiguous send. The OS-verified process/role identity is now represented by a versioned principal digest. Hosted Windows run 50591946174 passed 12/12 jobs (797 full-suite tests/job).
- [ ] Complete installed-service/Session 0 identity provisioning, independent handle-duplication/inheritance review and the full zero-side-effect acceptance matrix.
- [ ] Implement Guardian-verified nonce-bound Windows Hello challenge/assertion for RESUME and DISENGAGE; no fallback to the DISENGAGED master recovery password.
- [ ] Implement typed DISENGAGE confirmation phrase, 60-second expiry and stale/repeated-FREEZE invalidation before irreversible DISENGAGING.
- [x] Implement reference `WindowsJobSupervisor` 15-second cooperative drain, serialized launch-gate closure, bounded termination request and one shared 5-second post-termination evidence deadline. Direct process/thread handles are reaped before Job Object active-process accounting; untracked descendants must exit; query failure/timeouts retain the job handle. Hosted Windows CI run 50590961010 passed the reference tests and harnesses.
- [ ] Wire Guardian's production shutdown coordinator to send cooperative stop, call `wait_for_graceful_exit()`, then escalate with `terminate_all()`; surface unresolved evidence as DISENGAGING. The reference supervisor is not yet wired into the production service.
- [x] Implement the reference interrupted-DISENGAGING recovery state machine: separate human authorization and evidence ports, exact snapshot/revision binding, unresolved/in-flight action rejection, fresh runtime ID and FROZEN-only commit with action gate still closed. Hosted Windows run 50594175934 passed 12/12 jobs and 812 full-suite tests/job.
- [ ] Implement production Windows Hello recovery authorizer and trusted evidence coordinator (process/descendant handles, anti-rollback, old session/capability invalidation, fresh Core/Executor identities); owner Windows 11 acceptance remains required.
- [x] Add protocol-backed AuthenticatedSQLiteGuardianRepository with keyed state/audit integrity, external-anchor contract, and authenticated backup/restore; hosted Windows runs 50595719037 (844 tests/job) and 50595985385 (850 tests/job) passed.
- [ ] Implement production-scoped Windows key custody and genuinely non-rollbackable anchor, key rotation/recovery, ACLs, power-loss handling and owner Windows 11 restore acceptance. The current key/anchor providers are test abstractions only.
- [x] Add active-dispatch cancellation tokens to GuardianBoundExecutor; FREEZE, SHUTDOWN, fail-closed control deduplication and close signal all active tokens through the normal cooperative checkpoint path.
- [x] Add registry-level `CancellationContract`: named safe-point IDs, bounded maximum interval no greater than operation timeout, explicit cancellation mode/escalation, mandatory terminal evidence, outcome-unknown timeout and no rollback claim. The registry rejects missing/unsupported contracts. Hosted Windows run 50593150456 passed 12/12 jobs and 803 full-suite tests/job.
- [x] Enforce every declared SAFE_POINT ID and measured cooperative interval in Executor dispatcher; reject missing/undeclared/suppressed checkpoints. After Guardian STARTED, only SUCCEEDED completes; client and Guardian both leave non-success results unresolved. Hosted run 50596690787 passed 12/12 Windows jobs and 856 full-suite tests/job (48 Guardian gate tests). This is cooperative, not hard preemption; blocked/native/non-cooperative handlers remain disabled.

### P0 — Complete real Guardian acceptance (still not production-ready)
- [ ] Implement the production accept loop and SCM stop handling; test fail-closed restart.
- [ ] Prove actual Session 0 Guardian service to interactive-session Executor named-pipe communication on owner Windows 11.
- [ ] Complete logon-SID scoping, installed-service endpoint ownership and service/process DACLs.
- [x] Add hosted-Windows-tested Job Object active-process accounting, including an untracked-descendant regression, fail-closed query handling and handle-release-before-zero verification in the reference supervisor.
- [x] Remove the generic supervisor's post-return Job Object assignment gap: generic and AppContainer launches use `PROC_THREAD_ATTRIBUTE_JOB_LIST`, verify membership before resume and retain failed-launch handles. The generic same-token path remains test/reference-only and is not a same-user isolation boundary. Hosted run [50626145334](https://github.com/thupra0/JARVIS/actions/runs/50626145334) passed 12/12 jobs and 890 full-suite tests/job; full-history scan [50626145328](https://github.com/thupra0/JARVIS/actions/runs/50626145328) passed.
- [ ] Resolve process creator-death, external handle inheritance/theft, breakaway/alternate creation routes and production service wiring before treating process containment as proven.
- [ ] Complete sustained/concurrent same-user flood, endpoint-squatting, starvation and emergency-responsiveness acceptance. The per-process + aggregate reference throttles are implemented, but native availability testing is still open. A native test plan is not test approval.
- [ ] Obtain independent human security review (actual reviewer appointment still pending) and owner Windows 11 acceptance.
- [ ] Keep default Guardian/Executor operation registries empty and protected actions disabled until every acceptance gate passes.

### P1 — Core/Executor foundation within selected boundaries
- [ ] Keep Core planning bounded to DAG proposals; build a scheduler only after Guardian lifecycle and operation contracts are stable.
- [ ] Implement provider-neutral, local/free-first routing without mandatory paid APIs or API keys; measure resource use on the 8 GB target.
- [ ] Implement push-to-talk first; defer wake-word/background listening.
- [ ] Keep application memory local, minimal and task-scoped with explicit save/retention controls.
- [ ] Keep Executor empty-by-default; add synthetic operations only until production trust-boundary acceptance.
- [ ] Prototype Playwright only with a dedicated JARVIS profile; no personal-profile attachment, remote-debugging port or real ERP login.
- [ ] Keep school/ERP documents local by default; no real pilot without exact origin, school permission and separate owner approval.

### P2 — Release and governance gates
- [ ] Configure and verify PR-based main protection, required relevant CI, no force-push/deletion and review policy. No settings changed by this documentation update.
- [ ] Appoint the independent human security reviewer.
- [ ] Verify target-machine TPM/OS support for anti-rollback; if no trustworthy anchor is available, production actions remain disabled.
- [ ] Create and restore-test an owner-controlled offline backup and release rollback procedure.
- [ ] Do not merge to main, install/elevate services, approve native test stages, enable protected actions or access ERP without the separate approval/evidence for that action.


## P0 — Complete real Guardian IPC acceptance (prototype integration is complete)
- [x] Wire the authenticated duplex multiplexer into the Guardian service host and Executor client.
- [x] Wire one exact `GuardianIpcControlCoordinator` instance into Guardian FREEZE, RESUME and SHUTDOWN ports.
- [x] Make new Executor sessions fail closed: force/synchronize Guardian FROZEN or terminal state; deny actions until peer RESUME acknowledgement.
- [x] Start Executor local admission closed; enforce runtime/epoch-bound FREEZE/RESUME, terminal DISENGAGED and duplicate control-ID rejection.
- [x] Test queued-action rejection, in-flight preservation, disconnect, stale/wrong epoch, duplicate IDs, peer restart synchronization and service-stop handling.
- [x] Pass hosted Windows/Python CI run 1138 on commit `aa631ca51eea065a7fa9915f035eaaf35fe03da0988e0bbe419fc43da1f56db4` (12/12 jobs, Python 3.11–3.14 × 3, 754 full-suite tests and 130 Guardian smoke tests per job).
- [x] Add and hosted-test per-process pre-auth pipe throttling: 16 attempts / 60 seconds keyed by OS PID + process creation FILETIME + session; bounded to 1,024 keys (run 1138).
- [x] Verify aggregate budget of 64 untrusted process attempts / 60 seconds, exact supervised Executor exemption and process-churn regression tests in Windows CI run 1149 (12/12 jobs, 757 full-suite tests, 130 Guardian smoke tests per job). This is still not native flood/endpoint-squatting acceptance.
- [x] Pass full-history secret scan run 225 (2,210 commits, about 3.91 MB, no leaks).
- [ ] Run the actual named-pipe service/client handshake and acceptance matrix on the owner's Windows 11 laptop.
- [ ] Add and verify logon-SID scoping, installed-service endpoint ownership and service/process DACLs.
- [ ] Run sustained/concurrent same-user flood including process churn, slow-client starvation, endpoint-squatting and emergency-responsiveness tests. The per-process + aggregate unidentified-peer reference throttles reduce static admission gaps but do not prove native flood resistance or endpoint availability.
- [x] Service-loop availability red-team RT-50/RT-51/RT-52 (commit `81dd0c7c4145515e4c739d2e438192946b17aaee150595a6c710bfea64a80f48`): distinct `ENDPOINT_CREATE_FAILED` / timeout reason codes, idle (not fixed wall-clock) session backstop, no endpoint published once stop is requested. 750 tests on Linux Python 3.11–3.13 with mocked transport only; see `docs/GUARDIAN_RED_TEAM_2026-12-11.md`.
- [x] Hosted Windows CI for `362576886392d069f4ef70d6460ca9fddd01d2744e13631e0fd207163a2d27ba` (includes `81dd0c7`): run [50585747748](https://github.com/thupra0/JARVIS/actions/runs/50585747748) passed 12/12 jobs (771-test suite, 131-test smoke suite, 29-test service module each). Not yet inspected: the later docs-only commit that records this.
- [x] Owner-delegated F8 policy selected and implemented: one-hour absolute session lifetime plus idle/message bounds; expiry requires fresh OS-authenticated reconnect and HMAC handshake; no in-session rekey in v1. Hosted Windows evidence is recorded above. HMAC key provisioning/rotation and production client recreation remain separate implementation gates.
- [ ] Windows-only: test the instance-recreate gap and first-instance squat window with a native client and a native squatting process (O2 in the red-team doc); evaluate holding the first instance for the service lifetime and recycling it with `DisconnectNamedPipe`/`ConnectNamedPipe`. Do not add long post-rejection sleeps to any accept loop.
- [x] Add a bounded sequential IPC accept loop with stop-event handling in the Guardian service adapter; hosted Windows CI covers its focused tests. This does not install/register the SCM service.
- [ ] Wire the service adapter into the installed SCM service lifecycle and verify stop/restart/FROZEN recovery on owner Windows 11.
- [ ] Decide the Executor reconnect policy: `ExecutorGuardianClient.connect()` is single-shot and permanently closes the client on any failure (O3).
- [x] Implement stop-event-interruptible native connect/read/write waits using at-most-50-ms slices, CancelIoEx and bounded completion drain (O4 reference path; hosted-tested). [ ] Run owner-approved native stop-race/latency/handle-cleanup validation (A7).
- [ ] Complete protected production identity/key provisioning, rotation/revocation, persistence integrity, anti-rollback and backup/restore.
- [ ] Obtain independent integrated security review before any production action is enabled.
Gate: do not install the SCM service, elevate, enable protected actions or merge to `main` without the required owner approval and acceptance evidence. The hosted end-to-end tests use in-memory channel callbacks and do not substitute for Windows 11 cross-process acceptance.
## P0 — Complete static security review and reconciliation
- [x] Inspect Guardian state model, transitions and unit tests.
- [x] Inspect project rules and owner decisions.
- [x] Inspect Guardian process-supervision contract.
- [x] Inspect browser/ERP workflow contract.
- [x] Record preliminary findings in docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md.
- [x] Inspect complete docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md.
- [x] Inspect complete claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md (read-only; no Claude-branch edits).
- [x] Inspect the relevant governance/security files and repository CI/dependency configuration for the second-pass audit.
- [x] Build a requirements-to-tests/evidence traceability matrix.
- [x] Compare the available adversarial review findings against source and record accepted, qualified and unresolved findings.
Gate: static review only; no Windows process experiments or real ERP access.

## P1 — Gemini handoff repair
- [x] Create the pinned three-batch source archive builder and document exact source revisions and provenance.
- [ ] Run the updated batch builder on the owner's local Windows PowerShell 5.1 to create upload-ready Desktop archives; hosted CI already verified the script and archive contents.
- [ ] Upload in numerical order and require Gemini to confirm actual file access.
- [ ] Obtain complete read-only findings across all 13 source files and supplemental brief.
- [ ] Independently validate every finding before changing implementation.
Gate: do not represent the prior partial Gemini review as complete.

## P2 — Guardian controller core and production adapters
- [x] Implement serialized in-process GuardianController with monotonic state epoch.
- [x] Implement fail-closed startup handling for missing/unreadable state, persisted RUNNING/FROZEN, interrupted DISENGAGING and terminal DISENGAGED.
- [x] Implement immediate/idempotent FREEZE, verifier-gated resume/DISENGAGE and bounded metadata-only action intake.
- [x] Implement typed shutdown evidence requirements and final state recheck.
- [x] Add graceful-shutdown coordinator contract; block evidence finalization until accepted notification.
- [x] Add immediate FREEZE coordinator with an epoch-bound notification and retry path; local gate closes before persistence/notifier I/O.
- [x] Add a retryable/idempotent shutdown-notification handoff.
- [x] Add SQLite candidate repository with transactional state-and-audit commit and CAS.
- [x] Add a disabled-by-default assembly whose missing adapters deny all work.
- [x] Add lifecycle, concurrency, evidence, persistence-failure and queue tests.
- [x] Update the requirements-to-evidence traceability matrix and controller implementation record.
- [x] Verify the expanded disabled-assembly test suite: run 48123111382 passed 59 tests on Python 3.11, 3.12 and 3.13.
- [x] Owner selected the human-authentication, confirmation, interrupted-shutdown recovery and per-operation FREEZE policy defaults on 2026-12-20; implementation tasks remain tracked above.
- [ ] Review and approve the SQLite candidate's path, Windows ACL, authenticated integrity/anti-rollback, key custody, backup and first-install/recovery semantics.
- [x] Select Windows named pipes as the Guardian ↔ Executor IPC transport (owner-approved); prototype OS process/AppContainer identity checks are implemented.
- [ ] Complete production role/key provisioning, logon-SID scope, service ACLs and Windows 11 cross-process acceptance.
- [x] Implement bounded in-memory one-use action grants and in-flight reservations as non-production reference primitives; no execution path is exposed.
- [x] Require trusted completion to match original Executor connection, action digest, state epoch and Guardian runtime ID.
- [x] Add two-phase resume peer handoff and keep the action gate closed until current peer acknowledgement.
- [x] Hard-cap metadata queue capacity at 4,096.
- [ ] Implement Windows process launch/supervision only after each separately approved harness stage and creator-death blockers are addressed.
Gate: no protected desktop action, production IPC or process-control implementation is enabled by the controller core.

## P3 — Browser and ERP
- [ ] Keep all work synthetic/offline.
- [ ] Review browser contract threat scenarios and acceptance criteria.
- [ ] Define synthetic fixtures and passive extraction tests.
- [ ] Defer any real ERP pilot pending explicit owner approval and policy/privacy gates.

## P4 — Repository privacy/security
- [ ] Perform reproducible secret and sensitive-data scanning across tracked files and reachable history.
- [x] Recheck main, chatgpt-work, claude-work and gemini-work branch metadata; all four were unprotected at the time of the check.
- [ ] Decide future commit author email policy (GitHub noreply is an option).
- [ ] If history cleanup is desired, prepare coordinated plan for all branches, tags, clones and active reviewers.
Gate: no history rewrite, force-push, branch-protection change, visibility change or deletion without explicit owner approval.

## P5 — Product foundation
- [ ] Define Core conversation/provider interface.
- [ ] Define Guardian-to-Executor authorization protocol and threat model.
- [ ] Design permission-scoped application launch, file operations and terminal execution.
- [ ] Plan voice I/O and local privacy boundaries.
- [ ] Preserve the broad personal-assistant vision; ERP is one workflow, not the product.

## Operating loop
1. Fetch latest work head before every write.
2. Read relevant rules, architecture and decisions.
3. Implement safe, sufficiently specified work.
4. Add/update tests and run checks when available; record exact evidence.
5. Red-team changes and fix confirmed findings.
6. Update continuity files after each major change.
7. Never merge to main without explicit owner approval.

## Supplemental audit actions
- [x] Read full Windows process-supervision spike.
- [x] Read full Claude Job Object harness plan.
- [x] Identify duplicate/conflicting T07-5 definitions in harness §11.
- [ ] Resolve T07-5 identity on the plan-owning branch with all references and approvals reconciled; do not modify another contributor's branch without authorization.
- [ ] Review repository workflows, dependency manifests, test configuration and complete source inventory.
- [ ] Run non-invasive static checks where supported and record exact outputs.


## Repository quality and governance
- [x] Enumerate current tracked tree and identify missing CI/config baseline.
- [x] Add Windows CI for pure Guardian transition policy on Python 3.11–3.13.
- [x] Add requirement-to-evidence traceability matrix.
- [x] Document test command and safety scope in README.
- [x] Record unprotected branches and public commit-email exposure in security review.
- [x] Verify the Guardian policy matrix: run 48116070541 succeeded. The separate Gemini batch-tooling workflow also passed run 48117016999 on hosted Windows PowerShell 5.1.
- [ ] Owner decision: enable branch protection for main and appropriate protections for contributor branches.
- [ ] Owner config: verify GitHub noreply address and use it for future local commits.
- [ ] Owner decision: whether to coordinate a public-history rewrite; do not rewrite history without explicit approval.
- [ ] Complete full secret/privacy scan across all reachable history and branches using a suitable scanner; current-tree inventory is not enough.


## Follow-up after successful CI
- [x] Fix checkout SHA fetch failure by fetching branch refs and pinning current actions.
- [x] Fix unittest discovery with tests/__init__.py.
- [x] Verify 136 tests pass on Python 3.11, 3.12 and 3.13 on hosted Windows Server 2025 (run 48133375570).
- [x] Update audit, security review and traceability matrix with run evidence and limitations.
- [x] Run bounded current-tree common-secret-pattern scan; no matches (not a complete history scan).
- [x] Sync owner-approved current inscription text to chatgpt-work without modifying main.
- [ ] Run the same command on the owner's Windows 11 laptop when locally convenient; this remains separate from hosted CI.
- [ ] Complete a dedicated full-history secret scan and review any results before remediation.
- [ ] Resolve branch divergence and branch protection only through the project-approved review/owner gates.


## Guardian IPC next actions
- [x] Draft transport-neutral Guardian IPC threat model and abuse-case matrix.
- [x] Clarify Guardian internal process-supervision authority versus Executor user-action authority.
- [ ] Compare Windows named pipes, local sockets and supported RPC options against the documented threat model.
- [ ] Decide the same-user attacker scope and Windows privilege model.
- [ ] Define a concrete authenticated channel and one-use action-capability format.
- [ ] Independently review the concrete protocol before implementing Guardian IPC.
- [ ] Implement authenticated Windows IPC only after the owner selects the threat model, transport and OS-backed Core/Executor role identity; add replay, role-confusion, epoch, race, flood and disconnect tests.


## CI workflow follow-up
- [x] Restrict automatic CI to Guardian source, tests and workflow changes; preserve manual dispatch.
- [ ] Verify the path-filtered workflow definition in its hosted run.


## Review process
- [x] Add safety-focused PR template with test evidence, owner gates and rollback checklist.
- [ ] Use the template on future implementation PRs; require independent review for security-boundary changes.


## CI completion
- [x] Verify final path-filtered workflow run 48041670986: all three Windows/Python matrix jobs passed (17 tests each).
- [x] Record workflow evidence in audit, security review and traceability matrix.


## IPC design review refinements
- [x] Require clients to authenticate the Guardian server endpoint, not merely trust an endpoint name.
- [x] Require atomic one-use authorization consumption before side effects and prevent duplicate-request re-execution.
- [x] Add owner review questions for same-user attacker scope and Guardian privilege model.
- [ ] Compare transport options and validate the selected design against those gates.


## Branch integration gate
- [x] Recheck branch divergence at parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`: 172 ahead / 5 behind main.
- [x] Confirm gitignore content identical and owner-approved inscription text synchronized.
- [ ] Prepare a selective integration plan only when the owner requests a PR/merge; do not blindly merge/rebase or rewrite history.


## Gemini red-team handoff
- [x] Create pinned three-batch PowerShell archive builder and review instructions.
- [x] Add CI syntax validation for PowerShell scripts under tools/.
- [ ] Verify the hosted PowerShell parser step succeeds.
- [ ] Run the script on the owner's Windows machine and verify all three ZIP inventories/checksums.
- [ ] Upload batches 01–03 to Gemini one at a time; require full file-coverage declarations.
- [ ] Validate Gemini findings independently against the pinned source before accepting changes.


## Gemini handoff tooling
- [x] Verify PowerShell script syntax in hosted Windows CI (PowerShell 7), run 48043203542.
- [x] Verify Guardian tests still pass on Python 3.11–3.13 in the same run.
- [ ] Run script locally in Windows PowerShell 5.1 and verify the three archive inventories and SHA-256 manifests.

## Gemini handoff completion
- [x] Validate PowerShell syntax and execute the batch builder in hosted Windows PowerShell 5.1 (run 48043681363).
- [x] Verify three ZIPs and SHA-256/inventory checks: 9, 7 and 6 source files.
- [ ] Owner runs the validated script locally to create Desktop archives and uploads them to Gemini.
- [ ] Receive and independently validate Gemini's full three-batch report.


## Antigravity second-pass remediation — 2026-12-08

- [x] Split Guardian's deterministic policy-test workflow from the network-dependent Gemini archive builder.
- [x] Add a separate Windows PowerShell 5.1 workflow for the pinned archive builder.
- [x] Fix URL path-segment encoding, intentional empty-file handling and ZIP read-back verification; CI exposed and helped correct archive-entry separator handling.
- [x] Add IPC role-identity options and a deny-by-default Executor input/path security specification.
- [x] Clarify immediate FREEZE gate closure versus unresolved cancellation of already-started operations; add OWNER_REVIEW.md §F6.
- [x] Reconcile the security audit with Antigravity's second pass and correct stale test evidence and independence wording.
- [x] Obtain a green run of the updated Gemini batch-tooling workflow after the latest archive-entry fix: run 48117016999 verified all three archives.
- [ ] Owner decides same-user attacker scope, Guardian privilege model and Core/Executor role boundary.
- [x] Owner selected per-operation in-flight FREEZE cancellation/containment policy on 2026-12-20; runtime enforcement remains open.
- [ ] Define typed shutdown evidence, persistence and interrupted-shutdown recovery without pre-empting owner decisions.
- [ ] Coordinate the duplicate T07-5 correction with the owner of claude-work; do not edit that branch here.
- [ ] Do not operationalize the reference Guardian core until real authentication, authenticated IPC/role identity, authenticated persistent storage, live process evidence and a separately reviewed Executor dispatcher exist. Process experiments and real ERP integration remain separately gated.

## Guardian controller implementation status — 2026-12-08

- [x] Implement `guardian/contracts.py`, `guardian/controller.py` and `guardian/unavailable.py`.
- [x] Export the controller, state enum and fail-closed disabled assembly from the Guardian package.
- [x] Add `tests/test_guardian_controller.py` and `tests/test_guardian_unavailable.py`.
- [x] Hosted run 48123111382 passed 59 tests on each Python 3.11, 3.12 and 3.13 (177 executions).
- [x] Confirm green CI for the expanded suite including the disabled-default assembly: run 48123111382.
- [ ] Keep the controller non-operational until real authentication, durable repository, IPC/action capability and Windows supervisor adapters have been separately implemented and reviewed.

## Guardian storage candidate and graceful-stop handoff — 2026-12-08

- [x] Add SQLite reference adapter, explicit FROZEN initialization, revision CAS, transactional audit append and schema/corruption checks.
- [x] Add SQLite-backed controller integration tests.
- [x] Add graceful-shutdown coordinator contract, retry semantics and evidence-finalization gate.
- [x] Verify 92 tests on Python 3.11, 3.12 and 3.13 in hosted Windows run 48126744008.
- [ ] Do not wire SQLite into the default assembly until authenticated integrity, anti-rollback, Windows ACL, backup and first-install/recovery decisions are approved.
- [ ] Implement the actual process coordinator only after authenticated IPC and Core/Executor role identity are selected.

## FREEZE notification handoff — 2026-12-08

- [x] Implement the FREEZE coordinator interface and idempotent notification semantics.
- [x] Keep in-flight side-effect cancellation outside the notifier contract; no false rollback/termination claims.
- [x] Add disabled default notifier and retry behaviour.
- [x] Verify 92 tests on all three Python versions in run 48126744008.
- [ ] Implement authenticated Core/Executor notification receivers after owner-approved IPC and role identity decisions.


## Guardian action lifecycle and peer resume handoff — 2026-12-08

- [x] Add bounded one-use reference capability ledger and action reservation registry.
- [x] Atomically reserve an authorized action before returning CONSUMED to the adapter.
- [x] Require completion to match the original Executor connection, request/action digest, state epoch and Guardian runtime ID.
- [x] Keep in-flight work visible through FREEZE/DISENGAGING and block DISENGAGED while reservations remain.
- [x] Add peer-FREEZE acknowledgement before human resume and peer-RESUME acknowledgement before opening the local action gate.
- [x] Add idempotent resume notification retry; stale acknowledgement cannot reopen after FREEZE.
- [x] Add hard queue-capacity ceiling and tests for invalid configuration.
- [x] Verify run 48133375570: 136 tests per Python 3.11/3.12/3.13 (408 hosted executions).
- [ ] Owner resolves same-user attacker scope, Guardian privilege, IPC transport and Core/Executor OS role identity.
- [x] Owner selected per-operation in-flight FREEZE cancellation/containment policy on 2026-12-20; runtime enforcement remains open.
- [ ] Select and implement authenticated storage integrity/anti-rollback and Windows ACL strategy before wiring SQLite candidate into default assembly.
- [ ] Build an Executor canonicalizer and action dispatcher only after path/input boundary review and authenticated IPC selection.
- [ ] Implement real authenticated Core/Executor FREEZE/RESUME/DISENGAGE notification receivers after transport/role decisions.
- [ ] Implement Windows process launcher, Job Object containment and live shutdown evidence only after each separate owner-approved harness stage and creator-death blocker review.


## Current execution queue — 2026-12-09

This section supersedes stale checklist statements above where later commits have since completed the work. It does not override owner decisions.

### Completed in the current tree
- [x] Add the serialized Guardian controller and fail-closed disabled assembly.
- [x] Add in-memory one-use capability issuance/consumption and bounded in-flight action lifecycle.
- [x] Add SQLite transactional reference repository and controller integration coverage.
- [x] Add FREEZE/RESUME/DISENGAGE typed peer-handoff ports and tests.
- [x] Add standalone Windows Job Object supervisor reference adapter.
- [x] Add standalone Windows supervisor adapter and failure-path harnesses.
- [x] Correct the capability/FREEZE race test fixture; hosted Windows run 48135607442 passed all three Python versions.
- [x] Verify hosted Windows run 48139619345 passed all three Python versions after the supervisor adapter source change.
- [x] Add a consolidated Guardian readiness matrix and reconcile README/status claims.

### Safe work that can continue without the owner's laptop
- [x] Continue static security review of current controller, SQLite repository, capability ledger and Windows adapter; record concrete findings without claiming runtime proof.
  - Completed source-level review of `guardian/sqlite_repository.py`, `guardian/authenticated_sqlite.py`, `guardian/sqlite_backup.py`, `guardian/capabilities.py`, `guardian/controller.py`, `guardian/action_reconciliation.py`, `guardian/windows_job.py` and `guardian/windows_identity.py`. Findings/fixes and limitations are recorded in `SECURITY_REVIEW.md` and `SESSION_LOG.md`.
  - Verification: safety-core run [53015916592](https://github.com/thupra0/JARVIS/actions/runs/53015916592) passed 12/12 Windows jobs on code commit `7c484408`; inspected Python 3.11 run passed 981 tests and 37 native SCM callback self-test assertions. Full-history scan [53015916532](https://github.com/thupra0/JARVIS/actions/runs/53015916532) passed on the same code commit.
  - This is not an independent review or live same-user attacker acceptance. Production ACLs, key custody/anti-rollback, action-reconciliation integration, Job Object creator-death proof, Session 0 IPC and owner Windows 11 acceptance remain open.
- [ ] Add deterministic, platform-independent tests only where the contract is fully specified.
- [ ] Reconcile all continuity docs and requirement evidence against the current source tree.
- [ ] Prepare an independent red-team review bundle for the current commit, clearly separating source review from runtime testing.
- [ ] Review GitHub workflow path filters and action pins without expanding automatic execution into gated process experiments.

### Hard gates — do not bypass
- [ ] Owner selects same-user attacker scope, Guardian privilege model, Core/Executor role binding and IPC transport.
- [ ] Owner selects human authentication, resume, DISENGAGE confirmation and recovery UX.
- [ ] Owner selects persistence integrity/anti-rollback, Windows ACL, key custody and backup semantics before SQLite can become production storage.
- [x] Owner selected per-operation in-flight FREEZE cancellation/containment policy on 2026-12-20; runtime enforcement remains open.
- [ ] Resolve creator-death and complete descendant-accounting blockers before production process supervision.
- [ ] Obtain independent security review of concrete IPC, canonical action model and process-supervision integration.
- [ ] Obtain separate owner approval for each local Windows harness stage and optional/race test.
- [ ] No production Executor dispatcher, browser automation, real ERP access, merge to main, branch protection change or history rewrite without the required owner approval.


### Windows supervisor follow-up — 2026-12-09
- [x] Preserve failed-launch process handles when termination or wait is inconclusive.
- [x] Retry failed-launch cleanup through supervisor close.
- [x] Verify hosted Windows run 48342178739: 148 tests passed on Python 3.11, 3.12 and 3.13.
- [ ] Resolve handle-pinned executable/working-directory validation, environment allowlisting and bounded launch policy.
- [ ] Resolve creator-death and complete descendant-accounting guarantees before any Guardian integration.


## Core and Executor architecture work — 2026-12-10

- [x] Define the complete target Core/Guardian/Executor topology, unequal authority model, planner responsibilities and constrained adapter contract.
- [x] Document the exact action authorization lifecycle, emergency ordering, canonical envelope requirements, Windows boundary, persistence requirements and staged release gates in `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md`.
- [x] Add a pure Core task-graph model and bounded DAG validator in `core/task_graph.py`; it cannot execute actions or contact Guardian.
- [x] Add adversarial structural tests for operation registry membership, graph cycles, duplicate/unknown dependencies, identifiers, budgets, exact integer bounds and deterministic topological ordering.
- [x] Verify the Core task-graph validator in hosted Windows CI run 48525222272: 174 tests passed on Python 3.11, 3.12 and 3.13.\n- [x] Verify the final Core/Executor workflow configuration in hosted Windows CI run 48526524651: 202 tests passed on Python 3.11, 3.12 and 3.13 (606 hosted test executions).
- [x] Add an empty-by-default Executor operation registry with typed metadata and strict primitive parameter validation; no dispatcher or execution capability exists.\n- [ ] Add operation-specific schemas for approved operations. Guardian must independently validate all inputs.
- [ ] Add deterministic OS-aware canonicalization tests after operation schemas and target identity rules are fixed; do not invent a wire format or capability secret.
- [ ] Add a bounded protocol parser/framing layer with no real IPC, OS privileges or execution path until the owner selects the threat model and transport.
- [ ] Build the Core provider/conversation interface as a separate layer that degrades cleanly without paid APIs or local model hosting.
- [ ] Keep all real file, process, browser, UI and ERP operations disabled pending the corresponding owner and Windows validation gates.


### Core/Executor follow-up — 2026-12-10
- [x] Add pure bounded Core task-graph validation with cycle, dependency, operation-registry and resource-budget checks.
- [x] Add deny-by-default Executor operation metadata registry with strict primitive parameter validation.
- [x] Enforce human approval for all non-read-only operation specs and prohibit automatic idempotent retry for mutations.
- [x] Snapshot proposal parameters before validation to avoid repeated reads from a caller-owned mutable dictionary.
- [x] Add static review documenting fixed issues and remaining boundaries in `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`.
- [x] Expand CI path filters to include `core/**`, `executor/**` and future `protocol/**`; rename the workflow to JARVIS safety-core tests.
- [x] Verify run 48525858066: 202 tests passed on all three hosted Windows/Python versions.
- [ ] Design operation-specific synthetic-fixture schemas and tests. Do not register real filesystem/process/browser operations yet.
- [ ] Define the protocol contract and strict parser after owner threat-model/role-identity decisions; no real IPC yet.
- [ ] Add a Core provider/conversation interface with optional providers and no paid API dependency.
- [ ] Keep all side effects disabled until Guardian integration, Windows boundary validation and independent review are complete.


## Branch integration status — 2026-12-10

- Current `chatgpt-work` head: `99e6fb57420cab6c2788c80f09e4d92f18a8f849de8c5510c9ba6d83c8412940`.
- Current `main` head: `0ef58f615ca95222ffbeda598be96e4ec9a561df40e9967e9078520a507aac94`.
- GitHub compare reports `chatgpt-work` is 480 commits ahead and 6 commits behind `main`; the histories are diverged.
- Both branches currently report unprotected. No branch protection or repository settings were changed.
- [ ] Prepare a reviewed, selective integration plan for the six main-side commits and 61 chatgpt-work-side changed files only when the owner requests integration.
- [ ] Resolve duplicate/parallel file histories and test differences before any PR or merge.
- No merge, rebase, force-push, cherry-pick or history rewrite was performed. `main` remains untouched.

- Main-side `tests/test_guardian_runtime_phases.py` imports `guardian.runtime`, but the main tree currently has no `guardian/runtime.py`. The current `chatgpt-work` branch has that module and its own lifecycle test suite. Reconcile this stale/incompatible test before any integration; do not merge the six main-side commits blindly.


---

## 2026-12-12 — Live repository reconciliation (supersedes stale queue snapshots above)

Verified against GitHub branch `chatgpt-work`; code/test baseline at the start of this reconciliation was `c40a91ef183301edd5709bc06b0bc87a5b67006489e174e1f51d05111299b0bc`. Subsequent commits from this reconciliation are documentation-only; no implementation files were changed. The current `PROJECT_STATUS.md` and `SESSION_LOG.md` supersede historical checklist sections above where they conflict.

### Verified hosted evidence
- [x] Re-fetched the current branch's `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `PROJECT_STATUS.md` and `SESSION_LOG.md`.
- [x] Verified GitHub Actions push run [48960599218](https://github.com/thupra0/JARVIS/actions/runs/48960599218): completed successfully, 12/12 Windows jobs across Python 3.11, 3.12, 3.13 and 3.14 with three repetitions each. All listed stages passed, including the 662-test full suite, Guardian/IPC/Executor lifecycle tests, Windows Job Object tests, native AppContainer process/pipe probes and AppContainer launch probe.
- [x] Verified the run's job records and successful step conclusions through GitHub. This is hosted Windows evidence, not a local Windows 11 rerun or production deployment.
- [x] Reconciled the current implementation boundary: Guardian named-pipe/identity and action-gateway prototypes exist; Executor has a phased Guardian-authorized read-only reference runtime. Default Guardian/Executor operation registries remain empty. No production service or real desktop action is enabled.
- [x] Rechecked branch comparison: `chatgpt-work` and `main` have diverged histories; the latest comparison on 2026-12-12 reported 1,374 commits ahead and 11 behind. Current `main` head is `af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b`. Do not merge, rebase, cherry-pick or rewrite history without explicit owner direction. The main-side history includes a revert of unintended recovery-password files; reconcile this deliberately rather than blindly integrating.

### P0 — Close production-critical Guardian gates (design/review first)
- [ ] Resolve the Session 0 Guardian service versus interactive-session Executor named-pipe namespace/binding design. Current native pipe evidence is same-session only.
- [ ] Complete the Guardian service deployment design: installer, protected service/process DACLs, narrowly scoped maintenance principal, service-control denial tests and rollback/uninstall procedure. Do not install or modify a service without the required owner consent.
- [ ] Define protected production provisioning and rotation for service/role SIDs and per-connection keys. Do not treat test keys or in-memory bootstrap as production key custody.
- [ ] Implement authenticated cross-process FREEZE/RESUME/DISENGAGE delivery and recovery semantics; test disconnect, restart, stale epoch and peer loss.
- [ ] Design authenticated state/audit integrity and anti-rollback protection, Windows ACLs, backup authenticity and recovery. SQLite remains a candidate only.
- [ ] Resolve recovery for consumed/started actions with lost acknowledgements or ambiguous side effects. Executor completion receipts are attestations, not independent proof that arbitrary work stopped.
- [ ] Resolve creator-death windows, complete descendant accounting, process/thread handle inheritance/theft, and operation-specific terminal evidence before integrating production process supervision.
- [ ] Obtain independent security review of the integrated service, IPC, process isolation and action lifecycle before any protected operation is enabled.

### P1 — Complete the constrained Core/Executor product foundation
- [ ] Build actual Core and Executor product process loops only after the approved OS identity prototype and session-boundary tests are complete.
- [ ] Keep AppContainer Core/Executor identities as an offline prototype direction only; test same-user process-object access, handle duplication/inheritance, injection, session separation and compatibility without broadening capabilities.
- [ ] Add operation-specific synthetic schemas and Guardian-side validation. Keep the default operation registry empty; do not register real filesystem, process, browser or UI actions yet.
- [ ] Implement the optional-provider/Core conversation interface with a clean no-paid-API/no-local-model fallback.
- [ ] Keep browser/ERP work synthetic and offline; no real ERP access or school-data processing is authorized.

### P2 — Local validation and repository governance
- [ ] Owner runs the current documented test/smoke commands on the actual Windows 11 laptop after pulling the exact tested commit; record the exact commit, OS build, Python version and output.
- [ ] Complete local Windows 11 adversarial validation for service identity, process/service DACLs, AppContainer cross-role denial, Session 0 pipe binding and restart/failure paths.
- [ ] Complete full reachable-history secret/privacy scanning across branches and tags; current-tree pattern scans are not enough.
- [x] Review CI workflow path filters, action pins and repository permissions against the latest branch.
  - Claimed: ChatGPT — CI workflow path-filter/action-pin audit (2026-12-31).
  - Found that direct pushes changing `ipc/**` and most `tools/**` did not trigger safety-core CI; added both path families. Added `work` to Gemini tooling PR targets. Disabled checkout credential persistence in safety/Gemini workflows. Existing actions were already pinned to full commit SHAs; all workflows use read-only contents permissions. No branch protection or main settings changed.
  - Safety-core run [52963100499](https://github.com/thupra0/JARVIS/actions/runs/52963100499) passed 12/12 Windows jobs. Full-history scan [52963100620](https://github.com/thupra0/JARVIS/actions/runs/52963100620) passed. Gemini tooling run [52963100693](https://github.com/thupra0/JARVIS/actions/runs/52963100693) passed PowerShell parsing and Windows PowerShell 5.1 smoke validation.
- [ ] Prepare selective branch integration only when explicitly requested. Preserve Git history and all contributor branches; do not merge to `main`.

### Explicit readiness verdict
JARVIS remains **NOT READY** for production desktop automation or ERP access. The 662-test hosted suite and native hosted probes validate the tested prototype paths only. The two primary acceptance goals remain open: validate the rules against real running production components, and prove that no unauthorized action can bypass Guardian with zero side effects.


---

## 2026-12-12 — Latest verified Guardian work checkpoint

**Verified code/test baseline:** \`f2ddcfa5482707772cbd48c612f056e3c43a3c6f286cd03c41d974308807f511\`.

**Hosted verification:** run [48964478504](https://github.com/thupra0/JARVIS/actions/runs/48964478504) passed 12/12 Windows jobs, Python 3.11–3.14, three repetitions each, with 688 full-suite tests per job and focused native AppContainer, named-pipe, identity, Job Object and Guardian/Executor lifecycle probes.

### Completed in this checkpoint

- Added an end-to-end FREEZE race regression: if FREEZE wins after capability consumption but before Guardian's serialized STARTED boundary, the request is denied, the synthetic Executor handler is not called, and no in-flight reservation remains.
- Derived the expected Executor Windows session from the supervisor's retained process handle and used it to construct the AppContainer named-object pipe path.
- Added actual connected-pipe session verification using GetNamedPipeClientSessionId and PID recheck.
- Added a process-token preflight before HELLO: Guardian opens a query-limited handle to the pipe-reported client PID, checks the AppContainer token and process creation FILETIME, verifies the pipe session, and rechecks the PID. Message-bound impersonation remains a second check after HELLO.
- Added a native same-user full-trust pipe-open probe. It confirmed the standard-token process can open the pipe path due the user-SID ACE, but the server rejects it before HELLO and before issuing the HMAC session bootstrap.
- Re-ran the legitimate AppContainer pipe probe; the worker connected, sent HELLO and matched its expected PID, creation FILETIME and session.
- Updated the Guardian completion worklist, IPC threat model, readiness matrix, architecture, README and project status with the actual evidence and remaining gates.

### Remaining first-order work

1. **Availability:** test repeated unauthenticated connections, connection floods, simultaneous opens, endpoint squatting and service responsiveness. The user-SID ACE permits same-user connection attempts even though preflight rejects the process.
2. **Real cross-session IPC:** validate Session 0 Guardian service to interactive-session Executor on the owner's Windows 11 machine. The prototype namespace path and pipe session check are hosted same-session evidence, not proof of installed service operation.
3. **Production service:** implement and review SCM installation, restricted service identity, service-object DACLs, maintenance principal, update and uninstall. No service installation has been performed.
4. **Key provisioning:** design protected first-install provisioning, key storage, rotation, revocation and recovery. Current HMAC keys are ephemeral per connection; no production key custody exists.
5. **Containment:** resolve service-to-worker launch identity/session, creator-death, complete descendant accounting, process/thread handle inheritance and theft, hard cancellation and independent termination evidence.
6. **Persistence/recovery:** authenticate security receipts and state, add anti-rollback, validate ACLs and complete crash recovery for ambiguous consumed/started actions.
7. **Final acceptance:** independent integrated red-team review and owner-laptop Windows 11 acceptance. Keep default operation registries empty and real desktop/ERP operations disabled.

Three sequential same-user unauthenticated pipe attempts are now rejected before HELLO in the hosted harness; sustained/concurrent flood handling and service rate limiting remain open. The first worklist item remains **OPEN** for production components. Hosted prototype tests are not a complete zero-side-effect proof. Do not merge/rebase/cherry-pick into \`main\`; branch histories are diverged and require explicit owner direction.


---

## 2026-12-19 — Guardian production-gap checkpoint

**Cleaned source/test baseline:** `652ec39618d07cfe81e2d5e0e19c4af2ee6bc9b48b09816b76e692506f9f8855` on `chatgpt-work`. Later commits in this checkpoint update documentation only.

### Completed
- [x] Re-fetched and inspected project rules, architecture, owner decisions, owner review gates and current Guardian source on GitHub before editing.
- [x] Reviewed Guardian controller/contracts, recovery-password adapter, action gateway/runtime, Windows identity/IPC/service-host prototypes, Job Object supervisor, path policy, SQLite repository/backup, relevant tests, security contracts and CI workflow.
- [x] Inspect the full test inventory and confirm existing `tests/test_recovery_password.py` (12 tests) and `tests/test_disengaged_recovery.py` (12 tests) cover the master recovery verifier and controller recovery paths.
- [x] Remove the temporary duplicate `tests/test_guardian_recovery_password.py`; no duplicate test module is retained.
- [x] Verify hosted Windows run [50515330254](https://github.com/thupra0/JARVIS/actions/runs/50515330254): **12/12 jobs passed**, Python 3.11–3.14, three repetitions each, **688 full-suite tests per job**; focused Guardian/IPC/Executor tests, compileall, Job Object harnesses, AppContainer probes, native named-pipe peer probe and AppContainer launch probe passed.
- [x] Record the source inventory, security findings, exact evidence and production blockers in `docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md`.
- [x] Reconcile `docs/GUARDIAN_COMPLETION_WORKLIST.md`, `docs/GUARDIAN_READINESS_MATRIX.md` and `PROJECT_STATUS.md` with the latest evidence.

### Remaining production-critical gates
- [ ] Implement and verify the owner-approved restricted Guardian SCM service, service-object DACLs, maintenance principal, installer and recovery/uninstall path. No service installation or elevation has been performed.
- [ ] Prove Session 0 Guardian service to interactive-session Executor IPC on Windows 11; hosted same-session probes are not enough.
- [ ] Implement authenticated cross-process FREEZE/RESUME/DISENGAGE and fail-closed disconnect/restart handling.
- [ ] Provision role identities and keys securely; implement protected credential storage, durable cross-process recovery attempt guard, rotation and revocation.
- [ ] Select and implement authenticated state/audit integrity, anti-rollback, Windows ACLs, backup authenticity and tested restore/recovery semantics.
- [ ] Integrate process supervision only after creator-death and complete descendant-accounting blockers are resolved; prove handle/child containment and operation-specific terminal evidence.
- [ ] Define per-operation in-flight FREEZE cancellation/containment and prevent Executor attestations from being treated as independent process-stop proof.
- [ ] Complete sustained/concurrent same-user connection-flood, endpoint-squatting and service-availability tests; define audit retention without silently discarding security evidence.
- [ ] Complete the full same-user attacker acceptance matrix with zero-side-effect negative tests against installed production components.
- [ ] Obtain independent integrated security review and owner-laptop Windows 11 acceptance.

### Explicit boundaries
- Distinct Core/Executor AppContainer identities remain approved for offline prototyping only; production deployment is not approved by test success alone.
- No independent reviewer has been appointed.
- Default Guardian/Executor operation registries remain empty. No real desktop, browser, file mutation, terminal or ERP operation is enabled.
- No merge to `main`, history rewrite, branch-protection change, service installation, administrator elevation or real ERP access is authorized by this checkpoint.

**Readiness:** Guardian remains **NOT PRODUCTION-READY**. The two primary acceptance goals remain open: validate the rules against real running production components and prove that unauthorized actions cannot bypass Guardian with zero side effects.


---

## 2026-12-19 — Governance/release-control follow-up

### Completed in this checkpoint
- [x] Reconcile `PROJECT_RULES.md` with the owner-approved same-user attacker scope and explicit threat-model exclusions.
- [x] Add a Gitleaks full-history scanning workflow with full-depth checkout and immutable action pins.
- [x] Remove pull-request path filters from the Guardian safety-test workflow so it can provide a result on documentation-only PRs.
- [x] Refresh the governance/release-control rows in `docs/REQUIREMENTS_TRACEABILITY.md`.
- [x] Verify GitHub branch metadata and ruleset listing: `main` and `chatgpt-work` are unprotected; no repository rulesets are listed.

### Still open before production
- [x] Trigger and inspect the Gitleaks full-history scan: latest run [50517255474](https://github.com/thupra0/JARVIS/actions/runs/50517255474) passed; **2,012 commits scanned, no leaks found**. The first wrapper-based run scanned only one commit and was superseded by the corrected CLI scan.
- [ ] Configure and verify `main` branch protection/rulesets: require PRs and successful Guardian safety/secret-scan checks; prevent force pushes and deletion; configure review rules compatible with the owner-selected reviewer arrangement.
- [ ] Decide whether to appoint an independent reviewer. No reviewer has been selected; do not invent one or configure an approval requirement that makes the repository unmergeable without an appointed reviewer.
- [ ] Manually inspect any private data, school/ERP materials and local runtime logs in the actual release inputs; Gitleaks is not a semantic privacy scanner and cannot inspect unprovided local files/logs.
- [ ] Create and restore-test a release-configuration backup and rollback procedure before any production installation.
- [ ] Record exact commit, dependency/tool versions, Windows build, CI results and residual risks for each release candidate.

The connected GitHub integration used for the checkpoint could read branch metadata but returned HTTP 403 for the branch-protection endpoint and exposes no workflow-dispatch action. The full-history scan was nevertheless triggered by the repository update and verified from its run logs. Do not mark branch protection complete until its settings are independently verified in GitHub.


## 2026-12-20 — Latest Guardian verification checkpoint

- [x] Fix RT-49: repeated FREEZE while already FROZEN invalidates an in-progress DISENGAGE confirmation; preserve short emergency-signal lock scope.
- [x] Add deterministic regression test for the FROZEN-to-FROZEN race.
- [x] Hosted Windows safety-core workflow [50532399472](https://github.com/thupra0/JARVIS/actions/runs/50532399472): 12/12 jobs passed across Python 3.11–3.14, three repetitions per version.
- [ ] Run the matching test suite and documented smoke tests on the owner's Windows 11 laptop against the exact current commit.
- [ ] Continue Guardian red-team review, prioritizing production named-pipe/service-loop integration, endpoint starvation and sustained concurrent same-user connection floods.
  - Claimed: ChatGPT — static review of current Windows named-pipe service/client accept loop, cancellation, connection identity and flood controls (2026-12-31). No service installation, native test-stage execution or owner-machine acceptance is included.
- [ ] Keep all production readiness gates, empty default operation registries and owner approvals intact.

Hosted CI success does not close real-component validation or the zero-unauthorized-side-effect acceptance goal. Guardian remains NOT PRODUCTION-READY.

 
## 2026-12-20 — Guardian completion-audit acknowledgement fix

- Re-fetched and inspected the live GitHub `chatgpt-work` source before editing; baseline was `b2b3ab63e1a761de933b18bc1132547010eec52c0bfa2e18ccc23ecda0ea34c9`.
- Static review found that `GuardianController.complete_authorized_action()` can return `applied=True` with `ACTION_COMPLETED_AUDIT_FAILED` after the registry reservation has been removed but the durable audit append fails. `GuardianActionGateway._complete()` previously checked only `applied`, dropped its in-flight entry and acknowledged `ACTION_COMPLETED`.
- Fixed the gateway to require the exact `ACTION_COMPLETED` reason as well as `applied=True`; on audit failure it denies and retains gateway in-flight tracking. Added a deterministic injected-persistence-failure regression asserting the denied response and retained recovery-pending marker.
- Source fix commit: `9c5046ef21d3952ab961b12be964b18c854e133254e1d97bef9dc6c16e76555d`. Its hosted Windows safety-core run [50600726329](https://github.com/thupra0/JARVIS/actions/runs/50600726329) passed 12/12 jobs across Python 3.11–3.14.
- Regression test commit/current source-test tip at this checkpoint: `bf78df5f45f46b0fb5345d7bc71a80eaf57cf7842bc1d50000e5777cc73296a5`. Safety-core run [50600729418](https://github.com/thupra0/JARVIS/actions/runs/50600729418) is pending/in progress; do not claim the new regression passed until that run completes. Full-history secret scan [50600729468](https://github.com/thupra0/JARVIS/actions/runs/50600729468) passed.
- Owner-reported local baseline before this patch: 856 unit tests passed on commit `b2b3ab63e1a761de933b18bc1132547010eec52c0bfa2e18ccc23ecda0ea34c9`; Python 3.13 `compileall` exited 0. These are not tests of the new patch.
- No local tests, Windows native experiments, service installation/elevation, protected action, real ERP access, main-branch write or merge were performed by this session. Guardian remains NOT PRODUCTION-READY.

## 2026-12-20 — O4 native pipe wait cancellation implementation

- [x] Add optional service-stop cancellation to Guardian-side overlapped named-pipe connect and read waits. When a stop event is supplied, waits are sliced to at most 50 ms; default non-service callers retain the original single bounded wait.
- [x] Cancel the exact pending OVERLAPPED operation with CancelIoEx and drain its completion before releasing the OVERLAPPED/event/buffer. A completion race is treated as a connected/read pipe that must be disconnected and closed, not as an accepted handshake.
- [x] Propagate the service stop event through Guardian pipe connect, Executor process preflight, fixed HELLO read and SESSION_READY read; return SERVICE_STOP_REQUESTED distinctly.
- [x] Add mocked-kernel regressions for connect cancellation, read cancellation, pre-set stop and handshake propagation.
- [x] Hosted Windows safety-core run [50604985400](https://github.com/thupra0/JARVIS/actions/runs/50604985400): 12/12 jobs passed, Python 3.11–3.14 × 3; 863 full-suite tests per job, compileall and existing Windows Job Object/AppContainer harness stages passed.
- [x] Full-history secret scan [50604985424](https://github.com/thupra0/JARVIS/actions/runs/50604985424) passed.
- [ ] Owner-approved native O4/A7 test: request stop during real ConnectNamedPipe and HELLO/SESSION_READY waits; measure stop latency and handle cleanup on the owner Windows 11 machine.
- [x] Make Guardian-side native pipe writes stop-event-interruptible and propagate cancellation through SESSION_BOOTSTRAP and SESSION_ACCEPTED. [ ] Run owner-approved native stop-race/latency/handle-cleanup validation (A7).
- [ ] Keep installed SCM service integration, Session 0 acceptance, endpoint squatting/flood tests and protected actions gated.

## 2026-12-20 — RT-58 unidentified named-pipe peer accounting

- [x] Charge a global admission attempt when GetNamedPipeClientProcessId fails or returns an invalid PID; unidentified peers use the aggregate budget and cannot bypass it by lacking a process key.
- [x] Charge partial-identity attempts when process creation-time lookup fails after OpenProcess succeeds; use the known PID/session with a zero creation-time sentinel.
- [x] Keep the exact supervised Executor exemption bound to the complete PID + creation-time + session tuple.
- [x] Add five regression tests for unidentified-peer budget exhaustion, PID query failure, process creation-time query failure and service sentinel routing.
- [x] Hosted Windows safety-core run [50605583129](https://github.com/thupra0/JARVIS/actions/runs/50605583129): 12/12 jobs passed, Python 3.11–3.14 × 3; 868 full-suite tests per job, compileall and existing Windows harness stages passed.
- [x] Full-history secret scan [50605583147](https://github.com/thupra0/JARVIS/actions/runs/50605583147) passed.
- [ ] Native Windows same-user connection churn/flood test remains open; the static failure paths are hardened, but actual OS timing and service availability are not proven.
- [ ] Do not treat this as endpoint-squatting or sustained-flood acceptance. Those native tests and installed-service acceptance remain open.

## 2026-12-20 — RT-59 ordered per-connection action dispatch

- [x] Add configurable `max_inbound_workers` to the generic authenticated multiplexer; retain four workers by default for generic parallel workloads.
- [x] Configure the Guardian Executor service with exactly one inbound worker so ACTION_AUTHORIZE/EXECUTE/ABORT/COMPLETE are handled in reader arrival order. The receive thread still correlates control responses independently.
- [x] Add a deterministic regression that blocks the first handler and proves the second cannot overtake it; assert the Guardian service explicitly configures one worker.
- [x] Update ARCHITECTURE.md and the IPC transport ADR to document the distinction between generic parallel mode and Guardian's ordered action channel.
- [x] Final synchronized-test Windows safety-core run [50606454318](https://github.com/thupra0/JARVIS/actions/runs/50606454318): 12/12 jobs passed, Python 3.11–3.14 × 3; 869 full-suite tests per job, compileall and existing Windows harness stages passed.
- [x] Full-history secret scan [50606149692](https://github.com/thupra0/JARVIS/actions/runs/50606149692) passed.
- [ ] Native owner-machine IPC ordering, same-user flood and service-stop race acceptance remain open; this is reference-path protocol ordering, not production service approval.


## 2026-12-20 — RT-60 stop-aware native pipe writes

- [x] Extend `write_guardian_pipe_message()` with optional `stop_event`, pre-set-stop rejection, 50 ms sliced wait, exact-operation `CancelIoEx`, bounded `GetOverlappedResultEx` drain and fail-closed pipe disconnect.
- [x] Propagate the service stop event to the Guardian handshake's `SESSION_BOOTSTRAP` and `SESSION_ACCEPTED` writes.
- [x] Add mocked-kernel tests for pending-write cancellation, pre-set stop and handshake propagation; final hosted run [50610057267](https://github.com/thupra0/JARVIS/actions/runs/50610057267) passed 12/12 jobs with 871 full-suite tests per job; full-history scan [50610057296](https://github.com/thupra0/JARVIS/actions/runs/50610057296) passed.
- [ ] Native owner-machine write cancellation, cancellation-race and handle-cleanup acceptance remains open. This does not close the active-session write/stop race or prove installed SCM behavior.


## 2026-12-20 — RT-61 established-channel stop and close ordering

- [x] Carry the service stop event into the authenticated Guardian-side `GuardianExecutorChannel`; active-session reads and writes now use the same bounded cancellation/drain path as handshake I/O.
- [x] Make channel close wait for both serialized send and receive operations to leave their native I/O critical sections before closing the pipe handle.
- [x] Move failure-triggered close calls outside send/receive locks and add a close-completion event so concurrent close callers wait for teardown completion.
- [x] Add regressions for stop-event propagation to active duplex reads/writes and for pipe-handle close occurring only after a pending receive exits.
- [x] Final hosted Windows safety-core run [50610524394](https://github.com/thupra0/JARVIS/actions/runs/50610524394) passed 12/12 jobs (Python 3.11–3.14 × 3), 874 full-suite tests per job, including active read/write drain regressions; full-history secret scan [50610524372](https://github.com/thupra0/JARVIS/actions/runs/50610524372) passed. [ ] Native owner-machine A7 cancellation/handle-cleanup acceptance remains open. No production service acceptance inferred.


## 2026-12-20 — RT-62 DISENGAGED recovery registry cross-check

- [x] Check the Guardian action registry for in-flight IDs before master recovery authorization/evidence collection; fail closed on registry errors or any live entry.
- [x] Recheck the registry immediately before committing DISENGAGED → FROZEN, in addition to the durable unresolved-action marker.
- [x] Add regressions for a stranded registry entry, registry query failure and an in-flight entry appearing during evidence collection.
- [x] Hosted Windows safety-core run [50611157485](https://github.com/thupra0/JARVIS/actions/runs/50611157485) passed 12/12 jobs, Python 3.11–3.14 × 3, with 877 full-suite tests per job; focused recovery tests passed. Full-history secret scan [50611157544](https://github.com/thupra0/JARVIS/actions/runs/50611157544) passed. Native/production recovery evidence remains unimplemented.


## 2026-12-20 — RT-63 symmetric Executor/Guardian IPC cancellation

- [x] Give every authenticated channel a private close event so closing either endpoint cancels its sibling pending read/write without setting the Guardian service-wide stop event.
- [x] Combine the per-channel event with the owning Guardian service or Executor client stop event; keep the bounded CancelIoEx + completion-drain path for both endpoints.
- [x] Distinguish server-side DisconnectNamedPipe from client-side handle close for read/write errors, timeouts and stop cancellation.
- [x] Make ExecutorGuardianClient close interrupt active duplex I/O and in-progress connection setup; refactor connect so it does not hold the client lock while waiting for the pipe handshake.
- [x] Add tests for client wait/read/write cancellation, no client-side server-disconnect calls, local close cancellation of both read and write, and concurrent close during connection setup.
- [x] Final hosted Windows safety-core run [50612623223](https://github.com/thupra0/JARVIS/actions/runs/50612623223) passed 12/12 jobs, Python 3.11–3.14 × 3, with 882 full-suite tests per job; identity, handshake, client duplex, E2E, compile and existing Windows harness stages passed. Full-history secret scan [50612623210](https://github.com/thupra0/JARVIS/actions/runs/50612623210) passed. [ ] Native Windows A7 stop/handle-cleanup acceptance remains open.


## 2026-12-20 — RT-64 old-session IPC workers could outlive channel close

- [x] Add `AuthenticatedMessageMultiplexer.wait_threads_stopped(timeout)` to join the reader and every inbound worker within a bounded deadline.
- [x] After session teardown, require the service host to verify thread drain before it can accept another session. If any thread remains alive after five seconds or drain verification fails, latch fatal shutdown and set the service stop event.
- [x] Prevent subsequent `serve_next_connection` calls on that service instance after a failed drain.
- [x] Add regressions for a blocked inbound handler, later worker drain, and service refusal to accept another session after a worker-drain timeout.
- [x] Final hosted Windows safety-core run [50613696605](https://github.com/thupra0/JARVIS/actions/runs/50613696605) passed 12/12 jobs, Python 3.11–3.14 × 3, with 884 full-suite tests per job; multiplexer drain and service fatal-stop tests passed. Full-history secret scan [50613696730](https://github.com/thupra0/JARVIS/actions/runs/50613696730) passed. [ ] Native integrated service acceptance remains open.


## 2026-12-20 — RT-65 session cleanup ordering and fatal cleanup failures

- [x] Revoke the old authenticated Executor connection before multiplexer/channel teardown so queued handlers cannot begin new protected operations after session shutdown starts.
- [x] Require the initial RUNNING → FROZEN transition to report `applied=True` before continuing session setup; failed freeze aborts the session.
- [x] Catch detach, multiplexer close, channel close, pipe close, state-read and connection-revocation failures independently so one cleanup error cannot skip later cleanup or leak the service lock.
- [x] Latch fatal shutdown and set the service stop event on any cleanup failure; refuse later sessions on that service instance.
- [x] On connection-revocation failure, attempt a local Guardian freeze while the coordinator is still attached, then close the session.
- [x] Final hosted Windows safety-core run [50614415251](https://github.com/thupra0/JARVIS/actions/runs/50614415251) passed 12/12 jobs, Python 3.11–3.14 × 3, with 887 full-suite tests per job. Full-history secret scan [50614415240](https://github.com/thupra0/JARVIS/actions/runs/50614415240) passed. [ ] Native SCM/service acceptance remains open.


## 2026-12-20 — RT-66 partial multiplexer thread-start failure

- [x] On worker/reader thread-start failure during multiplexer construction, latch the partially built multiplexer closed, close the channel, and join every thread that did start before re-raising.
- [x] Add a regression that fails the second worker start and verifies the first worker exits and the channel closes.
- [x] Hosted Windows safety-core run [50614581141](https://github.com/thupra0/JARVIS/actions/runs/50614581141) passed 12/12 jobs, Python 3.11–3.14 × 3, with 888 full-suite tests per job; full-history secret scan [50614581070](https://github.com/thupra0/JARVIS/actions/runs/50614581070) passed.


## 2026-12-20 — RT-67 revalidate Guardian state after peer synchronization

- [x] After initial RUNNING → FROZEN, re-read Guardian state and require FROZEN, a strictly advanced epoch and unchanged runtime ID before serving messages.
- [x] After FROZEN/DISENGAGING/DISENGAGED peer synchronization, re-read and require state, epoch and runtime ID to remain exactly bound to the synchronized snapshot.
- [x] Add a regression where the freeze coordinator reports success but the authoritative snapshot remains RUNNING; abort the session fail-closed.
- [x] Hosted Windows safety-core run [50614930437](https://github.com/thupra0/JARVIS/actions/runs/50614930437) passed 12/12 jobs, Python 3.11–3.14 × 3, with 889 full-suite tests per job. Full-history secret scan [50614930428](https://github.com/thupra0/JARVIS/actions/runs/50614930428) passed.

- [ ] RT-65 follow-up: after any connection-revocation failure, attempt the Guardian freeze unconditionally and verify the state is not RUNNING. Regression asserts the attempt. Latest exact code/test commit `dec846d009516e88cdca7cbe3020fbd2d16cea4d5536cacd9091d501622f256d`; safety-core run [50615385889](https://github.com/thupra0/JARVIS/actions/runs/50615385889) passed 12/12 jobs, Python 3.11–3.14 × 3, with 889 full-suite tests per job; secret scan [50615385909](https://github.com/thupra0/JARVIS/actions/runs/50615385909) passed.

## 2027-01-01 — CI verification and PR cleanup

- [x] Rechecked PR #29 latest safety-core run [53110856682](https://github.com/thupra0/JARVIS/actions/runs/53110856682): 12/12 Windows jobs passed. Latest full-history scan [53110856685](https://github.com/thupra0/JARVIS/actions/runs/53110856685) passed.
- [x] Reviewed 17 GitHub Actions failure notifications in the inbox dated 2026-12-30 onward. They refer to failed intermediate commits; the latest was source-only run [53091799958](https://github.com/thupra0/JARVIS/actions/runs/53091799958). The combined source/test snapshot passed [53091813058](https://github.com/thupra0/JARVIS/actions/runs/53091813058), 12/12 jobs.
- [x] Reviewed PR #8: its historical branch is 15 commits ahead / 1,137 behind current `work`, diverged and non-mergeable. Ported only the acceptance plan, read-only host inventory, tests and inventory workflow into clean successor PR [#30](https://github.com/thupra0/JARVIS/pull/30), based directly on current `work`.
- [x] Fixed the PR #8 inventory privacy issue: report only the Python executable basename, not the full Windows user-profile path; added a regression test and updated the documented preflight command.
- [x] Reviewed PR #11: historical branch is 493 commits ahead / 1,137 behind current `work`, diverged, with 64 changed files. Hosted CI [49341348324](https://github.com/thupra0/JARVIS/actions/runs/49341348324) passed 17/17 jobs on its historical snapshot, but static review found undefined `MUTEX_ALL_ACCESS`, an inconsistent maintenance ACE mask, and non-retryable CNG handle cleanup. Closed PR #11 as deferred; source branch retained. Follow-up issue [#31](https://github.com/thupra0/JARVIS/issues/31) tracks reviewed successor slices.
- [x] Recorded the review in `docs/PR_BACKLOG_REVIEW_2027-01-01.md`.
- [x] PR #30 safety-core run [53120918379](https://github.com/thupra0/JARVIS/actions/runs/53120918379) passed 13/13 jobs; full-history scan [53120918358](https://github.com/thupra0/JARVIS/actions/runs/53120918358) passed. Python 3.13 run 2/3 passed 991 full-suite tests, including the dispatcher terminal-observer regression after test-only timing fix commit `984922b68d37969a0dc127d4047b7886a8ce2789158d18c9d4fc04fdf1cc0c6d`. The earlier run [53120588619](https://github.com/thupra0/JARVIS/actions/runs/53120588619) exposed a 10 ms test-budget flake (expected CANCELLED but handler was not entered before timeout); cancellation/overflow cases now use a 1,000 ms budget and the deliberate timeout case remains 10 ms. No production dispatcher code changed. Hosted inventory classified Windows Server 2025 Datacenter (build 26100, UBR 34034), Python 3.13.17 x64, session 2, and emitted only `python.exe`. Historical PR #8 was closed as superseded; source branch retained. This is HOSTED-WINDOWS-CI, not WIN11-LOCAL.
- [ ] PR #29 remains draft and requires review; no merge is authorized. Keep `main` unchanged.
- [ ] Implement issue #31 as small successor PRs from current `work`; do not merge the 493-commit PR #11 stack.

## 2027-01-01 — PR #30 integration and remaining review gates

- [x] Reviewed PR #30 at head `db2ffe3b15becd3e87dd9f8334032266b467236affbc66cd7f7ef0224528bdeb`; inspected all nine changed paths, including the read-only Windows inventory, tests, dispatcher test timing adjustment, workflow and Windows 11 acceptance plan.
- [x] Recorded a supplemental technical review (COMMENT, not an independent approval), marked PR #30 ready, and squash-merged it into `work` only. Merge commit: `f06ae1f9141848b7e54be87f42bf65857f3c806ba55fe2da5b240d49ed396822`.
- [x] Post-merge safety-core run [53129058912](https://github.com/thupra0/JARVIS/actions/runs/53129058912) passed all 13 jobs, including the hosted Windows inventory job and 12 Python matrix jobs. Full-history secret scan [53129058743](https://github.com/thupra0/JARVIS/actions/runs/53129058743) passed.
- [x] Rechecked `main`: it remains at `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf`. The work/main histories remain diverged; no main integration attempted.
- [ ] PR #29 remains a draft. Its narrow Session 0 guard has passing hosted CI, but it is a security-boundary change and must receive the independent human review required by `DECISIONS.md` §13.9 before production protected actions. No independent reviewer is appointed; ChatGPT review is supplemental only.
- [ ] Continue issue [#31](https://github.com/thupra0/JARVIS/issues/31) in small successor slices from current `work`; the historical PR #11 source files are absent from current `work` and must not be blindly imported.
- [ ] Durable action reconciliation remains reference-only. Next implementation requires typed audit events, atomic revision-CAS append to authenticated storage, startup reconstruction and separate operational evidence before any recovery gate can open.


## 2027-01-01 — Guardian registry-anchor protocol adapter

- [x] Add a narrow adapter from the historical byte-oriented CAS backend to the current `GuardianMonotonicAnchor` protocol.
- [x] Define a fixed-width, versioned binary checkpoint record with a signed-64-bit-bounded counter and 32-byte digest.
- [x] Require exact one-step counter advancement and exact-byte CAS; stale/concurrent writes do not overwrite the current anchor.
- [x] Add failure-path tests for corrupt/unknown records, stale counters, counter skips/rewinds, backend errors, malformed results and concurrent CAS conflict.
- [x] Document that this is a protocol adapter only, not a Windows registry backend or production anti-rollback implementation.
- [ ] Port the HKLM backend separately, with verified exact ACE masks, a defined least-privilege mutex SDDL, retained/retryable native handles, durable flush/readback and Windows-specific tests.
- [ ] Keep the adapter unwired until independent review, actual backend durability/ACL evidence, key custody and rollback acceptance are complete.

- Hosted safety-core workflow [53133365193](https://github.com/thupra0/JARVIS/actions/runs/53133365193) passed 13/13 Windows jobs (Python 3.11–3.14, three repetitions each); inspected Python 3.12 run 1/3 passed 1,004 full-suite tests.
- Full-history secret scan [53133365164](https://github.com/thupra0/JARVIS/actions/runs/53133365164) passed. Three later commits changed only `NEXT_ACTIONS.md`, `PROJECT_STATUS.md` and `SESSION_LOG.md`; a direct compare confirms no code or test files changed after the verified code/test snapshot. No rerun was triggered for those documentation-only commits.

## 2027-01-01 — Native registry anchor backend successor slice

- [x] Port the historical HKLM byte-CAS store onto the current feature branch without merging the historical 493-commit stack.
- [x] Fix the historical undefined `MUTEX_ALL_ACCESS` reference and ensure both service and maintenance mutex ACEs use only `MUTEX_ACCESS_REQUIRED`.
- [x] Retain existing safeguards: open-only (no key creation/ACL mutation), exact descriptor policy via injected inspector, bounded mutex wait, REG_BINARY validation, flush/readback, fail-closed poisoning and retryable handle cleanup.
- [x] Add synthetic Windows-registry API tests and typed `GuardianMonotonicAnchor` integration coverage.
- [ ] Implement and independently test a native registry/mutex security-descriptor inspector; no such complete inspector is currently wired in `work`.
- [ ] Implement separately reviewed installer/maintenance provisioning for HKLM owner/DACL and random mutex value; do not provision from Guardian runtime.
- [ ] Verify native Windows 11 ACL, service identity, mutex, flush and crash behaviour after the required machine-test approvals.
- [ ] Keep backend unwired and protected actions disabled until independent review, TPM/key-custody, rollback and deployment gates pass.

- [x] Keep native `ctypes` calls inside the designated `guardian/windows_identity.py` OS adapter; policy/store module imports no ctypes.
- [x] Add `WindowsSecurityDescriptorInspector` for self-relative descriptor parsing, strict DACL/owner checks, allow-ACE mask extraction, duplicate-principal rejection and deny/inherited/unsupported ACE rejection.
- [x] Make the native inspector the default on Windows while preserving injected fakes for synthetic backend tests.
- [x] Add two Windows-only tests that construct synthetic protected descriptors and verify exact ACE extraction and deny-ACE rejection.
- [x] Final hosted safety-core run [53136376451](https://github.com/thupra0/JARVIS/actions/runs/53136376451) passed 13/13 jobs; inspected Python 3.13 run 1/3 passed 1,030 full-suite tests, including both native descriptor-inspector tests and registry backend tests. Full-history secret scan [53136376493](https://github.com/thupra0/JARVIS/actions/runs/53136376493) passed on the same head.

- [x] Replace full-access CreateMutexW plus secondary OpenMutexW downgrade with CreateMutexExW requesting only `MUTEX_ACCESS_REQUIRED` at creation/open time; native hosted-Windows mutex creation/DACL/wait/release test passed.

- [x] Prove the native mutex handle lacks WRITE_DAC by attempting SetKernelObjectSecurity on the disposable Local test mutex and requiring ERROR_ACCESS_DENIED; hosted Windows test passed.
- [x] Latest code/test head `06b0285645cee52e5a7120aba050284edb02589cd2ef94ca20d1ed6e1d4c954c`: safety-core CI [53138597337](https://github.com/thupra0/JARVIS/actions/runs/53138597337) passed 13/13; inspected Python 3.13 run 1/3 passed 1,031 full-suite tests; secret scan [53138597340](https://github.com/thupra0/JARVIS/actions/runs/53138597340) passed.


## 2027-01-02 — PR #33 default registry-inspector integration correction

- Supplemental static review of exact PR #33 head `764aa7e350ff6e04e0d049d491286e455b64fe29cc198316c03e619cad51f9f7` found that the native security-descriptor inspector returned four fields while the registry store unpacked five. This made the default native registry backend reject valid descriptors. The finding was posted to PR #33; GitHub does not permit the connected repository identity to submit REQUEST_CHANGES on its own PR, so it was recorded as a COMMENT review with an inline finding.
- Corrected `guardian/windows_registry_anchor.py` to consume the inspector's documented four-field result and continue enforcing exact owner, DACL protection, ACE count, principal/mask pairs. Updated the fake inspector fixture to the same contract.
- Added Windows-only `test_default_native_inspector_composes_with_registry_store`, which constructs the store with its default native inspector, synthetic valid registry/mutex descriptors and a fake registry API. It asserts construction and read succeed without touching the real registry.
- Commits: source `0ab46703927630de53c1411d6b95c523266f4fae68b8125ae210733f83704764`; regression test `d9a9c13d1bf5e593b255b062ba7b915e2f718ed7aae539dc45300f4db7957798`.
- The first full-history Gitleaks run found a false positive on historical test line `tests/test_guardian_authenticated_sqlite.py:228` (`key_provider=self.key_provider`), not a credential. The exact fingerprint already allowlisted on PR #35 was added to this branch's `.gitleaksignore`; no broad rule was added. Commit `c24cbbeb3e75a8fd1922ee98dfe2a7e0270e5b80b97a3e5b33dc272c98af74b5`.
- Gitleaks on the updated head passed: run [53194782172](https://github.com/thupra0/JARVIS/actions/runs/53194782172). Safety-core run [53194782115](https://github.com/thupra0/JARVIS/actions/runs/53194782115) was still in progress at this log update. No local tests were run.
- Created issue [#36](https://github.com/thupra0/JARVIS/issues/36) to design authenticated bounded archival/compaction for PR #35's 8,192-event reader / 4,096-unresolved-action limits. No history truncation or cap increase is proposed.
- No registry provisioning, DACL mutation, service installation, elevation, TPM operation, protected action, or main/work modification occurred. PR #33 remains draft. Independent human review and owner Windows 11 acceptance remain open.


## 2027-01-02 — Final PR review and registry-anchor verification checkpoint

- PR #33 final docs-updated head 606afc55d258a0889a0f2c8bd3b5419938fea7e1b61f2f0c725469c1b0a11bdb: safety-core [53195143741](https://github.com/thupra0/JARVIS/actions/runs/53195143741) passed **13/13 jobs**; full-history Gitleaks [53195143706](https://github.com/thupra0/JARVIS/actions/runs/53195143706) passed. On unchanged source/test head c24cbbeb3e75a8fd1922ee98dfe2a7e0270e5b80b97a3e5b33dc272c98af74b5, the inspected hosted Windows Python 3.13 run 1/3 passed **1,032 full-suite tests**, including test_default_native_inspector_composes_with_registry_store; safety-core [53194782115](https://github.com/thupra0/JARVIS/actions/runs/53194782115) passed 13/13 and Gitleaks [53194782172](https://github.com/thupra0/JARVIS/actions/runs/53194782172) passed. Docs-only commits after that source/test snapshot did not change code/tests.
- Supplemental PR reviews posted: PR #29 review 6585883454 (Session 0 guard; no source bypass found in bounded diff; nonzero session is not proof of active desktop; branch 5 commits behind); PR #32 review 6585893220 (no blocking defect found in bounded full-identity lifecycle paths; overlaps PR #35); PR #34 review 6585888351 (duplicate challenge_digest annotation identified; in-memory-only scope); PR #33 review 6585851507 (four/five-field inspector mismatch, corrected on branch). These are AI-assisted comments, not independent human security approvals.
- PR #35 review 6585809379 remains COMMENT only. Its exact head hosted safety-core [53173803181](https://github.com/thupra0/JARVIS/actions/runs/53173803181) passed 13/13; full-history scan [53173803231](https://github.com/thupra0/JARVIS/actions/runs/53173803231) passed. Issue [#36](https://github.com/thupra0/JARVIS/issues/36) tracks authenticated bounded archival/compaction for its 8,192-event and 4,096-unresolved-action bounds.
- No local tests were run. No PR was merged or closed. work remains 090c82f0b9b35979d2ff584ef4bf5313989d3711bb7dd41964249853951cc06a; protected main remains ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.
