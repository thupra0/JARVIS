## Latest review pointer — 2027-01-01

The latest bounded Guardian adversarial review is [docs/GUARDIAN_INDEPENDENT_RED_TEAM_AUDIT_2027-01-01.md](docs/GUARDIAN_INDEPENDENT_RED_TEAM_AUDIT_2027-01-01.md). It reviewed the current `work` code/test snapshot `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779` and recorded critical production integration/acceptance gaps. It is not an external human audit or owner-machine acceptance. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.

The Session 0 AppContainer launch guard review and hosted validation are recorded in [docs/GUARDIAN_SESSION0_LAUNCH_GUARD_2027-01-01.md](docs/GUARDIAN_SESSION0_LAUNCH_GUARD_2027-01-01.md). It is a fail-closed source change, not proof of a Session 0-to-interactive broker or owner Windows 11 acceptance.

The focused durable action-reconciliation review is [docs/GUARDIAN_ACTION_RECONCILIATION_REVIEW_2027-01-01.md](docs/GUARDIAN_ACTION_RECONCILIATION_REVIEW_2027-01-01.md). The reference-policy unknown-outcome correction and its tests are recorded in `PROJECT_STATUS.md` and `SESSION_LOG.md`; hosted verification is tracked in `NEXT_ACTIONS.md`.

---

# JARVIS — Initial Internal Red-Team Review

## Review scope

- Repository: `thupra0/JARVIS`
- Branch: `chatgpt-work`
- Commit reviewed: `201e95c4b66fc65b393a8a2abff5a25fee1b182144ca11ef4993446fde1566ae`
- Files inspected: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `TASK_BOARD.md`, `guardian/state.py`, `guardian/transitions.py`, `tests/test_guardian_transitions.py`, `.gitignore`, `README.md`.
- Review type: internal design/code review by the coordinating assistant. This is **not** an independent external security audit, penetration test, Windows integration test, or operational-readiness approval.
- Test evidence: the owner ran `python -m unittest discover -s tests -v` on the Windows development laptop after pulling this commit; the supplied output reports 13 tests passing. The reviewer did not execute those tests locally.

## Executive verdict

**The pure policy and in-process controller core are implemented and hosted-tested. JARVIS is still not safe or ready for operational desktop automation.**

The four-state model, guard separation, strict Boolean validation, immutable transition mapping and tests provide a useful policy foundation. They do not create an authenticated Guardian, isolate it from other processes, persist state, supervise processes or authorize Executor actions.

No production controller should be built by treating the current Boolean arguments as trusted evidence.

## Positive findings

1. The state enum uses explicit string values rather than order-dependent auto-values.
2. The transition table is a read-only mapping whose values are frozensets.
3. DISENGAGING cannot transition back to RUNNING or FROZEN; DISENGAGED is terminal.
4. FROZEN-to-RUNNING, transitions into DISENGAGING and DISENGAGING-to-DISENGAGED each require their own guard.
5. Guard values require exact `bool` types, so integers and truthy objects are rejected.
6. The test suite checks the default transition matrix, invalid input types, guard isolation, illegal transitions even when all guards are true, and structural immutability.

## Findings and implementation gates

### RT-01 — Caller-supplied guards are not authentication or verification

**Severity: Critical before operational use; currently an acknowledged limitation.**

Any caller able to invoke `is_transition_allowed` can pass `True` for the relevant guard. The function cannot establish that a human authenticated, that a Guardian-owned confirmation occurred, or that processes actually terminated. The docstring correctly says so.

**Required gate:** A single GuardianController must be the only production authority that calls this predicate, and it must independently establish each condition. Core, Executor and AI-provider code must not be able to assert these facts on Guardian's behalf. Add negative integration tests proving those boundaries.

### RT-02 — No runtime state owner or concurrency control exists

**Severity: Critical before operational use; currently an acknowledged omission.**

The repository contains a pure predicate, not a state-owning controller. There is no serialized state mutation, lock, event loop or transaction boundary. Concurrent requests, duplicated requests and shutdown/resume races are therefore not addressed by the current code.

**Required gate:** Design and test a controller that serializes state changes and makes emergency transitions monotonic. Do not implement until the owner-approved confirmation, authentication and startup decisions are sufficiently specified.

### RT-03 — Python module immutability is not a process security boundary

**Severity: High before operational use; narrow hardening limitation.**

`MappingProxyType` prevents mutation through the mapping object, and the test verifies that property. It does not prevent code with access to the Python module from rebinding the module-level `ALLOWED_TRANSITIONS` name or modifying the interpreter/process. This is not a defect that a more elaborate in-process container can solve as a security boundary.

**Required gate:** Treat the transition module as trusted code, keep it inside Guardian, and enforce authority at the process/IPC boundary. Do not describe the mapping proxy as tamper-proof Guardian isolation.

### RT-04 — No authenticated Guardian-to-Executor authorization path exists

**Severity: Critical before protected computer actions.**

Architecture documents require fresh direct authorization from Guardian before each protected Executor action, but no IPC, message authentication, freshness/epoch handling, request limits or disconnect behavior is implemented.

**Required gate:** Specify and test authenticated local IPC, request validation, freshness/replay resistance, bounded queues and fail-closed behavior on timeout, disconnect, malformed data and stale authorization. Core-supplied approval must never substitute.

### RT-05 — Shutdown completion cannot yet be verified

**Severity: Critical before claiming DISENGAGED.**

There is no worker registry, child-process containment, Windows Job Object implementation, resource-release accounting or shutdown supervisor. The predicate's `shutdown_verified=True` is only a caller assertion.

**Required gate:** Run Windows-specific process-supervision spikes, including parent exits with descendants, hung workers, child breakaway behavior and failed termination. Remain DISENGAGING whenever required termination or cleanup cannot be verified.

### RT-06 — Crash-safe state persistence and interrupted-startup handling are absent

**Severity: Critical before operational use.**

No persistence implementation exists. The documents correctly require fail-closed behavior for missing, corrupt or ambiguous state and interrupted DISENGAGING, but the exact storage protocol and human-led startup procedure remain unresolved.

**Required gate:** Owner-approved startup/recovery design, atomic persistence strategy, corruption tests and crash-injection tests before normal automation can start.

### RT-07 — Authentication and confirmation flows remain intentionally unspecified

**Severity: High; owner decision required.**

The exact Guardian-owned DISENGAGE confirmation UX, pre-confirmation timeout/cancellation behavior, FREEZE resume authentication, lockout policy and interrupted-shutdown procedure are still open. Implementing these by assumption would silently make owner-level security decisions.

**Required gate:** Obtain the owner's decisions before implementing these paths. Do not infer PIN, passphrase, voice authentication, timeout or recovery semantics.

## Additional test opportunities

These are future tests, not claims that the current pure predicate fails:

- Exercise every transition/guard combination in a table-driven test.
- Assert that unexpected keyword arguments fail clearly.
- Add controller-level concurrency and duplicate-request tests once a controller exists.
- Add IPC replay, stale authorization, malformed payload and request-flood tests once IPC exists.
- Add persistence corruption, torn-write and crash-restart tests once persistence exists.
- Add Windows child-process and hung-worker integration tests once process supervision exists.

## Merge recommendation

**Do not merge this branch into `main` yet.** The branch is a development line with substantial divergence from `main`; it must be reconciled and reviewed as a whole before any merge proposal. The current state-model tests passing is not a substitute for the operational security gates above.

This report records an initial internal review only. A separately selected independent reviewer has not been appointed.

## Post-review update — subsequent branch changes

The review scope above remains the code snapshot at commit `201e95c`; it is not a re-review of later commits. After that snapshot, the following documentation/test-only changes were made on `chatgpt-work`:

- Added an exhaustive regression test covering every current-state/next-state pair and all eight combinations of the three Boolean guards.
- Added a regression test confirming the removed `recovery_authorized` keyword is rejected.
- Corrected the task-board wording so the initial review is described as internal, not independent.

**Verification status (updated 2026-12-08):** The owner fast-forwarded the local Windows checkout from `d43ecce` to `3dc09de` and supplied output from `python -m unittest discover -s tests -v`: all 15 tests passed (`Ran 15 tests ... OK`). This includes the exhaustive guard-combination test and the removed-argument regression test. This is owner-provided test evidence, not an independently reproduced run. The transition implementation itself was not changed by these additions, and the operational-readiness verdict above is unchanged.

## Process-supervision research update — 2026-12-08

A design-only research spike was added at `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`. It is based primarily on Microsoft Learn API documentation and separately labels a recent Microsoft Q&A clarification as non-normative.

The research supports Job Objects as a candidate mechanism for ordinary JARVIS-owned process trees. It also identifies important limits: WMI-created processes do not automatically join the parent job; breakaway settings can allow descendants to escape; assignment/nesting can fail; `KILL_ON_JOB_CLOSE` depends on last-handle ownership; and completion-port messages are not universally guaranteed.

A Microsoft External Staff moderator's 2026-11-19 Q&A response says public documentation does not define the outcome when the creator is terminated inside `CreateProcessW` or the ordering of that in-flight operation against concurrent job teardown. This is an undocumented guarantee gap, not evidence that Windows has a vulnerability and not proof that an uncontained child will occur.

**Status:** research/documentation only. No Job Object implementation, Windows integration test, or operational security guarantee is claimed. The owner-selected graceful-shutdown timeout/escalation policy and interrupted-startup procedure remain unresolved. The initial review verdict that JARVIS is not ready for operational desktop automation remains unchanged.


## Focused re-review — current Guardian policy snapshot

- Review snapshot: `chatgpt-work` after commit `34a8d357997908653db070f0194962d698cfbb1e78624702537e9da641ed9434`.
- Files re-inspected: `guardian/state.py`, `guardian/transitions.py`, `tests/test_guardian_transitions.py`, and the current architecture/decision/task/research documents.
- Scope: static policy and test review only. No authenticated controller, IPC, persistence, or Windows process-supervision implementation exists in this snapshot.
- Result: no new transition-policy bypass was identified in the reviewed implementation. The four-state transition rules remain consistent with the owner-approved invariants.
- Additional regression coverage added in commit `34a8d357`: (1) the transition table must cover exactly the Guardian states and contain only immutable sets of Guardian states; (2) malformed guard values must still raise `TypeError` even when the requested state edge is otherwise disallowed.
- Verification status: the 17-test suite passed on hosted Windows Server 2025 in runs 48040597030, 48041670986 and 48116070541 (Python 3.11, 3.12 and 3.13). These are hosted CI results; a fresh run on the owner's Windows 11 laptop remains separate and has not been claimed.

The existing operational-readiness verdict is unchanged: JARVIS is not ready for operational desktop automation. The review remains internal and is not an independent audit or Windows integration test.


## Claude Job Object harness-plan review — 2026-12-08

- Reviewed file: `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` on `claude-work`, commit `1dbdb2c9c7a8e69fb46ba38ff7c5b54517dfbc69536bdc4af5685c3ffd73abca` (blob `8fdbaa10726f929098966393a73d444f662c8d7fdeabb484918c74fac44c48c5`). This is a read-only review; no Claude branch changes were made.
- Overall assessment: strong, unusually careful planning document. It distinguishes documented behaviour, assumptions and Windows-only verification; keeps the harness outside production and unittest discovery; uses harmless bounded workers; records important caveats about breakaway, assignment failure, kill-on-close verification and creator interruption. It is not implementation or evidence of Windows behaviour.
- Hosted CI independently executed the expanded 17-test Guardian suite on Windows Server 2025 for Python 3.11, 3.12 and 3.13. This verifies the pure policy tests only, not a running GuardianController or the owner's Windows 11 environment.

### Findings to resolve before implementation

1. **Termination verifier pseudocode omits its stated dead-parent/journal sweep.** Section 9.2 requires a sweep but `verify_stopped()` only checks job count, PID list and tracked handles. Add the sweep result to the actual predicate, and make the kill-on-close path perform an equivalent post-close identity check.
2. **Cleanup identity check must be race-safe.** Section 10.3 lists PID, creation time and image path, but must explicitly require opening the candidate once, validating creation time and image path through that same process handle, and calling `TerminateProcess` through that same still-open handle. Never validate by PID and then reopen/terminate by PID; that creates a PID-reuse/TOCTOU risk. If any identity query is unavailable or ambiguous, refuse termination.
3. **Suspended-thread probe changes the state it measures.** Section 7.2 proposes calling `SuspendThread` to inspect the previous suspend count. That call increments the count. Either remove this probe and rely on the launcher's recorded control flow plus process/thread-handle state, or explicitly guarantee exactly one compensating `ResumeThread` on every live-process path and test that cleanup. Do not accidentally leave the dummy suspended an extra time.
4. **Cleanup tool is destructive even though it targets dummies.** Require dry-run output to show full identity and reason for each candidate; require explicit per-run confirmation (not merely a generic `--yes` with no displayed identities); keep termination restricted to a handle opened and validated as in finding 2. Manual Task Manager recovery should remain a last resort.
5. **T05-5 and some API assumptions need sharper outcomes.** Keep the result `INCONCLUSIVE` rather than asserting no child exists if the documented API contract / observation cannot establish it. Confirm `PROC_THREAD_ATTRIBUTE_JOB_LIST` constant, access rights, structure layout and supported OS directly against SDK headers and current Microsoft documentation before implementation.

### Disposition

- Do not implement the harness yet. First revise the plan for findings 1–4, then perform a source/API verification pass for finding 5.
- Stage 0–1 can be considered for owner approval only after the revised plan is reviewed. Stages that create jobs, assign processes, inject failures, or terminate processes require a separate explicit owner go-ahead and a clearly bounded Windows run.
- No shutdown timeout, escalation, persistence, authentication, interrupted-startup or Guardian architecture decision is made by this review.
- This remains an internal design review, not an independent audit, not a Windows test, and not operational-readiness approval.


## Independent Gemini red-team review — Windows Job Object plan — 2026-12-08

### Review provenance and limits

- Review target: the owner-supplied Windows Job Object test-harness plan revision f78b2e8 on claude-work.
- Gemini's verdict: **APPROVE WITH CONDITIONS**.
- Gemini did not execute harness code, modify repository files, or run Windows experiments. This is an independent document review supplied by the owner, not a formal security audit, API certification, or evidence of runtime behaviour.
- The reviewed bundle contained duplicate plan/task-board exports. The authoritative source selection for this update is the plan on claude-work and this security review/task board on chatgpt-work; duplicate exported copies are not separate evidence.

### Findings accepted and disposition

1. **Termination verification can miss descendants.** Toolhelp snapshots are point-in-time observations. A dead-parent sweep can miss a just-created child, descendants of a still-live parent, or candidates whose ancestry cannot be established. Two stable samples do not prove the launch gate is closed/drained or that no future child can appear.
   - **Disposition:** plan revised. Snapshot/sweep is explicitly a discovery aid, not exhaustive proof. Missing creation/parent-lifetime evidence or incomplete enumeration yields INCONCLUSIVE. Confirmed survivors yield FAIL. Two samples are described only as a stability check.
   - **Residual:** a harness implementation still needs a defensible, bounded process-creation accounting strategy. If it cannot establish descendant completeness, it must not claim PASS.

2. **Cleanup identity and journal trust.** Journal fields are untrusted and may be stale, malformed, incomplete or conflicting. PID/path normalization can be ambiguous. A PID-only relookup after validation creates a PID-reuse/TOCTOU risk.
   - **Disposition:** plan revised to require a strict versioned journal schema, retained parent handles, same-handle identity verification and termination, explicit refusal on ambiguous path/parent/identity data, and per-candidate interactive confirmation. No global --yes or non-interactive destructive cleanup.
   - **Residual:** the exact Windows path canonicalization strategy and implementation tests remain unimplemented. Per-candidate confirmation is an operator-safety control, not a kernel security boundary against hostile same-user processes.

3. **JOB_LIST and creator-death uncertainties.** Microsoft Learn does not state a minimum JOB_LIST handle access mask or fully define multi-job rollback. Creator death inside CreateProcessW remains undocumented in the cited public contract.
   - **Disposition:** plan preserves these as unknowns. T05-5 is exploratory/record-only and ambiguous outcomes are INCONCLUSIVE. T07-3 is record-only and no longer relies on a named job object; if safe unnamed-handle transfer cannot be implemented, skip it.
   - **Residual:** local SDK header validation (T00-3), actual Windows tests, and any future API-contract research remain outstanding. No undocumented access mask or atomicity guarantee is assumed.

4. **Creation-to-assignment window.** With suspended creation, a process can exist before it is assigned. Creator death in that gap can leave an uncontained suspended process.
   - **Disposition:** plan keeps the child suspended until membership is verified, retains original handles, and requires cleanup/reaping. The spike document now clarifies that assignment failure may itself terminate a child for documented limit conditions; the harness must check the original handle rather than assume the child remains live.

5. **Additional context and test coverage.**
   - **Disposition:** added T00-4 (ambient parent-job detection), T04-6 (assignment versus job termination), T05-8 (stale/mismatched cleanup identity refusal), and T07-5 (runner killed during cleanup). Ordinary tests now use a sufficiently high process cap; the tight cap is isolated to T05-4.
   - T07-1 is record-only, not a PASS/FAIL termination-proof gate. A confirmed survivor/escape is a security-relevant anomaly that blocks a containment claim; incomplete process accounting is INCONCLUSIVE.
   - T07-3 remains empirical record-only; a clean sample cannot establish a guarantee.

### Revised documents

- claude-work: docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md — Gemini conditions incorporated through a sequence of follow-up commits after the reviewed revision.
- chatgpt-work: docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md — assignment-failure and process-snapshot limitations clarified.
- chatgpt-work: SECURITY_REVIEW.md — this review record.
- chatgpt-work: TASK_BOARD.md — task status and remaining gates updated separately.

### Current verdict

**Planning document improved; implementation remains BLOCKED.** No harness code has been written or executed, no Windows Job Object integration tests have run, and no Guardian process-supervision guarantee is established. Before implementation, the revised plan still needs a fresh read-through/red-team pass, the owner must resolve the harness-specific choices, and the actual Windows environment must complete Stage 0 before any process-creation/termination stage is considered. Stages that create jobs, assign or terminate processes, inject failures, or kill a runner require explicit owner approval and bounded test instructions.

This review does not change the broader operational-readiness verdict: JARVIS is not ready for operational desktop automation. The 17-test Guardian transition suite is pure policy testing and does not validate Windows process containment.


### ChatGPT follow-up static red-team pass — revised plan

- Final plan snapshot after the second static red-team pass: claude-work commit 561a4fe1432e71020d2d91ecf3e82edf344bb18e31979e69bd6029ee9e7e4463.
- This was a static document review only. No code was executed, no Windows process was created or terminated, and no SDK header on the owner's laptop was inspected.
- Additional issues caught and corrected during this pass:
  - Removed a contradictory precondition that required a global --yes flag while the cleanup section prohibited it.
  - Stage 1 is now dry-run/identity-refusal only; it must not terminate a process. The Task Manager process-kill fallback was removed; ambiguous cleanup means stop rather than kill by PID/name/command line.
  - T07-1 is explicitly record-only, not a PASS/FAIL termination-proof gate. A clean finite storm trial cannot prove complete discovery or establish a shutdown guarantee.
  - The generic stopped predicate now requires creation-coverage evidence computed from controller-owned gate/registry/held-handle state. It may not trust a journal field, worker marker, or snapshot to assert coverage.
  - T00-4 was moved to Stage 2 because it needs a controlled wrapper job; Stage 0 remains no harness job/no dummy.
  - T07-3 no longer uses a named job; it must be skipped if safe unnamed-handle transfer cannot be implemented.
- Remaining static-design limitations: the exact canonical path comparison policy is not yet implemented; the controller-owned creation-coverage protocol is conceptual and needs a concrete implementation/test; parent lifetime cannot be reconstructed safely after arbitrary crashes unless an external driver retained the required process handle/evidence; if that evidence is missing, cleanup must refuse and remain INCONCLUSIVE.

**Disposition:** The revised plan is more conservative and internally clearer, but it is still a plan. Implementation remains blocked pending owner review and owner decisions. No process-containment PASS or Guardian DISENGAGED guarantee can be claimed from this document.


### Second static red-team pass — evidence-query and crash-observer gaps

- Additional reviewed snapshot: `claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` at `4bb84ff4de109aa1f2fa91d14a7567d2adf349117082c8e0bb6e6080b9c46d7d`.
- Static review found that the illustrative `verify_stopped` pseudocode treated an unqueryable Job Object as `active_count=None` and an empty PID list, then allowed those values through the clean predicate. That could turn unavailable evidence into an apparent zero.
  - **Fixed:** PASS now requires the job to remain queryable for that predicate, `ActiveProcesses == 0`, and an explicitly empty PID list. If the job is unqueryable before the required verification sample, the result cannot converge to PASS; it remains INCONCLUSIVE unless another authoritative observation confirms a survivor.
  - Kill-on-close remains a separate case: after the last job handle is closed, the job cannot be queried, so verification uses retained process handles and the documented post-close observer path rather than this predicate.
- Static review also found that T07-5 said the external driver retained worker handles without specifying how the driver obtained them.
  - **Fixed:** the plan now requires explicit duplication of worker/canary process handles into the driver over a narrow IPC channel, while never transferring the job handle. If handle transfer and identity reconciliation cannot be established, T07-5 is INCONCLUSIVE or SKIPPED.
- T06-2's failed-creation path was tightened: an empty process snapshot is not enough. The controlled worker must complete its single permitted creation attempt and exit normally with the expected completion result; interruption or ambiguous status is INCONCLUSIVE.
- T04-3 now treats unavailable accounting/PID-list queries as INCONCLUSIVE, not as zero.

**Residual review note:** The handle-transfer protocol for T07-5 is still a design sketch; it requires implementation review of DuplicateHandle rights, IPC framing, handle lifetime and cleanup ordering before that optional test is approved. The `creation_coverage_complete` interface remains conceptual and must be implemented so that it cannot be asserted by workers or untrusted journal content.

### New production design artifact

- Added `chatgpt-work:docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` as a design draft. It separates authorization, containment, termination and verification; lists ten invariants; records the suspended-create/assign creator-death gap as a production blocker; and defines minimum acceptance evidence.
- The contract is not owner-approved, not independently reviewed and not implemented. It does not resolve the owner-open timeout, escalation, persistence, confirmation or recovery decisions.

- A further consistency check found that the plan's default `bInheritHandles = FALSE` rule still named only T04-5 as an exception even though T07-3/T07-5 now need explicit handle transfer. **Fixed:** the rule now lists only T04-5, T07-3 and T07-5, each requiring `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and exact allow-listed inheritable handles; T07-5 explicitly excludes the Job Object handle.
- T07-3 now specifies transfer of the original child process handle to the driver after `CreateProcessW` returns. If the creator is killed before transfer and the child cannot otherwise be identified and opened once with validated identity, that trial is INCONCLUSIVE.

- Microsoft Learn's DuplicateHandle and process-access documentation was checked for the new driver/runner handle-transfer sketch: PROCESS_DUP_HANDLE is required on the process handle used as the duplication source/target, while the driver-local observation handles request only SYNCHRONIZE and PROCESS_QUERY_LIMITED_INFORMATION. The process-creation guidance confirms selected handle inheritance should use PROC_THREAD_ATTRIBUTE_HANDLE_LIST rather than ambient inheritance. These rights are documented; the multi-process harness protocol still requires implementation testing.

- **Additional least-privilege correction:** the first handle-transfer sketch would have given the runner `PROCESS_DUP_HANDLE` access to the driver process. Microsoft's process-rights documentation warns that this right can be used to duplicate the target process's pseudo-handle and obtain broader access. The plan now reverses the operation: the driver uses its own retained runner process handle as the source in `DuplicateHandle`, and `GetCurrentProcess()` as the target, so the runner never receives a handle granting `PROCESS_DUP_HANDLE` access to the driver. Source handles remain open until the driver acknowledges duplication. This is a safer design sketch; it still requires implementation testing.

- The production contract now distinguishes two separate creator-death cases: process creation has returned but assignment has not happened, and creator termination while still inside `CreateProcessW`/JOB_LIST setup. The latter remains undocumented/record-only; finite race samples cannot close it.


### Owner-decision separation

- Added `OWNER_REVIEW.md` as a dedicated, non-binding decision brief. It separates harness folder/results/interpreter/Windows-scope choices, optional/race-test approvals, Guardian policy decisions, and technical blockers that are not preferences.
- `TASK_BOARD.md` now links to that brief rather than duplicating the full decision list. No decision was made on the owner's behalf; no harness stage or process experiment was authorized by this documentation work.

- Updated `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md` to link the production acceptance contract and distinguish the two creator-death windows. This is a cross-document consistency change only; no API guarantee or implementation status was upgraded.

## Post-approval static consistency review — harness plan — 2026-12-08

- Reviewed the current `claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` content snapshot (blob `5ff126e4b939170fc47ef4baacc907a775125276b1fc9105cb83bf3026dcd1a3`).
- Scope: documentation-only consistency review after the owner approved the four harness setup defaults. No code was run, no Windows machine or SDK header was inspected, and no process was created, assigned, or terminated.

### Owner approvals now recorded

The owner approved:
1. Harness folder: `spikes/windows_job_object/`.
2. Raw run results outside Git under `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\`; only a reviewed summary may be committed.
3. Base Python as the default dummy-worker interpreter, retaining the venv comparison.
4. Windows 11 as the initial target; no broader support claim without testing each claimed version.

These approvals are recorded in `DECISIONS.md`, `OWNER_REVIEW.md` and `TASK_BOARD.md` on `chatgpt-work`. They do not approve optional/race tests, Stage 0, harness implementation, or any process experiment. The owner has not appointed an ongoing independent reviewer.

### Findings requiring reconciliation in the Claude plan

1. **Stale owner-approval gate and decision table.** Section 12 §575 still says the owner must first approve folder, results location, interpreter and Windows version scope. Section 15 O1–O3 and O6 still present those same choices as unresolved. Those statements are now stale relative to the owner-approved decisions recorded on `chatgpt-work`. The plan should mark O1–O3 and O6 resolved and retain the per-stage execution gates. This review does not modify the `claude-work` branch.
2. **Duplicate T07-5 test ID with conflicting definitions.** Section 11 contains two separate T07-5 rows: one describes a runner killed during cleanup with an external driver retaining duplicated worker handles; the other describes a launcher/controller subprocess killed during its own cleanup `finally` path. Section 13.2 and Stage 7 refer to T07-5 without resolving which definition is canonical. This makes test selection, approval and result reporting ambiguous. Assign distinct IDs or consolidate the intended scenario, then update all cross-references and stage lists.
3. **Stage 0 remains unapproved.** The owner approved the setup defaults only. The plan correctly requires separate local-machine approval for Stage 0 and separate approval for all later process-related stages. Keep those gates intact.

### Disposition

- The four approved setup defaults are recorded on `chatgpt-work`.
- The Claude plan remains a planning document only. Its stale decision text and duplicate T07-5 identifier need reconciliation before implementation planning is considered internally consistent.
- No optional/race test, implementation stage, or Windows process experiment is approved by this review.
- Operational-readiness verdict is unchanged: JARVIS is not ready for operational desktop automation.

## ChatGPT static red-team review — Browser/ERP workflow contract — 2026-12-08

### Scope and provenance

- Reviewed `chatgpt-work:docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md` after its initial draft and follow-up hardening commit `265b68708cfe2f4154744456aa25d8519ef18f4fc0f1bee7ba15bb60a551a2cf`.
- Cross-checked `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `TASK_BOARD.md`, and `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`.
- Static document review only. No code, browser, ERP, credentials, school records, local machine or network workflow was accessed. No tests were run.

### Findings caught and disposition

1. **Generic browser automation can exceed the intended read-only scope.**
   - Risk: a broad CDP or UI automation interface could expose cookie APIs, arbitrary JavaScript, keyboard/mouse injection, clipboard access, browser profile files or process launch. A prompt telling the model not to use those powers is not an enforcement boundary.
   - Disposition: added a browser capability-minimization section requiring named, typed operations and explicitly excluding raw CDP, arbitrary JavaScript, unrestricted input injection, cookie/profile access, extension installation and shell/process launch from the initial adapter.

2. **GET navigation is not a reliable read-only guarantee.**
   - Risk: a server may implement state-changing actions through GET, or a normal-looking link may trigger logout, registration or another consequential action.
   - Disposition: added an explicit rule that GET is not presumed harmless; restrict automatic navigation to understood listing/document routes; do not activate ambiguous, registration, RSVP, payment, delete, withdraw or submit controls; use a synthetic side-effect-free site for the offline prototype.

3. **An authenticated browser executes the ERP origin's own scripts.**
   - Risk: even if JARVIS does not extract cookies, a compromised same-origin page script can act with the active session's browser privileges. A dedicated profile reduces unrelated exposure but does not neutralize a compromised ERP.
   - Disposition: documented this residual trust assumption and prohibited arbitrary script injection/evaluation. It remains a residual risk requiring Gemini challenge and technology-specific review.

4. **Exact-origin enforcement is a policy requirement, not yet an implementation.**
   - Risk: normalization, IDN/punycode, redirects, DNS resolution, alternate ports, private-network destinations, download hosts and same-origin server-side actions are difficult to validate correctly.
   - Disposition: kept as a hard acceptance gate; no implementation or allowlist is claimed. Gemini is specifically asked to attack these cases.

5. **Document extraction and privacy controls are not implemented.**
   - Risk: parser resource exhaustion, malicious files, sensitive school data leakage, temporary-file persistence and incorrect/conflicting event summaries.
   - Disposition: contract requires passive bounded extraction, synthetic hostile fixtures, minimum-necessary data, provenance and explicit retention policy. Exact limits and retention remain open; no parser is approved.

### Residual risks / implementation blockers

- Browser technology is not selected. Its actual permissions, debug-port exposure, profile isolation, extension model and download behaviour must be examined before code.
- Exact ERP origin and school-policy/terms permission are unknown and intentionally not requested here.
- Temporary-file retention/deletion policy remains an owner decision.
- No remote-AI data-flow approval exists; local/minimum-necessary processing is the default.
- A compromised ERP origin can misuse the authenticated session. The design cannot eliminate that risk through prompt instructions.
- URL validation, navigation allowlists, browser process containment and emergency cancellation must be implemented and tested, not inferred from this document.
- The real ERP pilot remains explicitly gated; no credentials or school data have been accessed.

### Current verdict

**Design improved; implementation not authorized or ready.** The document is a proposed contract, not an implemented security boundary. A synthetic offline prototype may be considered only after a browser technology review and the relevant Guardian/Executor prerequisites. Real ERP access requires explicit owner approval and school-policy review. The project owner explicitly requested a one-off Gemini red-team assignment; its scope is recorded in `docs/GEMINI_RED_TEAM_BRIEF_2026-12-08.md`. Gemini has not yet reviewed this snapshot.


## ChatGPT static code review — Guardian transition-policy boundary — 2026-12-08

### Scope

- Read `guardian/state.py`, `guardian/transitions.py` and `tests/test_guardian_transitions.py` on `chatgpt-work` at the current sprint snapshot.
- This was source inspection only. The tests were not executed in this environment. The 17-test Windows pass remains owner-reported evidence.

### Findings

1. **The transition predicate is policy logic, not an authorization boundary — correctly documented.**
   - The three keyword-only guards are caller-supplied Boolean assertions. A caller can pass `True`; exact Boolean type checking prevents accidental truthy coercion but does not authenticate a human or prove shutdown.
   - At the time of this original review, no controller existed. A later in-process GuardianController now calls the predicate after its injected Guardian-owned verifier ports return typed decisions. The production authentication/UI adapters remain unimplemented.
   - The controller core is tested, but the predicate and controller remain inside one Python process and do not establish the Windows process/IPC trust boundary.

2. **Python module globals are not tamper-resistant.**
   - `MappingProxyType` prevents mutation through the exposed mapping object, but a process with arbitrary Python execution can rebind the module's `ALLOWED_TRANSITIONS` name. The imported `GuardianState` module binding can also be altered by sufficiently privileged in-process code.
   - This is not a defect in the pure policy helper's stated scope; it confirms that the helper cannot defend itself against hostile code executing in the same interpreter.
   - The production boundary must come from process isolation, narrow IPC, Guardian ownership and OS-enforced permissions—not from Python-level immutability alone.

3. **The tests exhaust the declared policy matrix but do not test a live controller.**
   - The suite covers state-pair/guard combinations, invalid state/guard types, table immutability, explicit enum values and illegal transitions.
   - It does not cover concurrency, caller authentication, process identity, IPC replay, persistence, crash recovery, or Windows process containment. These are not current test failures; they are explicitly unimplemented scope.
   - No claim of Guardian operational readiness should be based on the original 17 pure-policy tests. The later 59-test controller suite is still fake-adapter unit evidence, not a production integration test.

### Disposition

**Pure transition-policy foundation remains acceptable within its narrow scope; production authorization and lifecycle enforcement remain unimplemented.** Do not expand the meaning of the test pass. The next implementation requires the unresolved owner decisions and a separately reviewed controller/process boundary.


## Repository configuration and privacy follow-up — 2026-12-08

A recursive current-tree inventory and GitHub repository metadata review found two repository-level risks:

1. **Branch protection is disabled on all four branches** (`main`, `chatgpt-work`, `claude-work`, `gemini-work`) in the metadata observed on 2026-12-08. This is a governance risk, not proof of compromise. No protection settings were changed because project governance reserves such settings changes for explicit owner approval. Recommended future configuration: protect `main` against direct pushes and force pushes, require a reviewed PR, and require the stable Guardian policy CI check once its initial runs pass.
2. **Public commit metadata exposes a personal author email.** Future local commits should use the correct GitHub noreply address after the owner checks account settings. Existing history should not be rewritten without a coordinated owner-approved migration because it changes commit IDs and affects collaborators' clones. No history rewrite was performed.

### Repository baseline remediation

- Added a Windows GitHub Actions workflow for the pure Guardian transition-policy tests on Python 3.11, 3.12 and 3.13.
- Added `docs/REQUIREMENTS_TRACEABILITY.md` to distinguish unit-tested policy from designed-only and unimplemented system requirements.
- Expanded README with the test command and current implementation/safety boundaries.
- Hosted Guardian policy workflow runs 48040597030, 48041670986 and 48116070541 succeeded. The network-dependent Gemini archive builder now runs in a separate workflow; see the supplemental audit and task-board evidence.
- Current tracked source tree contained no dependency manifest or packaging metadata. The existing test suite uses only the standard library, so no third-party dependency file was added.

The full supplemental evidence and limitations are in `docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md`. This was not a full secret scan of all historical Git objects. No branch settings, visibility settings, commit history, or other branches were changed.


## CI validation follow-up — 2026-12-08

The new Windows policy-test workflow initially failed before test execution because checkout could not fetch the event SHA; after that was corrected, unittest discovery failed because `tests/` was not importable as a package. Both failures were reproduced from hosted logs and fixed:

- Checkout now fetches branch refs with full history and uses immutable commit pins for checkout v7.0.1 and setup-python v7.1.0.
- Added `tests/__init__.py` so `unittest discover -s tests -t .` can import the start directory.
- Successful run: [48040597030](https://github.com/thupra0/JARVIS/actions/runs/48040597030).
- Python 3.11: 17 passed; Python 3.12: 17 passed; Python 3.13: 17 passed.
- Runner OS: Windows Server 2025. This does not establish behaviour on the owner's Windows 11 laptop.
- The suite still covers only the pure transition policy; it does not test controller authentication, IPC, persistence, concurrency, Windows Job Objects, descendant containment or browser/ERP actions.

A bounded regex scan of 24 current tracked text files found no matches for the selected common private-key/token/credential patterns. This is not a full secret scan and did not inspect binary objects or complete Git history.


## Guardian IPC and component-authority follow-up — 2026-12-08

- Added `docs/GUARDIAN_IPC_THREAT_MODEL.md` as a transport-neutral design draft. It defines the trust model, Guardian-only action authorization, one-use action-bound capabilities, freshness/replay requirements, state-epoch invalidation, FREEZE/DISENGAGE race handling, Windows endpoint/client identity requirements, bounded parsing, abuse cases and adversarial tests.
- No IPC transport or credential/token scheme was selected; no IPC server/client was implemented. A serialized in-process GuardianController core was added later; it has no production IPC or platform adapters.
- Clarified `ARCHITECTURE.md`: Executor alone performs user-requested computer actions; Guardian may only launch/supervise JARVIS components and registered workers through its controlled path. This resolves wording ambiguity without changing authority semantics.
- Same-user process isolation remains a documented limitation; no claim of resistance to local administrator/kernel compromise or arbitrary code already executing inside Guardian is made.
- The IPC document remains design-only pending technology-specific review and unresolved owner/technical decisions.


### CI workflow scope and efficiency
- Pinned actions are used; checkout fetches branch refs and the test command is verified on Windows Server 2025.
- Added path filters for Guardian code, tests and workflow changes. Documentation-only pushes no longer consume runner time or cancel a code-test run.
- Path-filtered Guardian workflow run 48041670986 succeeded, and the separated workflow is covered by the current task-board/session-log entries. The Guardian workflow no longer invokes the network-dependent archive builder.


### Path-filtered workflow verification
- Run [48041670986](https://github.com/thupra0/JARVIS/actions/runs/48041670986) validated the final workflow configuration at commit `ec4acd62e9ca1e3a23c7892a5274a3a96cf698b4fdb19142736f27fa8ce59543`.
- All Windows Server 2025 jobs succeeded; 17 tests passed on each of Python 3.11, 3.12 and 3.13.
- Path filters, immutable action pins and branch-ref checkout are now verified together.


### IPC protocol refinements and owner gates
- Required mutual endpoint identity: clients must verify the Guardian server, not merely trust an endpoint name.
- Required atomic consumption of one-use authorization before a protected side effect; duplicate request IDs cannot cause re-execution; uncertain outcomes after disconnect/crash remain unresolved and cannot be blindly retried.
- Added `OWNER_REVIEW.md` §F for same-user attacker scope, least-privilege Guardian model, transport/server identity, authorization capability/retry semantics and human authentication/confirmation UI.
- No transport or implementation has been selected. The threat model remains a design draft.


## Guardian controller core follow-up — 2026-12-08

The project now has an in-process controller core, but the original operational-readiness findings remain valid for production use.

### Implemented on chatgpt-work

- `guardian/controller.py`: serialized state owner, monotonic state epoch, stale authorization challenge checks, fail-closed startup handling, immediate/idempotent FREEZE, verifier-gated resume/DISENGAGE, bounded metadata-only request intake and strict shutdown finalization gate.
- `guardian/contracts.py`: typed repository/audit, human-verification, action-runtime registry, process identity and shutdown-evidence contracts.
- `guardian/unavailable.py`: safe disabled default assembly. With no approved adapters it stays FROZEN and cannot accept or execute protected work.
- `tests/test_guardian_controller.py` and `tests/test_guardian_unavailable.py`: lifecycle, race, evidence, persistence-failure, queue and disabled-assembly tests.
- `docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md`: implementation record and non-claims.
- `docs/REQUIREMENTS_TRACEABILITY.md`: implementation/evidence map.

Hosted Windows Server 2025 run 48132271749 passed 134 tests on each of Python 3.11, 3.12 and 3.13 (402 executions), including disabled-assembly, SQLite repository, controller integration and FREEZE notifier tests. Authentication, notification and process-evidence adapters remain fakes.

### Remaining operational blockers

- **Durable state and audit:** only the atomic repository interface exists. No concrete file format, atomic-write/integrity protection or first-install initialization is implemented.
- **Human authorization:** only a typed verifier interface exists. No trusted UI, Windows Hello/PIN flow, lockout or confirmation UX exists.
- **IPC and roles:** no transport, server/client, OS-backed Core/Executor role identity or mutual endpoint authentication exists.
- **Action authorization:** no canonicalizer, one-use capability ledger, replay store or Executor dispatch exists. The bounded queue is metadata-only and intentionally has no dequeue/execute method.
- **In-flight FREEZE handling:** the authorization gate closes immediately and queued work is cleared; operation-specific cancellation of already-started work remains an owner decision.
- **Component emergency notifications:** the controller now has typed FREEZE and graceful-DISENGAGE coordinator ports with retry gates. No authenticated cross-process receiver or real Core/Executor component coordinator exists.
- **Process supervision:** no Windows process launcher, Job Object supervisor, retained-handle registry or live shutdown-evidence provider exists. Every harness stage remains separately gated.
- **Startup after DISENGAGING/DISENGAGED:** interrupted DISENGAGING remains blocked. Manual new-runtime initialization/recovery is not implemented.

**Verdict:** the Guardian controller *core* has moved from design-only to implemented/unit-tested. The Guardian *system* remains not ready for operational desktop automation, process supervision or real ERP access.

## SQLite repository and graceful-stop coordinator follow-up — 2026-12-08

- Added a reference SQLite repository with transactional state-plus-audit writes, revision compare-and-swap, explicit FROZEN initialization and schema/corruption checks.
- Added a typed graceful-shutdown coordinator handoff. It must be nonblocking/idempotent and only requests cooperative component stop; acceptance is not process-termination evidence.
- Hosted run 48125217096 passed 81 tests per Python 3.11, 3.12 and 3.13 on Windows Server 2025 (243 executions), including SQLite and controller/repository integration.
- The repository candidate has no cryptographic data authenticity, anti-rollback or hardened Windows ACLs and is not selected in the default Guardian. The coordinator has no real IPC or component-process implementation.
- No Job Object experiments, local Windows 11 runtime validation or real ERP access were performed.

## FREEZE component-notification follow-up — 2026-12-08

- Added a typed `FreezeCoordinator` contract and a nonblocking/idempotent notification handoff tied to the runtime ID and state epoch.
- The controller closes its local action gate and clears its local queue before persistence or notification. A failed notification leaves the controller FROZEN and can be retried.
- The receiver contract tells Core/Executor to close their action-acceptance gates and discard their queued work while preserving conversation/microphone availability. It does not cancel, roll back or terminate in-flight operations.
- No authenticated IPC or real receiver is implemented. The default assembly has no functional FREEZE notification channel.
- Hosted run 48126744008 passed 92 tests per Python 3.11, 3.12 and 3.13 (276 executions). The tests use fake notification adapters.


## One-use action capability and in-flight registry follow-up — 2026-12-08

- Guardian now has a bounded in-flight action registry and a one-use, short-lived, epoch-bound capability ledger. Grants bind to an authenticated Executor connection assertion, exact request ID, operation, canonical action digest and expiry; consumption atomically reserves work with the controller state lock.
- The registry keeps accepted work visible to shutdown verification until the trusted adapter completes the exact reservation. DISENGAGED is blocked while a reservation remains.
- FREEZE/DISENGAGE epoch changes invalidate outstanding grants. Wrong-connection, replayed, modified, expired, stale-epoch and capacity-exhaustion requests are denied.
- The Executor identity value is not self-authenticating. No Windows IPC transport or OS-backed role identity has been selected/implemented, and the action digest is not yet produced by a real path/argument canonicalizer.
- Hosted run 48132271749 passed 134 tests per Python 3.11/3.12/3.13 (402 executions). This verifies Python logic using test adapters, not real OS isolation or side effects.


## Current implementation status reconciliation — 2026-12-09

The current source tree has advanced beyond the earlier snapshots described above. It now includes the in-process capability/in-flight lifecycle and a standalone Windows Job Object supervisor reference adapter with separate Windows harnesses. The latest status and evidence are summarized in `docs/GUARDIAN_READINESS_MATRIX.md`.

These additions do not change the security verdict. The supervisor is not integrated into GuardianController and does not establish complete descendant accounting or creator-death recovery. The capability ledger is in-memory and requires a trusted authenticated IPC boundary that is not implemented. SQLite remains a candidate without approved authenticated integrity/anti-rollback, ACL and key-custody controls. The default assembly remains disabled. No protected desktop action or real ERP workflow is authorized.

Hosted Windows CI runs 48135607442 and 48139619345 passed their three-version matrices. The standalone harness passes reported by the owner are separate owner-reported evidence. Neither category constitutes an independent security audit or production containment certification.


## Windows supervisor adapter static review — 2026-12-09

See `docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md`. Two concrete handle-ownership defects in the standalone adapter were fixed and covered by mocked Windows API tests. Hosted run 48341681856 passed all three Python matrix jobs with 147 tests per version. Residual blockers include unresolved launch cleanup, path/handle pinning, inherited environment, unbounded launch inputs/resources, creator-death and descendant-completeness guarantees. No production integration is permitted by this review.


Follow-up: the failed-launch cleanup gap WJA-03 was subsequently fixed by retaining unresolved process handles and retrying cleanup from `close()`. Hosted Windows run 48342178739 passed 148 tests on Python 3.11/3.12/3.13. WJA-04 through WJA-07 remain open; see the supplemental review.


## Core and Executor reference review — 2026-12-10

See `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`. The Core task-graph validator and empty-by-default Executor metadata registry are structural reference code only. Hosted Windows run 48526524651 passed 202 tests on Python 3.11, 3.12 and 3.13. The registry has no dispatcher or side effects. Non-read-only operation specs require human approval and cannot use automatic idempotent retry. Residual blockers include operation-specific target canonicalization, Guardian independent policy enforcement, authenticated IPC/role identity, production storage integrity, Windows process integration, cancellation semantics and independent review. The default Guardian assembly remains disabled.


## 2026-12-31 — Current repository/security-status reconciliation

The original review above is a historical internal review of an earlier `chatgpt-work` snapshot, not a current full-source or independent audit. For the current remote tree, see `docs/REPOSITORY_AUDIT_2026-12-31.md`, `docs/REQUIREMENTS_TRACEABILITY.md` and `docs/GUARDIAN_READINESS_MATRIX.md`.

- Current reviewed snapshot: `work` at `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`.
- Hosted safety-core run [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765) passed 12/12 Windows jobs with 940 full-suite tests per job; full-history secret scan [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722) passed.
- Targeted source inspection covered Guardian action reconciliation, authenticated SQLite, named-pipe service/control, Executor Guardian runtime/dispatcher, Core conversation and the fake SCM lifecycle model. This was not a complete line-by-line review of all 101 Python files.
- Current critical boundaries remain: production SCM/service identity and DACLs, protected key/anti-rollback providers, trusted human-control path, real Session 0-to-interactive-session acceptance, complete process containment, durable action reconciliation, independent human review and owner Windows 11 acceptance.
- Main is protected by an active ruleset but has zero required approving reviews and no required status checks; `work` is unprotected. Do not claim production release governance is complete.
- No production service, protected action, real desktop/ERP operation, local Windows 11 test, elevation or machine security setting was changed.

## 2026-12-31 — ChatGPT static review: Guardian storage, capabilities, controller and Windows supervisor

**Review type:** internal source-level review of the current `work` branch. This is not an independent external review, a live Windows runtime test, or a same-user attacker acceptance test.

**Files reviewed:** `guardian/sqlite_repository.py`, `guardian/authenticated_sqlite.py`, `guardian/sqlite_backup.py`, `guardian/capabilities.py`, `guardian/controller.py`, `guardian/action_reconciliation.py`, `guardian/windows_job.py`, `guardian/windows_identity.py`, and their focused tests.

### Findings and changes

1. **Executable SQLite schema objects could mutate trusted rows during Guardian writes.** A user-added trigger on `guardian_state` or `guardian_audit` could run during a repository commit. In the authenticated adapter, the subsequent HMAC calculation could authenticate the trigger-modified rows. Added a shared schema-object allowlist, rejecting triggers/views/virtual tables/unexpected objects and type/owner mismatches. Revalidation occurs on reads and under `BEGIN IMMEDIATE` before state/audit writes; the authenticated subclass revalidates under its own write lock. Backup and restore validation now use the same allowlist. Regression tests cover state mutation, audit-start deletion, and trigger-bearing backups/restores.
2. **Opening an unrelated SQLite database could change its journal mode before identity validation.** Moved the journal-mode change after database identity/schema checks and verify that SQLite actually returns DELETE mode. A WAL database containing an unrelated view is rejected without changing its WAL mode.
3. **The base repository could open an authenticated database and commit without HMAC/anchor updates.** The base adapter now rejects databases containing `guardian_integrity`; only `AuthenticatedSQLiteGuardianRepository` declares support for that schema. Added a regression test.
4. **Capability clock failures were not handled consistently.** An unguarded clock read could escape from `issue`/`active_count`, and non-finite readings could create capabilities that never expire. Added finite, non-negative clock validation; clock failure denies issuance and clears outstanding grants. Added exception and NaN regression tests.

### Controller and Windows adapter review

No additional source-level authorization bypass was established in the inspected controller, action-reconciliation contract, Job Object supervisor or AppContainer identity verifier. Existing limitations remain material: interrupted-action reconciliation is not integrated into the controller/durable store; the Job Object creator-death/assignment race still needs its separate proof; native SCM shell is not composed with Guardian; Session 0 IPC, installed service identity/DACL and owner Windows 11 acceptance remain open. The generic same-token supervisor path is not a same-user isolation boundary.

### Verification

- Hosted safety-core run [53015916592](https://github.com/thupra0/JARVIS/actions/runs/53015916592): **12/12 Windows jobs passed** on code commit `7c484408`.
- The inspected Python 3.11 job passed **981 tests** and **37 native SCM callback self-test assertions**. The backup creation/restore trigger-rejection tests passed.
- Full-history secret scan [53015916532](https://github.com/thupra0/JARVIS/actions/runs/53015916532) passed on the same code commit.

**Non-claims:** This work does not establish production-grade file ACLs, reparse-point protection, production key custody, an independently protected monotonic anchor, anti-rollback resistance, live SCM behavior, complete process containment, or production readiness. Guardian remains **NOT PRODUCTION-READY** for desktop automation or real ERP access.

