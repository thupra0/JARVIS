# JARVIS — Initial Internal Red-Team Review

## Review scope

- Repository: `thupra0/JARVIS`
- Branch: `chatgpt-work`
- Commit reviewed: `201e95c4b66fc65b393a8a2abff5a25fee1b182144ca11ef4993446fde1566ae`
- Files inspected: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `TASK_BOARD.md`, `guardian/state.py`, `guardian/transitions.py`, `tests/test_guardian_transitions.py`, `.gitignore`, `README.md`.
- Review type: internal design/code review by the coordinating assistant. This is **not** an independent external security audit, penetration test, Windows integration test, or operational-readiness approval.
- Test evidence: the owner ran `python -m unittest discover -s tests -v` on the Windows development laptop after pulling this commit; the supplied output reports 13 tests passing. The reviewer did not execute those tests locally.

## Executive verdict

**The pure transition-policy milestone is in good shape for its narrow scope. JARVIS is not yet safe or ready for operational desktop automation.**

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
- Verification status: these two added tests have **not yet been run on the owner's Windows environment**. The last owner-supplied Windows run remains 15 passing tests at `3dc09de`; the current suite now contains 17 test methods and requires a fresh run.
- No CI workflow was present in the inspected repository tree, so no GitHub Actions test run is claimed.

The existing operational-readiness verdict is unchanged: JARVIS is not ready for operational desktop automation. The review remains internal and is not an independent audit or Windows integration test.


## Claude Job Object harness-plan review — 2026-12-08

- Reviewed file: `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` on `claude-work`, commit `1dbdb2c9c7a8e69fb46ba38ff7c5b54517dfbc69536bdc4af5685c3ffd73abca` (blob `8fdbaa10726f929098966393a73d444f662c8d7fdeabb484918c74fac44c48c5`). This is a read-only review; no Claude branch changes were made.
- Overall assessment: strong, unusually careful planning document. It distinguishes documented behaviour, assumptions and Windows-only verification; keeps the harness outside production and unittest discovery; uses harmless bounded workers; records important caveats about breakaway, assignment failure, kill-on-close verification and creator interruption. It is not implementation or evidence of Windows behaviour.
- Owner reports the expanded Guardian unit suite completed successfully (17 tests); this is owner-supplied evidence, not independently executed in this review.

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
