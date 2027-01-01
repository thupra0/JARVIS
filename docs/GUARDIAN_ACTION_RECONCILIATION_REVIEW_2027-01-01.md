# Guardian durable action-reconciliation review — 2027-01-01

## Verdict

**The reconciliation policy remains a test-only in-memory reference. No durable reconciliation implementation is present on the current `work` branch.** Keep recovery fail-closed and do not treat a human disposition as proof that an external side effect stopped.

This is a focused static source review, not an external audit, runtime test, or production acceptance.

## Exact review identity

- Repository: `thupra0/JARVIS`
- Branch inspected: `work`
- Exact branch tip before this documentation update: `8718fc6055c880ab15586303b2989a8939a54c632b88c6993952398af5997d26`
- `main` at review: `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf`
- `guardian/action_reconciliation.py` blob: `1eeacf68402d435844743adc949f2832005137adc9c728aec17f33c6191ca26d`
- `tests/test_guardian_action_reconciliation.py` blob: `5342ededaf31db188248008d21345d1732d33b3e8805ad0ea238d3b0679f8748`
- `docs/GUARDIAN_ACTION_RECONCILIATION_DESIGN.md` blob: `051118e442b23c32141d1cd75494aae2e16a2dd38530ca90354fc7818506f0a2`
- No source or test files were modified. No tests were run in this review.

## Contributor-branch reconciliation

The queue previously recorded a Claude claim for typed reconciliation audit events (2026-12-31).

- The remote branch `claude/fix-restore-leftover-journal` points to `dc2ba9d3a6a597fc918383a3138fc380382f803f6a221da94aae940a1baba3d0`.
- GitHub compare reports that branch is **0 commits ahead and 147 commits behind** `work`.
- The `guardian/action_reconciliation.py` blob on that branch is the same `1eeacf...` blob as on `work`.
- No unique implementation diff was found on that branch. The current `work` tree remains the source of truth.

This does not prove that no work exists in an unlisted local clone or elsewhere. It means the cited remote branch does not supply a new durable implementation to review.

## Verified implementation state

### 1. Reference policy and journal

`guardian/action_reconciliation.py` defines:

- `StartedAction`, with runtime ID, request ID, operation ID, action epoch and canonical action digest.
- A challenge digest binding the action identity, proposed outcome/reason and journal revision.
- Typed approval/denial results and a `GuardianActionReconciler`.
- `ReferenceActionReconciliationJournal`, which uses an in-memory list and an `RLock`.

The module docstring explicitly says it is not wired into GuardianController or durable storage. The design document makes the same limitation explicit.

### 2. No typed durable reconciliation events

The current `AuditEventType` in `guardian/contracts.py` contains action start, abort-requested, aborted and completed events, but no durable `ACTION_RECONCILED` or reconciliation-authorization-denied event.

The `AuditEvent` contract permits runtime ID and canonical digest only on `ACTION_START_REQUESTED`. It has no typed fields for reconciliation outcome, challenge digest or authorization reference.

### 3. Repository contract and SQLite reconstruction do not reconcile

`GuardianRepository` exposes state loading, unresolved-action lookup and atomic state-plus-one-audit-event `commit()`; it has no atomic reconciliation append operation.

`SQLiteGuardianRepository.unresolved_action_ids()` reconstructs unresolved work by adding `ACTION_START_REQUESTED` and removing only `ACTION_COMPLETED` or `ACTION_ABORTED`, correlated by action epoch and request ID. It does not read or apply reconciliation dispositions.

`AuthenticatedSQLiteGuardianRepository` authenticates the existing state/audit chain, but the current event contract still has no typed reconciliation event to append. Therefore the in-memory reconciliation journal is not part of the authenticated audit chain.

### 4. Controller recovery remains blocked on unresolved starts

`GuardianController` loads durable unresolved action IDs during startup. Action completion and pre-start abort remove the in-memory request ID only after their corresponding audit append succeeds. Recovery and shutdown verification reject unresolved work. There is no controller method that consumes a durable reconciliation event or refreshes the unresolved set after one.

This is the correct fail-closed default until the full reconciliation transaction and evidence model exist.

## Findings and integration hazards

### RCR-01 — Durable implementation claim is not verified

**Status: OPEN implementation gap.**

The current branch and the cited Claude branch contain the same in-memory policy implementation. The claimed typed durable events are absent from the current audit event enum, repository interface and SQLite unresolved-action reconstruction.

**Required closure:** identify a concrete contributor diff, review it against the current `work` head, and prove typed events are committed to the authenticated audit chain atomically. Do not mark the queue item complete based on a claim or branch name.

### RCR-02 — OUTCOME_UNKNOWN must never clear the operational recovery gate

**Status: CRITICAL integration invariant.**

The reference journal removes an action from its `pending_actions` projection for every `ACTION_RECONCILED` event, including `OUTCOME_UNKNOWN`; the test `test_approved_unknown_is_append_only_and_pending_becomes_dispositioned` explicitly expects that administrative disposition.

That is not proof of termination, rollback or absence of side effects. The design document says an unknown disposition must not itself open the action gate and recovery still requires separate trusted worker/descendant, peer/session, storage-integrity and anti-rollback evidence.

**Required closure:** keep administrative disposition separate from operational safety status. A durable `OUTCOME_UNKNOWN` event may record that a human acknowledged uncertainty, but must not remove the action from the set that blocks recovery or be interpreted as terminal side-effect evidence.

### RCR-03 — Human approval is not operation evidence

**Status: HIGH integration requirement.**

The reference authorizer approves a challenge digest and authorization ID. It does not provide independent operation-specific proof that a side effect succeeded, failed, stopped, or was rolled back. A human's authorization to record a disposition is not itself evidence of the disposition's truth.

**Required closure:** require a trusted operation-specific evidence provider for any terminal classification that is allowed to clear an operational blocker. If evidence is absent or ambiguous, retain `OUTCOME_UNKNOWN` and keep recovery closed.

### RCR-04 — Denial audit record loses part of the proposed challenge

**Status: LOW forensic completeness issue in the reference format.**

On authorization denial, the reference journal records the action and proposed outcome, but stores the generic reason `HUMAN_AUTHORIZATION_DENIED`; it does not persist the originally proposed reason code or challenge digest in that denial event. This limits later reconstruction of exactly what was denied.

**Required closure:** the durable denial event should retain a non-secret challenge digest and the safe proposed reason/outcome, while never storing credentials, assertions or secret input.

## Required durable design before implementation

1. Add strict typed reconciliation event contracts for authorization denial and disposition. Bind each event to the full action identity: runtime ID, original action epoch, request ID, operation ID and canonical action digest.
2. Persist outcome, safe reason code, challenge digest, authorization reference and event sequence. Never persist credential material or raw WebAuthn assertions.
3. Add a repository operation that, under one transaction and revision compare-and-swap, verifies the exact pending action and appends the event to the authenticated audit chain. A failed/ambiguous commit leaves the action unresolved.
4. Reconstruct reconciliation state from authenticated history at startup. Denial never clears an action. `OUTCOME_UNKNOWN` never clears the operational recovery blocker. A terminal disposition only clears it when the operation-specific evidence contract is independently satisfied.
5. Update the controller's in-memory unresolved/evidence state only after the durable append succeeds and the exact runtime/epoch/request/digest still matches.
6. Keep reconciliation separate from Executor dispatch, capability issuance, retry and replay. No new request ID may be used to retry an ambiguous side effect.
7. Add crash/restart, stale challenge, duplicate, denial, unknown-outcome, evidence-provider failure, anchor/SQLite commit ambiguity, migration and tamper tests. Preserve old audit history and fail closed on unsupported schema or missing identity.

## Test evidence and limitations

The current test file covers reference-policy validation, append-only start history, denial, stale revision, exact challenge binding, duplicate rejection, no retry API and in-memory concurrency. It does not establish durable append, authenticated audit integration, startup reconstruction, power-loss behaviour, or production human authentication.

The latest previously inspected hosted safety-core run [53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182) passed 12/12 Windows jobs; the inspected Python 3.13 job reported 982 full-suite tests. That is historical hosted evidence for the code/test snapshot `ce226c25...`, not a test run of this review and not evidence that durable reconciliation exists. No local test was run here.

## Disposition

- Keep `guardian/action_reconciliation.py` as a reference/test policy only.
- Keep production action registries disabled and Guardian recovery fail-closed.
- No source/test code changed; no owner decision changed; no PR merged; `main` untouched.
- Next implementation step, after a concrete reviewed diff exists: design and test the typed durable repository event transaction, preserving the `OUTCOME_UNKNOWN` recovery invariant.

## Supplemental implementation update — 2027-01-01

A separate draft PR [#32](https://github.com/thupra0/JARVIS/pull/32) now addresses one of the identity-correlation weaknesses identified above. Exact reviewed implementation head before this log update: `c9b8a423a310be2161aade0a40ace555e0080a4d2a7c4bd3339b9cb055222392` on `chatgpt/reconciliation-identity-binding-2027-01-01`, based on `work` at `090c82f0b9b35979d2ff584ef4bf5313989d3711bb7dd41964249853951cc06a`.

- New start/abort/completion lifecycle audit events carry runtime ID, original action epoch, request ID, operation ID and canonical action digest.
- SQLite unresolved-action reconstruction now requires exact tuple equality. Identity-less legacy starts remain unresolved even if an identity-less completion exists.
- GuardianController writes identity on abort and completion. Repository commit rejects an identity-bearing action event from a different persisted runtime.
- The existing schema-v3 columns and authenticated SQLite HMAC coverage were reused; no schema migration was introduced.
- Added regression coverage for operation/digest/runtime mismatch, legacy fail-closed behaviour, controller event binding, authenticated round-trip and backup/recovery.
- Hosted safety-core run [53130270735](https://github.com/thupra0/JARVIS/actions/runs/53130270735) passed 13/13 jobs. The inspected Python 3.13 run 2/3 passed 995 tests. Full-history secret scan [53130270737](https://github.com/thupra0/JARVIS/actions/runs/53130270737) passed. No local tests were run.

**Scope limit:** this does not add typed human reconciliation/disposition events, an atomic repository operation for human reconciliation, startup reconstruction of human dispositions, operation-specific terminal evidence or any retry/replay capability. `OUTCOME_UNKNOWN` remains an operational blocker. The in-memory reconciliation module remains reference-only, and Guardian remains NOT PRODUCTION-READY. PR #32 is draft pending review; no merge to `work` or `main` has occurred.
