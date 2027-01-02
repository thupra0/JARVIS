# Guardian controller-integrated action reconciliation

**Status: reference integration implemented; production evidence/authentication adapters are not implemented.**

## Purpose

A durable `ACTION_START_REQUESTED` event can survive a Guardian or Executor process loss even when the side effect's outcome is unknown. Guardian must not retry that action or silently discard it. This controller path allows a single unresolved action to be cleared only after an independent operation-specific source proves a terminal outcome and a Guardian-owned human authorizer approves that exact disposition.

## Flow

1. The caller supplies only a bounded `request_id`. It cannot choose success or failure.
2. In FROZEN or recovery-only DISENGAGING state, Guardian loads the exact unresolved record from the repository: original runtime ID, request ID, operation ID, action epoch and canonical action digest.
3. Guardian refuses reconciliation if the action remains in the local in-flight registry, if the record is missing/ambiguous, if storage is unhealthy, or if either trusted provider is absent.
4. An injected `ActionReconciliationEvidenceProvider` must return a typed `ActionReconciliationEvidence` bound to that exact record and the current Guardian runtime/revision, with a maximum 60-second evidence lifetime. Its only accepted outcomes are `OBSERVED_SUCCEEDED` and `OBSERVED_FAILED`. `OUTCOME_UNKNOWN` is not representable as terminal evidence.
5. An injected `ActionReconciliationAuthorizer` receives the current Guardian snapshot and exact evidence. Its returned authorization is bound to runtime ID, audit revision, action identity, outcome and evidence ID, and expires within 60 seconds.
6. Guardian rechecks the snapshot, durable action identity and in-flight registry under its state lock. It appends the typed reconciliation event through the repository's atomic revision-CAS commit.
7. Only after a successful durable append does Guardian remove the exact action from its in-memory unresolved set. A denied authorization is durably audited but never clears the action. An `OUTCOME_UNKNOWN` administrative disposition also remains pending; a later independent observed success/failure may resolve it. Duplicate unknown dispositions and duplicate terminal dispositions are rejected.

The controller serializes reconciliation attempts. Stale, expired, mismatched, duplicate, ambiguous, still-running and unavailable cases fail closed. Evidence and authorization outcome fields require exact `ActionReconciliationOutcome` enum instances; a non-enum object cannot exploit custom equality to masquerade as a terminal outcome. No retry or side-effect execution API is exposed.

## Trust boundary and limits

The protocols are dependency-injection seams, not production security implementations. No production independent evidence provider or Windows Hello reconciliation authorizer is currently wired. A future evidence provider must use an operation-specific authoritative source independent of Core, Executor self-report and caller input. Evidence must prove the side effect reached a terminal state; an acknowledgement, process exit alone, timeout, missing output, or user approval is not sufficient unless the operation contract explicitly proves that fact.

The future authorizer must resolve the original canonical action details from a protected trusted record and show the owner the operation, target and relevant parameters; the action digest alone is not a human-readable approval screen. It must use the approved Guardian-controlled human path, protect the trusted display and input, bind Windows Hello to the exact challenge/action/evidence, enforce rate limits, and return an opaque authorization record. A plain Python object or caller-constructed dataclass is not authentication. Same-user malware remains in scope.

The SQLite repository is a reference adapter. Production use still requires authenticated storage, protected OS key custody, hardened ACLs, a non-rollbackable anchor, backup/restore acceptance and a reviewed service deployment. No operation is enabled by this change.

## Tests

`tests/test_guardian_controller_reconciliation.py` covers exact identity, observed success/failure, missing or mismatched evidence, forbidden unknown outcomes, human denial, in-flight refusal, expired authorization, stale revision and ambiguous request identity. `tests/test_guardian_reconciliation_storage.py` covers durable identity reconstruction, authenticated audit metadata, schema migration, terminal lifecycle and duplicate disposition rejection. `tests/test_guardian_reconciliation_process_restart.py` terminates a child process inside an uncommitted state-plus-audit transaction, after a committed action start, and during an uncommitted reconciliation append. It verifies rollback-journal recovery, preservation of unresolved actions after a lost reconciliation commit, and successful later controller reconciliation after process restart. These tests exercise the SQLite reference adapter only; they do not establish production storage trust or anti-rollback.

Hosted Windows CI is required on Python 3.11–3.15. CI is not owner Windows 11 acceptance or same-user attacker proof.
