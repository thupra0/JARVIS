# Guardian controller reconciliation source review — 2027-01-02

**Review target:** `thupra0/JARVIS`, branch `chatgpt/guardian-durable-reconciliation-2027-01-02`, final code/test source head `6938212af464786eb72c4f379d436567cfdac89a13b4c8066fdb0253cf3b87b1`.

**Review type:** focused ChatGPT static review of the changed reconciliation path and its immediate storage/contracts/tests. This is not the mandatory independent human security review and is not live Windows 11 acceptance.

## Files inspected

- `guardian/controller.py`
- `guardian/contracts.py`
- `guardian/sqlite_repository.py`
- `guardian/authenticated_sqlite.py`
- `guardian/action_reconciliation.py`
- `tests/test_guardian_controller_reconciliation.py`
- `tests/test_guardian_reconciliation_process_restart.py`
- `tests/test_guardian_reconciliation_storage.py`
- `tests/test_guardian_action_reconciliation.py`
- `.github/workflows/guardian-policy-tests.yml`
- `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `docs/GUARDIAN_CONTROLLER_RECONCILIATION.md`

## Positive findings

1. The controller API accepts only a request ID. It does not accept a caller-selected success/failure outcome.
2. Durable identity is reconstructed from the original start event and includes runtime ID, request ID, operation ID, original action epoch and canonical action digest. Ambiguous request IDs are rejected.
3. Reconciliation is restricted to FROZEN or recovery-only DISENGAGING state. An action still present in the in-flight registry is rejected.
4. Independent evidence and human authorization are separate injected ports. Both records bind to the current Guardian runtime/revision; evidence and authorization have bounded monotonic expiry. Authorization additionally binds the exact action, terminal outcome and evidence ID.
5. Guardian rechecks the snapshot, durable identity and in-flight registry before the append. The append goes through the repository's revision-CAS transaction. The in-memory unresolved set is changed only after the durable append succeeds.
6. Denial is appended as a distinct audit event and does not clear the action. Unknown evidence cannot be represented as terminal evidence. A stored OUTCOME_UNKNOWN remains unresolved; later independent observed terminal evidence may resolve it. Duplicate unknown and terminal dispositions are rejected.
7. The authenticated SQLite reference adapter includes reconciliation outcome and authorization ID in the audit-chain authentication. No automatic retry or side-effect execution path was added.

## Remaining security limits

- The evidence and authorizer protocols are trust seams, not implementations. There is no production operation-specific independent evidence provider and no production Windows Hello reconciliation authorizer.
- The authorizer must resolve the original canonical action description from a protected source and display the operation, target and relevant parameters. The stored digest alone is not enough for informed owner approval. The current controller record does not contain a human-readable action description.
- The future human path must protect display and typed input against the approved same-user attacker, bind Windows Hello to the exact action/evidence challenge, rate-limit durably and use protected Session 0-to-interactive IPC. None of that is proven by these typed Python contracts.
- The audit row stores an opaque authorization ID, not a standalone cryptographic proof of human presence. The production authorizer must make that ID verifiable against a protected authorization record that also binds the evidence ID and exact action.
- Historical action-start rows without explicit action epoch/runtime/operation/digest remain unresolved but are deliberately not reconcilable through this path. They continue to block recovery.
- SQLite/authenticated SQLite remain reference adapters. Production OS key custody, restrictive service ACLs, non-rollbackable anchor, authenticated backup/restore and installed service acceptance remain open.
- No independent human security reviewer has been appointed. Hosted Windows CI is supplemental and does not prove the same-user threat model or owner Windows 11 acceptance.

## Test scope

The controller regression file contains 19 cases covering observed success/failure, unknown-outcome rejection, missing/mismatched/stale/expired evidence, authorizer outage/denial, in-flight refusal, expired/stale authorization, serialized concurrent calls, SQLite close/reopen recovery, evidence expiry at the durable commit boundary, ambiguous request IDs, and rejection of non-enum outcome objects with adversarial equality methods. The process-restart file adds three crash-window tests. The contracts and controller require exact `ActionReconciliationOutcome` enum instances. `tests/test_guardian_reconciliation_process_restart.py` adds two actual child-process termination cases: death after a durable start commit followed by controller reconciliation, and death inside the state-plus-audit transaction followed by verification that SQLite rolls it back. Storage tests cover exact identity reconstruction, legacy incomplete starts, unknown-to-terminal progression, schema migration, duplicate/terminal rejection and authenticated audit tampering.

The Windows safety-core run [53297358212](https://github.com/thupra0/JARVIS/actions/runs/53297358212) passed 16/16 jobs: Python 3.11–3.15 × 3, plus hosted inventory. Every matrix job reports 1,019 full-suite tests passed; compileall and the workflow's Windows probes passed. Full-history Gitleaks [53297358194](https://github.com/thupra0/JARVIS/actions/runs/53297358194) scanned 3,538 commits and found no leaks. This is hosted Windows CI, not owner Windows 11 acceptance.

## Additional type-boundary review

The review found that evidence and authorization dataclasses used enum membership without first requiring the exact enum type. A non-enum object with an adversarial `__eq__` implementation could pass the constructor's membership check, although the later audit-event contract would reject it. Hardened both dataclasses and the controller to require exact `ActionReconciliationOutcome` instances, and added two regressions. This is defensive contract validation, not an authorization bypass in the prior fully typed path.

## Additional process-crash review

The process test now exercises three separate crash boundaries using a child Python process and a disposable SQLite database. In the pre-COMMIT action-start case, the child is terminated after the state update and audit insert have executed but before COMMIT; reopening must recover the prior revision and contain no action-start row. In the post-COMMIT action-start case, the child is terminated after the durable start commit; a newly constructed controller must reconstruct the unresolved action and reconcile it only through the injected evidence/authorizer ports. In the pre-COMMIT reconciliation case, the child is terminated after the reconciliation audit insert but before COMMIT; reopening must retain the original unresolved action and permit a later explicit reconciliation. This remains a reference-adapter test, not production key/ACL/anti-rollback evidence. Final hosted safety-core [53303895143](https://github.com/thupra0/JARVIS/actions/runs/53303895143) passed 16/16 jobs across Python 3.11–3.15 × three repetitions. All 15 matrix jobs passed 1,024 full-suite tests and compileall, including all three process-crash tests. Python 3.15 passed all three repetitions. Full-history Gitleaks [53303899931](https://github.com/thupra0/JARVIS/actions/runs/53303899931) scanned 3,578 commits with no leaks.

## Verdict

**No direct authorization bypass was identified in the reviewed reference controller path.** This is a bounded static finding, not production approval. Keep protected operations disabled until real evidence and Windows Hello authorization providers, trusted display/input, production persistence/key/anti-rollback, service/IPC and owner-machine adversarial acceptance are complete.
