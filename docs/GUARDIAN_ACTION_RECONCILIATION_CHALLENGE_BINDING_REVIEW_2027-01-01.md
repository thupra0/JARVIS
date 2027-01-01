# Guardian Action Reconciliation Challenge-Binding Review — 2027-01-01

## Scope

This small successor slice improves the standalone, in-memory action-reconciliation reference in `guardian/action_reconciliation.py`. It does not connect reconciliation to GuardianController or SQLite and does not make action outcomes operationally trusted.

## Change

Every human reconciliation audit event now records the SHA-256 digest of the exact `ReconciliationChallenge` presented to the authorizer:

- Approved `ACTION_RECONCILED` records contain the challenge digest and the authorization ID.
- `RECONCILIATION_AUTHORIZATION_DENIED` records contain the challenge digest and no authorization ID.
- `ACTION_STARTED` records may not contain reconciliation challenge data.
- Event validation rejects missing, malformed or incorrectly typed challenge digests.

The challenge digest binds the full action identity (runtime ID, request ID, operation ID, original action epoch and canonical action digest), proposed outcome, reason code and journal revision. The audit event still retains the original immutable start event.

## Safety properties preserved

- `OUTCOME_UNKNOWN` remains in `pending_actions` as an operational recovery blocker.
- A second disposition for an already dispositioned action is rejected.
- Human denial leaves the action pending.
- A stale journal revision fails closed.
- No retry/replay API is added.
- Observed success/failure in this reference journal does not replace independent process/side-effect termination evidence.

## Tests

The reference tests now assert the digest on both approved and denied events and reject reconciliation events with missing or malformed challenge digests.

## Limitations

This remains an in-memory reference implementation. It is not wired to GuardianController, durable authenticated audit storage, startup pending-action reconstruction, or an independently verified human-authentication provider. It does not clear Guardian's durable recovery blockers. Production integration still requires typed authenticated audit events, atomic revision-CAS append, startup reconstruction, operation-specific evidence, independent review and owner-machine acceptance.

No protected action is enabled.
