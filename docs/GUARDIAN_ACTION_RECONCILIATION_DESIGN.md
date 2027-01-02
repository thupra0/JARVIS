# Guardian unresolved-action reconciliation design

Status: authenticated persistence candidate integrated through a GuardianController-owned serialized API; not production-ready or enabled for runtime actions.

## Problem
A durable ACTION_START_REQUESTED record without a terminal record is ambiguous after a Guardian, Executor, service, or machine interruption. The side effect may have happened, may still be running, may have partially happened, or may not have begun. Loss of an in-memory reservation is not evidence that the action did not run.

## Invariants
1. A Guardian-owned authenticator authorizes each exact reconciliation challenge. A tray/UI process, Core model, or interactive helper is an untrusted display/input surface and cannot supply an approval Boolean or proof.
2. Approval binds the original runtime, action epoch, request ID, operation ID, canonical action digest, proposed outcome/reason, and current journal revision. Any change makes the approval stale.
3. Preserve the original start event. Append a separate denial or reconciliation event. Never edit, truncate, compact away, or delete action history.
4. Reconciliation has no Executor dispatch, capability issuance, retry, or replay path.
5. Outcomes are OBSERVED_SUCCEEDED, OBSERVED_FAILED, and OUTCOME_UNKNOWN. Unknown is never silently converted to success or failure.
6. Missing/corrupt history, unavailable authentication, invalid result types, revision conflicts, or failed audit writes leave the action unresolved and the Guardian gate closed.
7. Recording OUTCOME_UNKNOWN is an explicit human acknowledgment of uncertainty, not proof the side effect stopped or was rolled back. It must not itself open the action gate. Recovery still requires separate Guardian human authorization and trusted worker/descendant, peer/session, storage-integrity and anti-rollback evidence. A FREEZE that wins after ACTION_START_REQUESTED is durably appended but before the registry's RESERVED-to-STARTED boundary leaves the action unresolved and visible in the administrative reconciliation queue; the controller must not silently discard that ambiguous start. The same fail-closed rule applies when the authenticated Executor session expires after the audit append but before STARTED: no registry start occurs, but the durable ambiguous start remains visible for reconciliation rather than being silently retried or erased. After STARTED, an expired Executor session's completion receipt is rejected; it cannot close the administrative pending item or clear the registry's in-flight reservation. The action remains pending for independent reconciliation.
8. Reconcile one exact action per authorization. Duplicate and stale attempts cannot create a second terminal record.

## Proposed durable audit shape
Persist runtime ID, action epoch, request ID, operation ID and canonical action digest in each start record. Append a challenge-authorization record with a non-secret authorization reference, then append a disposition record with the same action identity, outcome, reason code and authorization reference. Commit to the same authenticated Guardian audit chain using revision compare-and-swap.

Update 2026-12-31: SQLite schema version 3 records runtime ID and canonical action digest on each ACTION_START_REQUESTED, and the authenticated repository covers both in the audit MAC chain. Migration from versions 1 and 2 adds empty columns and never back-fills them; rows without identity keep their original MAC and remain unresolved. Backup/restore helpers accept only the current schema version, so a version 2 backup is refused. The digest is the one presented in the start request, which the registry may still reject.

Still open: pending-action correlation uses action epoch and request ID only, and there are no typed reconciliation events or an atomic repository operation for them.

## Sequence
1. Guardian reads a verified journal snapshot and selects one pending start.
2. Guardian constructs a challenge bound to the exact action, proposed disposition and journal revision.
3. Guardian-owned authentication verifies the human. Any interactive helper only displays the challenge and forwards input.
4. Denial is appended and leaves the action pending.
5. Approval must be a typed result bound to the exact challenge digest. Guardian re-reads the journal and rejects stale revision/action identity.
6. Guardian atomically appends the disposition. The original start record remains intact.
7. Any failure leaves the action pending. The side effect is never retried.

## Reference policy and remaining production limits

The in-memory reference policy remains available for isolated tests. It demonstrates exact challenge binding, explicit unknown outcomes, denial, stale-revision rejection, duplicate rejection and preservation of the original start event. The authenticated journal candidate now persists dispositions through GuardianController and reconstructs the administrative queue from authenticated history plus durable unresolved-action IDs.

Remaining before production use: deploy a real Guardian-owned human authenticator and trusted UI/credential-entry path; integrate the controller with the installed Guardian service and IPC lifecycle; provision OS-protected integrity keys and a genuinely nonrollbackable anchor; establish independent worker/descendant termination evidence and operation-specific terminal proofs; complete backup/restore and Windows acceptance; obtain independent human security review.

No action is retried. No existing history is removed. No protected action is enabled.


## Operational blocker separation — 2027-01-01

The reference journal now exposes two distinct views:

- `pending_actions`: actions awaiting an administrative human disposition.
- `operational_blockers`: every action start for which this journal has no independent trusted termination evidence.

An `OBSERVED_SUCCEEDED` or `OBSERVED_FAILED` disposition may close the administrative review item, but it never removes the action from `operational_blockers`. `OUTCOME_UNKNOWN` remains pending in both views. This adapter intentionally has no trusted termination event, so it cannot clear an operational blocker at all. This prevents a human acknowledgment or reported outcome from being mistaken for proof that side effects or descendants stopped.

This is a reference-policy correction only. Durable human disposition records, atomic append to the authenticated Guardian audit chain, controller integration and startup reconstruction remain unimplemented. Existing Guardian startup still relies on the repository's durable unresolved-action history; no recovery gate is opened by this change.


## Authenticated SQLite persistence candidate — 2027-01-01

The repository now has a bounded AuthenticatedSQLiteActionReconciliationJournal candidate. It reads action starts and reconciliation events only after verifying the complete authenticated audit chain. Approved/denied human dispositions are appended as ordinary Guardian audit commits using revision compare-and-swap, preserving the existing state epoch while advancing the repository revision. Each record binds the complete original action identity, the challenge digest, outcome, reason code and (approval only) authorization ID. The authenticated HMAC chain includes every non-null reconciliation field.

SQLite schema v4 adds nullable challenge_digest, reconciliation_outcome and authorization_id columns. v1/v2/v3 migrations add these columns as NULL; the authenticated chain omits NULL optional fields so legacy row MAC inputs remain unchanged. OUTCOME_UNKNOWN remains in the administrative pending queue. Every action start remains in operational_blockers; reconciliation never removes it and unresolved_action_ids() remains unchanged.

**Historical status at the initial persistence-candidate commit:** the first adapter advanced the repository revision directly and was not safe to use concurrently with GuardianController. The controller-owned integration below supersedes that limitation. Production service wiring and independent termination evidence remain absent.


## Hosted verification — 2027-01-01

The initial authenticated SQLite persistence candidate passed hosted safety-core CI at code/test head c8e5a8fb37e78c8b84b59c3e959b613831dfe15dc7d801b9b3aadd5aa4d285c3: 13/13 jobs passed; the inspected Python 3.13 full-suite run passed 995 tests. This was the pre-controller-integration implementation; the later controller-owned implementation and its verification are recorded below.

## GuardianController-owned authenticated integration — 2027-01-01

The durable journal adapter now accepts a GuardianController, not a repository. The controller loads the bounded authenticated action-start/reconciliation history during startup, validates the event types and exact prior-action identity relationships, and fails closed if the authenticated history cannot be read or reconstructed. The adapter obtains its revision/history snapshot from that controller and delegates every append back to the controller; it has no direct repository write path.

GuardianController.append_action_reconciliation_event() holds the controller state lock and requires:
- authenticated reconciliation history to be available and storage healthy;
- the current Guardian state to be FROZEN;
- the exact repository revision and journal event sequence observed before human authorization;
- an exact match to an immutable prior action-start identity;
- a challenge digest recomputed from that action, outcome, reason and current repository revision;
- no prior approved disposition for the action.

Before any disposition can be appended, the adapter delegates authorization to GuardianController. GuardianController invokes its configured reconciliation-authenticator port outside the state lock, rechecks the challenge revision and pending action after the prompt, and records a single in-memory one-use receipt bound to the exact challenge, decision and authorization ID. The append API consumes that receipt before persistence. A caller-supplied authorizer cannot manufacture the receipt, and a missing Guardian-owned authenticator means reconciliation is unavailable. A newer challenge replaces any older unconsumed receipt.

The controller commits the typed disposition through its normal atomic state/audit compare-and-swap path. Only after the repository confirms the exact new record does it update its cached record and in-memory reconciliation history. A persistence failure marks storage unhealthy and leaves Guardian fail-closed. A stale prompt cannot append after another controller write has advanced the revision.

The administrative queue is reconstructed from authenticated action history and durable unresolved-action IDs. Already completed/aborted starts are not shown as awaiting administrative disposition, but all action starts remain in operational_blockers because this implementation has no independent termination-evidence event. Approved OBSERVED_SUCCEEDED/OBSERVED_FAILED dispositions close only the administrative queue item. OUTCOME_UNKNOWN remains administratively pending. No disposition changes unresolved_action_ids(), creates termination evidence, retries work, or opens the action gate. An Executor-reported ACTION_COMPLETED or pre-start ACTION_ABORTED record may close the administrative queue item, but it is not an independently collected process/descendant termination proof against the same-user attacker model; the operational blocker therefore remains until a future Guardian-owned evidence event is designed, implemented and accepted.

Journal event sequence numbers count reconciliation journal events; the challenge separately binds the current Guardian repository revision. These are deliberately distinct because ordinary Guardian audit commits can advance the repository revision without adding a reconciliation journal event.

This remains a persistence/reference integration. GuardianController is not wired into an installed service, human authentication is not production-deployed, authenticated SQLite key custody and anti-rollback provisioning are not production-approved, and no trusted worker/descendant termination evidence is implemented. Independent human security review and owner Windows 11 acceptance remain mandatory. No protected action is enabled.

## Controller integration verification — 2027-01-01

Controller-integration code/test head 06e5b07c3a2d4172f523f4bb7306c48fcf692ee965c845816fd6f925ea30187c passed hosted Windows safety-core [53172604435](https://github.com/thupra0/JARVIS/actions/runs/53172604435), **13/13 jobs** across Python 3.11–3.14. The inspected Python 3.13 run 2/3 passed **999 full-suite tests** in 19.141s. Full-history PR secret scan [53172604503](https://github.com/thupra0/JARVIS/actions/runs/53172604503) passed.

Documentation tip 82b90ef6fc3430d3fca659bc78256ca0164ec95d5e7ccd42f919dd050551c75e was also re-verified: safety-core [53172797947](https://github.com/thupra0/JARVIS/actions/runs/53172797947) passed **13/13 jobs**, including 999 tests in the inspected Python 3.13 run 2/3; full-history PR scan [53172797903](https://github.com/thupra0/JARVIS/actions/runs/53172797903) passed. No local tests were run. These hosted results do not waive independent human review, production authenticator/service/key provisioning, trusted termination evidence or owner Windows acceptance.
