# JARVIS — Guardian Storage Design and SQLite Reference Adapter

- Branch: `chatgpt-work`
- Date: 2026-12-08
- Status: **transactional and authenticated SQLite reference adapters implemented and hosted-tested; production key/anchor providers and owner acceptance remain open**
- Code: `guardian/sqlite_repository.py`
- Tests: `tests/test_guardian_sqlite_repository.py`, `tests/test_guardian_sqlite_controller.py`

## 1. Purpose and boundary

The Guardian controller requires an atomic repository that can compare-and-swap the current state revision while appending the corresponding audit event in the same transaction. The repository must fail closed when state is missing, malformed, ambiguous or not durably committed.

A standard-library SQLite adapter has been implemented as a concrete candidate. It is not wired into `create_disabled_guardian_controller()`, and this document does not choose it as the final production storage system.

## 2. Implemented behaviour

`SQLiteGuardianRepository` provides:

- A versioned SQLite schema for one current Guardian state record and an append-only audit-event table.
- Explicit application ID and schema version checks; it refuses to adopt unrelated non-empty SQLite databases.
- A single-state-row invariant.
- Explicit `initialize_frozen(runtime_id=...)` for first-install provisioning. It creates FROZEN at epoch 0/revision 0 and an audit event. The repository constructor never creates a RUNNING state or any state row.
- Short-lived SQLite connections; no connection is shared across controller threads.
- `BEGIN IMMEDIATE` transactions for state updates and audit append.
- Revision compare-and-swap to reject stale concurrent writers.
- Exact runtime identity preservation within one runtime.

- Runtime identity cannot change during ordinary commits. The sole exception is the evidence-verified interrupted-shutdown recovery commit: the current state must be DISENGAGING, the new state must be FROZEN at exactly the next epoch, the event must be `INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED` with reason `HUMAN_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED`, and the new runtime ID must differ. This lets the controller create a new FROZEN runtime only after the recovery coordinator has verified all required evidence.
- Epoch fencing: a state change advances the epoch exactly once; an audit-only write may keep the epoch, while startup fail-closed FROZEN persistence may increment it without changing the state enum.
- Audit-event matching to the exact state and epoch being committed.
- `PRAGMA synchronous=FULL`, rollback-journal mode, foreign-key enforcement, trusted-schema disabled, busy timeout and SQLite quick-check on reads.
- Bounded audit-tail reads; the schema contains only event IDs/metadata, not passwords, tokens, cookies or raw action payloads.

The adapter does not invent a recovery path for an interrupted DISENGAGING runtime. The controller continues to keep that state blocked.

## 3. Deliberate non-claims and unresolved storage security

SQLite transactions provide a useful local consistency primitive. They do **not** provide the complete security properties required for production Guardian state.

The base SQLiteGuardianRepository does not provide:

- Cryptographic authentication/integrity of the database contents.
- Anti-rollback protection if an attacker restores an older copy of the database.
- Hardened Windows file or directory DACLs.
- DPAPI-backed key custody, HMAC keys or a protected monotonic counter.
- Secure deletion or protection against a privileged local administrator/kernel attacker.
- A safe automatic backup/restore or interrupted-write recovery UX.
- A production first-install workflow that is tied to the human owner's authenticated setup.

SQLite `quick_check` detects structural database damage; it does not detect a malicious actor rewriting valid rows or reconstructing a valid database. SHA/checksum fields stored beside mutable data would not solve that problem. A same-user attacker may be able to alter a file in a user-writable directory, so the unresolved owner decision in `OWNER_REVIEW.md` §F1 materially affects the final storage boundary.

The adapter's `initialize_frozen()` method is explicit, but its existence is not approval to use it as the product's first-install flow. The final file location, ACL model, integrity/key strategy, backup model and startup UX require review and owner approval before deployment.

## 4. Failure behaviour

- No state row: `load_state()` returns `None`; controller remains FROZEN/unavailable.
- Unknown application ID, unsupported schema version, unrelated database tables, incomplete Guardian schema or corrupt database: initialization/load fails; controller remains fail-closed.
- Revision conflict: commit raises; controller closes/unavailable rather than accepting a stale write.
- State/audit transaction error: transaction rolls back; caller does not receive a successful committed record.
- A state transition with an incorrect epoch, a state change without epoch advance, an epoch jump/rollback, mismatched audit state, or a changed runtime ID is rejected.

## 5. Verification

Hosted Windows Server 2025 run [48125217096](https://github.com/thupra0/JARVIS/actions/runs/48125217096) passed 81 tests on each of Python 3.11, 3.12 and 3.13 (243 executions total). The tests cover:

- Empty first-install database and explicit FROZEN initialization.
- Atomic state-plus-audit commits and audit ordering.
- Stale revision/CAS rejection and multiple repository instances.
- Audit-only commits, epoch rules, runtime identity and mismatched audit events.
- Unrelated and corrupt database rejection.
- Real controller integration using the SQLite repository for startup fail-closed, resume, FREEZE, DISENGAGE, coordinator handoff and verified DISENGAGED.

The controller integration tests use fake human-authorization, action-registry, coordinator and shutdown-evidence adapters. They do not validate DPAPI, ACLs, concurrent multi-process file tampering, power-loss durability on the user's laptop, process containment or a real authentication UI.

## 6. Acceptance gates before production use

1. Resolve the same-user attacker scope and Guardian privilege model in `OWNER_REVIEW.md`.
2. Review whether SQLite is acceptable or whether another storage primitive is required.
3. Deploy a production-scoped key provider and genuinely non-rollbackable external anchor for AuthenticatedSQLiteGuardianRepository; its current protocols and in-memory test providers are not production protection.
4. Set and verify restrictive Windows DACLs for the repository directory, database, journal and backups.
5. Approve first-install provisioning, backup/restore, interrupted-DISENGAGING recovery and DISENGAGED new-runtime semantics.
6. Test corruption, truncation, replay, rollback, concurrent writers, power loss and file-lock failures on the supported Windows 11 target.
7. Keep the repository unselected in the default assembly until all of the above are reviewed.

**Current disposition:** useful transactional reference implementation; not yet a production security boundary.

## 7. Backup and unresolved-action recovery update — 2026-12-11

The reference backup helper is implemented in `guardian/sqlite_backup.py`. It uses SQLite's online backup API, validates integrity/application/schema identifiers, writes to a same-directory temporary file, validates the copy and atomically replaces the destination. It is exercised by `tests/test_guardian_sqlite_backup_recovery.py`.

The repository now exposes epoch-qualified unresolved-action identifiers. Recovery correlates start and terminal events by both epoch and request ID so a later-epoch completion cannot erase an earlier unresolved action. GuardianController requires this repository capability, loads it at startup, and remains fail-closed when unresolved actions are present. It refuses RESUME and refuses to report DISENGAGED while a prior action outcome is ambiguous.

There is intentionally no automatic action reconciliation. A process restart destroys the in-memory runtime registry; a prior ACTION_START_REQUESTED without a durable ACTION_ABORTED/ACTION_COMPLETED event may have caused an external side effect. Only a separately reviewed recovery procedure can establish what happened. Until that exists, Guardian stays blocked.

The backup helper remains a local consistency primitive, not a complete disaster-recovery service. Encryption, backup authenticity, anti-rollback, off-device/offline storage, retention, scheduled backups, directory-entry power-loss durability and restore drills remain open.

## Audit schema v2: original action epoch correlation

The SQLite file schema is version 2. The audit table includes nullable action_epoch for lifecycle correlation. epoch continues to describe the Guardian state represented by the transaction and must match the persisted state record. action_epoch records the epoch in which a specific action was authorized/started, allowing a completion committed after FREEZE or DISENGAGE to close the correct earlier start.

A transactional v1-to-v2 migration adds the nullable column. Existing v1 rows have no recoverable action-epoch field; the recovery scan falls back to the event epoch. If an old cross-epoch completion cannot be proven to match its start, the start remains unresolved and blocks resume. The migration deliberately prefers a false-positive recovery block over silently treating an unknown side effect as complete.


## Interrupted recovery runtime rotation — 2026-12-20

`SQLiteGuardianRepository.commit()` now permits a runtime-ID change only for the evidence-verified `DISENGAGING → FROZEN` recovery event described above. Ordinary same-runtime changes and arbitrary runtime-ID replacement remain rejected. Regression coverage exists in `tests/test_guardian_sqlite_repository.py` and the end-to-end reference recovery test in `tests/test_interrupted_shutdown_recovery.py`.

This is a narrowly scoped state-transition exception, not by itself cryptographic integrity or anti-rollback. The separate AuthenticatedSQLiteGuardianRepository extension described below adds keyed state/audit authentication and an external-anchor protocol, but no production key/anchor provider or Windows ACL enforcement is wired. Neither adapter is selected in operational Guardian assembly.

## Authenticated SQLite reference extension — 2026-12-20

AuthenticatedSQLiteGuardianRepository in guardian/authenticated_sqlite.py extends the transactional adapter with:

- HMAC-SHA256 authentication of the persisted Guardian state row using a key supplied by a GuardianIntegrityKeyProvider.
- An ordered HMAC audit chain over every audit event, including sequence and action-epoch fields.
- A keyed checkpoint digest binding the state MAC, audit-chain head and repository revision.
- A GuardianMonotonicAnchor protocol that stores the latest revision and checkpoint digest outside the rollbackable SQLite file.
- Integrity verification through the base repository's _verify_integrity hook on state load, commits, audit reads and unresolved-action reads. Commits verify the current state before updating authenticated metadata.
- Explicit first-install checks: an orphaned external anchor or authenticated metadata without a state row prevents initialization.
- Authenticated backup/restore helpers. They validate the source path and Guardian database schema before opening it, reject missing or uninitialized backups, and verify the restored database against the same external anchor.

The anchor is advanced before the SQLite transaction commits. A crash after anchor advancement but before SQLite COMMIT leaves the external anchor ahead of the database; subsequent reads fail closed. This is an intentional availability trade-off, but a production recovery/re-provisioning procedure is still required.

The audit chain is recomputed in sequence on verification. Audit rows are streamed rather than materialized in memory, but verification remains O(n) CPU in the total audit-history length. Audit retention/compaction must not be introduced without a reviewed cryptographic checkpoint design; long-lived growth remains a performance/availability concern.

### Verification and evidence limits

- Initial authenticated-storage Windows run [50595719037](https://github.com/thupra0/JARVIS/actions/runs/50595719037): 12/12 jobs passed, Python 3.11–3.14 × 3, 844 full-suite tests per job. Full-history secret scan [50595719034](https://github.com/thupra0/JARVIS/actions/runs/50595719034) passed.
- The earlier run [50595643532](https://github.com/thupra0/JARVIS/actions/runs/50595643532) failed on a stale expected error message in the new anchor test; the expectation was corrected and the later 50595719037 run passed.
- Authenticated backup preflight/empty-state regression run [50595985385](https://github.com/thupra0/JARVIS/actions/runs/50595985385): 12/12 jobs passed, 850 full-suite tests per job. It covers tampered state/audit rejection before commit, first-install anchor mismatch, empty backup rejection and missing-backup no-create behaviour.
- Hosted run [50596253267](https://github.com/thupra0/JARVIS/actions/runs/50596253267) passed 12/12 Windows jobs and 852 full-suite tests per job; this includes streamed audit verification and its regression test, plus the all-declared-safe-point and static-boundary updates.

### Production non-claims

The key and monotonic-anchor interfaces are protocols. The test providers are in-memory and do not survive restart or resist a same-user attacker. No Windows service-scoped DPAPI/TPM-backed key provider, protected monotonic anchor, key rotation/revocation, ACL-hardening, restore drill, crash-recovery workflow or owner Windows 11 acceptance exists. HMAC provides integrity, not confidentiality. This extension remains a reference implementation, not a production security boundary.

## Schema version 3 (2026-12-31)

`guardian_audit` gained nullable `runtime_id` and `canonical_action_digest` columns, set together on action starts only. Versions 1 and 2 are migrated in place without back-filling. See `GUARDIAN_ACTION_RECONCILIATION_DESIGN.md`.


## TPM/CNG key custody and anti-rollback feasibility proposal — 2026-12-31

A separate engineering proposal now evaluates a TPM-backed CNG key for wrapping the Guardian integrity key and a TPM 2.0 NV counter as a possible monotonic anchor. It also specifies an anchor-first pending/finalize crash-recovery protocol that preserves the irreversible DISENGAGING rule. A crash after anchor advancement but before the authenticated pending record is durable remains fail-closed and unavailable; the anchor is never rolled back.

See [GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md](GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md). This is a feasibility design only: no production provider is selected or implemented. TBS access, application NV-index provisioning/authorization, actual device TPM capabilities, key DACLs, NV endurance and owner-approved Windows 11 acceptance remain open. `OWNER_REVIEW.md` §H records the approval gates. Production actions remain disabled until a trustworthy anchor is established. The current reference adapter's anchor failure behavior is covered by `test_anchor_advance_then_sqlite_commit_failure_fails_closed` (SQLite COMMIT fails after the in-memory anchor advances) and `test_anchor_response_loss_after_increment_fails_closed_without_retry` (the anchor advances but its response is lost). Both verify that SQLite rolls back and integrity checking rejects the database/anchor mismatch; these use only the in-memory test anchor.

## 2026-12-31 static-review hardening

- The repository now validates the complete non-internal SQLite schema-object allowlist. It rejects triggers, views, virtual tables, unexpected tables/indexes and object type/owner mismatches.
- Schema validation runs during open/migration, on reads, and again inside `BEGIN IMMEDIATE` before state/audit writes. The authenticated subclass repeats validation under its own write lock before creating integrity metadata. This prevents a trigger from changing state or audit rows during a commit and having the authenticated adapter calculate a valid HMAC over the trigger-modified rows.
- The unauthenticated `SQLiteGuardianRepository` refuses databases containing `guardian_integrity`; authenticated databases must be opened through `AuthenticatedSQLiteGuardianRepository`.
- The repository checks database identity and existing schema objects before changing journal mode, then verifies that SQLite actually selected DELETE/rollback-journal mode. Backup and restore validation use the same schema-object allowlist.
- These checks are structural hardening, not a filesystem security boundary. They do not replace restrictive Windows ACLs, reparse-point protection, production key custody, an independently protected monotonic anchor, anti-rollback acceptance tests, or owner Windows 11 validation.

## 2027-01-02 — Read-only capability inventory contract

Added `guardian/storage_capabilities.py` and `tests/test_guardian_storage_capabilities.py` as the first, non-machine-changing step in the proposal's implementation sequence.

The pure evaluator accepts a typed inventory report and checks:
- Windows 11 product identity plus build number, explicit resolution of the exact owner-approved `NT SERVICE\\JARVISGuardian` service SID, and the TPM's presence/readiness.
- Exact Microsoft Platform Crypto Provider identity, TPM 2.0, hardware-backed and persistent machine-key capability, non-exportability, key security-descriptor support, service-SID key ACL verification and silent unwrap.
- TPM NV counter support, `TPMA_NV_NO_DA`, non-orderly semantics, uniformly random 256-bit per-index authorization, read/increment/readback, service identity access, same-user unauthorized-increment denial and endurance review.
- Explicit retained evidence references for every `VERIFIED` observation and a reviewed read-only collection procedure.

The evaluator is deliberately not a Windows inventory collector. It imports no native APIs, runs no TPM/TBS/CNG/DPAPI command and changes no machine state. The report aggregates evidence across separately approved stages: H1 read-only provider/device capability observations; H2 disposable NV-index experiment observations; and H3 production key/ACL provisioning observations. H2/H3 fields must remain `NOT_TESTED` until their distinct owner approvals and experiments exist. `NOT_TESTED`, `UNSUPPORTED` and `FAILED` are blockers. Even a complete report returns only `REVIEW_REQUIRED`; `production_enablement_allowed` is permanently false. The report's read-only/mutation fields are assertions that still require source/provenance review; they are not cryptographic proof.

No target-device inventory has been run. Owner Review §H1 remains NOT APPROVED / NOT RUN. H2 disposable NV-index experimentation and H3 production provisioning remain separately gated. This contract does not implement a key provider, TPM anchor, ACL, first-install flow or anchor-first pending/finalize protocol.

Hosted verification on code/test head `569d0356487d2e4d6a7993d3ebf4b0dd4bca7240d6dee1f8176a17ea57dcaf7b`: safety-core [53317038103](https://github.com/thupra0/JARVIS/actions/runs/53317038103) passed 16/16 Windows jobs (Python 3.11–3.15 × 3); all 15 matrix jobs passed the 1,012-test full suite, focused contract tests and compileall. Full-history Gitleaks [53317038070](https://github.com/thupra0/JARVIS/actions/runs/53317038070) scanned 3,615 commits with no leaks. Hosted Windows Server CI is not owner Windows 11 acceptance.
