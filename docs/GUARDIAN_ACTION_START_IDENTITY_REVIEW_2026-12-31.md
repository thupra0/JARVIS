# Guardian action-start identity change — independent static review

- Repository: `thupra0/JARVIS`
- Branch: `work`
- Exact snapshot reviewed: `1b142f6cd36c6bfa7a7833304b4a0d3eb454807cb088fc1b8a83936fa38f15df`
- Review date: 2026-12-31
- Scope: Claude's SQLite schema v3 action-start identity change only.
- Review type: static source/diff review plus inspection of hosted CI metadata/logs. This is not an independent human security review or owner-machine acceptance.

## Files inspected

- `guardian/contracts.py`
- `guardian/controller.py`
- `guardian/sqlite_repository.py`
- `guardian/authenticated_sqlite.py`
- `tests/test_guardian_authenticated_sqlite.py`
- `tests/test_guardian_sqlite_repository.py`
- `docs/GUARDIAN_ACTION_RECONCILIATION_DESIGN.md`
- `docs/GUARDIAN_STORAGE_DESIGN.md`
- `NEXT_ACTIONS.md`, `PROJECT_STATUS.md`, `SESSION_LOG.md`, `AGENTS.md`
- Commit diff for `1b142f6`

## Change reviewed

Claude's commit adds nullable `runtime_id` and `canonical_action_digest` columns to SQLite audit schema v3. `AuditEvent` requires the pair together, validates the runtime identifier and SHA-256 digest shape, and permits these fields only on `ACTION_START_REQUESTED`. `GuardianController.start_authorized_action()` records its current runtime ID and the request digest on the durable start event. The authenticated audit MAC includes either field when present.

The v1/v2 migration adds the columns without back-filling old rows. Null identity fields are omitted from the canonical MAC payload, preserving the prior authenticated representation of legacy rows. New identity fields are covered by the MAC.

## Review observations

1. **Legacy MAC preservation is explicitly tested.** `test_schema_v2_migration_preserves_existing_authentication` migrates a populated authenticated v2 database and verifies it after reopening.
2. **Tampering is detected.** Tests mutate or remove either new identity field and expect audit-chain authentication failure.
3. **New identity survives reopen.** The authenticated repository test writes an action-start record, reopens the database, and checks runtime ID and digest.
4. **Input identity is not proof of successful dispatch.** The digest is the digest presented in the start request. The action registry may still reject that request. This is acceptable as a record of the attempted start boundary, but reconciliation must not infer that the side effect ran.
5. **The integration remains incomplete.** There are still no typed durable reconciliation authorization/disposition events, no atomic repository reconciliation operation, and no startup reconstruction keyed by the full action identity. Pending-action correlation remains epoch + request ID. The in-memory reconciliation journal is not production-wired.
6. **Legacy starts remain unresolved.** Old records with null runtime/digest are not guessed or back-filled. This is the safe migration choice; they must remain blocked until a separately reviewed human-led recovery path exists.
7. **No production claim follows.** Test key/anchor providers remain in-memory abstractions. Service-scoped key custody, a genuinely non-rollbackable anchor, Windows ACLs, trusted human display/input, native Session 0 acceptance, owner Windows 11 acceptance and independent human security review remain open.

No confirmed defect was found in the narrow schema-v3 change during this static review. This is not a claim that the authenticated repository or Guardian as a whole is production-secure.

## Hosted evidence inspected

- Safety-core run [52911094056](https://github.com/thupra0/JARVIS/actions/runs/52911094056): **12/12 Windows/Python matrix jobs passed** (Python 3.11–3.14, three repetitions each). A representative job log reports **925 full-suite tests passed**, compileall succeeded, the Windows Job Object supervisor adapter and six failure-path harness tests passed, and hosted AppContainer identity/access/pipe/launch probes passed.
- Full-history secret scan [52911094102](https://github.com/thupra0/JARVIS/actions/runs/52911094102): completed successfully; Gitleaks job passed.

These are hosted runner results, not tests on the owner's laptop. The Windows probes are CI-hosted evidence and do not replace owner-approved local acceptance.

## Disposition / next work

- Accept the schema-v3 action identity addition as a useful prerequisite, subject to normal branch review.
- Continue with typed reconciliation audit events and an atomic authenticated repository append/CAS design. Preserve one-action/one-authorization semantics, exact runtime + epoch + request + operation + digest binding, no retries, append-only history, and fail-closed behavior.
- Keep reconciliation unavailable until the separate trusted human-control/display/input path and trusted worker/descendant evidence are available.
- Do not install the service, elevate, change DACLs, run owner-machine native stages, enable protected actions, access ERP, or merge to `main`.

