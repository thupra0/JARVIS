# Guardian Authenticated Persistence and Anti-Rollback Design

**Status:** selected design direction; no production CNG key or registry-anchor adapter exists.  
**Authority:** owner-delegated decisions in DECISIONS.md §12.6.  
**Threat model:** same-user standard-user malware is in scope; local administrator and kernel compromise are out of scope.  
**Budget:** Windows CNG/KSP, SQLite and registry APIs only.

## 1. Security objective

SQLite provides transactional consistency, compare-and-swap and crash recovery mechanics. It does not by itself prove who wrote a row, detect a valid old database restored over a newer one, or protect its path from another same-user process. Production Guardian therefore requires two independent protections:

1. authenticated, ordered state/audit records signed by a Guardian-owned private key protected by Windows CNG/KSP; and
2. a separate machine-local monotonic revision/digest anchor in an HKLM registry key whose DACL excludes the ordinary user and permits only the Guardian service SID plus the narrowly scoped maintenance identity.

The local administrator/kernel are outside the current threat model and may be able to take ownership or roll back machine state. Do not claim protection against them.

## 2. Selected cryptographic record format

Use ECDSA P-256 with SHA-256 through CNG for the initial record-signing prototype.

Each committed state record contains:
- record schema version;
- monotonically increasing database revision;
- Guardian state, state epoch and runtime ID;
- canonical timestamp/sequence metadata;
- previous audit-chain digest;
- current audit-chain digest;
- signing-key identifier;
- signature over the canonical, length-delimited record bytes.

Each audit event contains:
- monotonically increasing sequence number;
- event type, Guardian state, state epoch and original action epoch where applicable;
- request/operation identifiers and bounded reason code;
- previous event digest;
- current event digest;
- signing-key identifier and signature.

Canonical encoding must reject unknown fields, invalid Unicode, duplicate keys, overlong values, invalid enums, negative counters, overflow and trailing bytes. Do not sign JSON whose serialization rules are not fixed. Use a versioned binary or rigorously canonical format.

The private signing key must never be exported to Python or written beside the database. Guardian asks CNG/KSP to sign a digest through the key handle. Public key material and key identifier may be stored in the protected provisioning record.

## 3. Key storage

Preferred provider: Microsoft Platform Crypto Provider backed by TPM, when the target device supports it and Windows 11 tests verify the behaviour. Fallback: Microsoft Software Key Storage Provider with an explicit security descriptor restricting the key container to the Guardian service SID and the owner-authorized maintenance identity.

- Use a non-exportable private signing key where the provider supports that property.
- Verify provider support for key security descriptors; do not assume every KSP honours the same properties.
- Query and verify the actual key-container DACL after provisioning.
- Guardian must be unable to export the private key through the ordinary runtime interface.
- Maintenance key rotation is an audited operation. Keep old public keys available only for validating historical records; old private keys are retired after the migration/recovery policy is satisfied.
- If the required KSP, algorithm, ACL or non-exportability property is unavailable, fail closed. Do not fall back to a plaintext file, environment variable, DPAPI machine blob accessible to all users, or key embedded in source.

## 4. Monotonic anchor

Store one bounded binary value under a protected HKLM key, containing:
- anchor schema version;
- highest committed Guardian database revision;
- Guardian runtime ID;
- state-record digest;
- audit sequence;
- audit-chain head digest;
- key identifier.

The registry key DACL must grant write access only to the Guardian service SID and the owner-authorized maintenance identity. The ordinary interactive user receives no write access. Verify the effective DACL after installation and test standard-user read/write attempts. Do not assume the key is protected merely because it is under HKLM.

The anchor is not a distributed transaction with SQLite. Use this fail-closed commit protocol:

1. Construct and sign the next state record and audit event.
2. Commit both to SQLite in one transaction using BEGIN IMMEDIATE and revision compare-and-swap.
3. Atomically replace the single registry anchor value with the new revision and digests.
4. Only after the anchor update succeeds may the controller treat the commit as durable and continue with any action gate opening.

If Guardian crashes after step 2 but before step 3, SQLite is ahead of the anchor. Startup detects the mismatch and remains unavailable/FROZEN. If the registry update fails, Guardian closes the action gate and refuses further protected work. Never roll the anchor backwards to match the database.

## 5. Startup verification

Before the controller becomes available:

1. Open the protected CNG key and verify its key identifier/provider/ACL expectations.
2. Read the anchor from HKLM and validate its schema and bounded fields.
3. Open SQLite read-only first; run SQLite integrity/schema checks.
4. Verify every record needed to reconstruct current state and the audit chain, including signatures, sequence continuity and previous-digest links.
5. Compare the database's final revision, runtime ID, state digest, audit sequence and chain head with the registry anchor.
6. Reject any rollback, gap, duplicate sequence, missing event, invalid signature, stale key ID, anchor mismatch or missing key.
7. If all checks pass, only then apply the already-approved startup rule: prior RUNNING/FROZEN becomes a new FROZEN runtime; interrupted DISENGAGING remains blocked; DISENGAGED remains terminal for ordinary startup.

A missing database with a nonempty anchor, an empty database with a populated anchor, or a database ahead/behind the anchor is not a first install. It is an integrity failure requiring maintenance review.

## 6. Backup and recovery

- Backups are authenticated snapshots, not authority to lower the current anchor.
- Restoring an older backup must produce an anchor mismatch and fail closed.
- Do not automatically restore a backup, reset the anchor, delete records or create a fresh RUNNING state.
- Owner-authorized maintenance may inspect candidate backups and process state, but it cannot declare old actions completed from worker markers alone.
- Recovery may create a new FROZEN runtime only after independent evidence establishes that all required prior processes and external resources are safe. If that cannot be established, retain a blocked/incomplete status.
- Anchor reset or key replacement requires a separately audited owner-authorized maintenance ceremony and explicit evidence that the old state cannot safely be resumed.

## 7. Required tests

### Pure/synthetic
- canonical record serialization and signature verification;
- tampered state, event, chain digest, sequence and key identifier;
- deletion, insertion, reordering and duplication of audit rows;
- SQLite rollback to a valid older snapshot;
- database ahead of anchor, anchor ahead of database and missing anchor;
- crash injection between SQLite commit and registry anchor update;
- failed signature, unavailable KSP, key rotation and retired-key validation;
- backup restore and no automatic rollback repair.

### Windows 11 integration
- TPM Platform Crypto Provider availability and signing;
- Software KSP fallback, key non-exportability and key-container DACL;
- service SID access and standard-user denial for the key container;
- HKLM anchor DACL and standard-user write denial;
- registry value atomic replacement and crash/reboot consistency;
- real Guardian service startup fails closed on every mismatch;
- maintenance recovery audit and new-FROZEN initialization.

## 8. Microsoft references

- CNG Key Storage Providers, including Microsoft Software and Platform Crypto Providers: https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers
- NCryptCreatePersistedKey: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey
- NCryptFinalizeKey: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfinalizekey
- CNG key storage architecture and key isolation: https://learn.microsoft.com/en-us/windows/desktop/SecCNG/key-storage-and-retrieval
- CNG key security descriptor property: https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers

## 9. Implementation status

The repository now has three offline foundations: canonical signed-record codecs/verifier, an authenticated SQLite reference repository, and a Windows HKLM anchor adapter for an already-provisioned key. The CNG signer can open an existing key but does not provision it or validate provider-specific ACE access masks. The HKLM adapter verifies descriptor principals but does not validate registry/mutex access masks. These pieces are not yet integrated with GuardianController and do not constitute production persistence.

No owner HKLM key, registry DACL, CNG key, service or privilege has been provisioned or changed. The anchor protocol has a fake in-memory implementation for tests and a Windows registry adapter with fake Win32 tests. Production use remains blocked on owner-approved provisioning, exact ACL rights, real restricted service/maintenance tokens, crash/power-loss and backup recovery, Windows 11 acceptance and independent review. Keep protected actions disabled.


## 2026-12-14 — Canonical authenticated persistence codec/verifier prototype

- [x] Add `guardian/authenticated_records.py` with domain-separated canonical binary formats for audit events, state records and monotonic anchors.
- [x] Add strict bounded decoders that reject unsupported schema versions, unknown state/event values, invalid optional flags, non-ASCII identifiers, truncation, overlong fields and trailing bytes.
- [x] Add SHA-256 record digests and an ordered audit-chain verifier that checks sequence continuity, previous-digest links, event digests and per-record signatures.
- [x] Bind the signed state record to the exact audit sequence, previous audit digest and current audit head.
- [x] Add a monotonic-anchor verifier that requires exact revision, runtime ID, state digest, audit sequence/head and key ID equality. Missing or mismatched anchors fail closed; there is no repair or rollback path.
- [x] Add tests for key rotation across audit events, tampering, signature failure, sequence gaps/duplicates/reordering, broken digest links, anchor rollback/advance, unknown keys, malformed encodings and empty first-install audit state.
- [x] Latest code-head run [49312046112](https://github.com/thupra0/JARVIS/actions/runs/49312046112): **17/17 jobs passed**; Python 3.15 full suite **769 tests**, repository-wide compile passed, and the real standard-user AppContainer Guardian/Executor E2E red-team remained green.

### Explicit limits
The test signer is an HMAC test double only. No production CNG ECDSA-P256 key provisioning/rotation, protected HKLM monotonic-anchor DACL, crash-consistency recovery or Windows 11 acceptance is implemented by this codec. The separate reference SQLite repository and registry anchor adapter are documented below. It is a pure canonical-format and verification foundation; it must not be used as authoritative production persistence until those adapters and acceptance tests exist.


## 2026-12-14 — CNG key ACL principal-policy foundation

The CNG signer now requires an explicit maintenance SID whenever protected ACL verification is enabled. Its principal check requires:
- a valid, distinct Guardian service SID and maintenance SID;
- a protected, non-defaulted DACL with exactly two simple allow ACEs;
- exactly those two SIDs, with the key owner equal to one of them;
- no implicit SYSTEM/Administrators exception. SYSTEM is accepted only if it is explicitly supplied as the owner-authorized maintenance SID.

The signer reports key_acl_principals_verified, deliberately not key_acl_verified. The Windows descriptor inspector parses ACE type/flags and principal SIDs, but does **not** validate ACE access masks. Microsoft documents NCRYPT_SECURITY_DESCR_PROPERTY and standard Windows access rights, but does not publish an authoritative generic mapping for persisted-key ACE masks across KSPs. We therefore do not assume file-object mapping or claim that this check proves signing-only access, prevents WRITE_DAC/WRITE_OWNER, or prevents key deletion/ACL modification.

The production CNG key-ACL gate remains open until the exact Microsoft Platform Crypto Provider and any permitted Software KSP access-mask behavior is established and tested on Windows 11 with the actual service and maintenance tokens. No key is provisioned or used as authoritative production persistence by this principal-only check.

The pure policy tests are in tests/test_guardian_windows_cng_policy.py and are included in the focused Guardian smoke suite.

References:
- [Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) — NCRYPT_SECURITY_DESCR_PROPERTY and key usage/export properties.
- [Standard Access Rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights) — DELETE, READ_CONTROL, WRITE_DAC and WRITE_OWNER.
- [CNG Key Storage Providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) — provider differences and TPM-backed Platform Crypto Provider.


## 2026-12-14 — Authenticated SQLite repository reference adapter

guardian/authenticated_sqlite_repository.py now implements the GuardianRepository contract using the authenticated record codec and an injected GuardianMonotonicAnchorStore compare-and-swap interface.

Implemented:
- Dedicated SQLite application ID/schema version and bounded tables for one state record and ordered audit records.
- Full signed state/audit-chain/anchor verification on reads; bounded audit history; strict SQLite column-type and length checks.
- Explicit first-install initialization to FROZEN only. Existing state, audit history or anchor is never silently adopted or repaired.
- Optimistic revision checking, BEGIN IMMEDIATE, then complete re-verification of state, audit chain and anchor after taking the write lock.
- SQLite commits first, followed by external anchor compare-and-swap. Failed/ambiguous anchor updates poison the repository and leave a mismatch that fails closed.
- in-transaction full read verifies before SQLite COMMIT exact committed state, audit sequence and head digest before success is returned. Trigger-induced record tampering cannot be reported as a successful commit.
- Audit-tail reads and reconstruction of unresolved action IDs from start/completion/abort events.

The test suite covers first-install, signed commit, stale revision, unresolved-action reconciliation, anchor loss/rollback/CAS failure, state/audit/anchor tampering, malformed SQLite storage types, bounded history, malicious SQLite triggers and concurrent repository writers.

### Explicit limits
This remains an offline reference adapter. GuardianMonotonicAnchorStore is only a protocol; tests use an in-memory anchor. No protected HKLM anchor implementation, Windows registry ACL, atomic durable anchor CAS, production CNG key provisioning, key access-mask verification, protected database-file DACL, backup/restore acceptance, crash/power-loss testing, GuardianController wiring or owner Windows 11 acceptance exists. The test signer is synthetic HMAC. Do not treat this adapter as authoritative production persistence.


## 2026-12-14 — CNG key ACL principal-policy foundation

The CNG signer now requires an explicit maintenance SID whenever protected ACL verification is enabled. Its principal check requires a valid, distinct Guardian service SID and maintenance SID; a protected DACL with exactly two simple allow ACEs; exactly those two SIDs; and an owner equal to one of them. SYSTEM is not implicitly trusted and is accepted only if explicitly configured as the maintenance SID.

The signer reports key_acl_principals_verified, deliberately not key_acl_verified. The Windows descriptor inspector parses ACE type/flags and principal SIDs, but does **not** validate ACE access masks. Do not claim that this proves signing-only access, prevents WRITE_DAC/WRITE_OWNER, or prevents key deletion/ACL modification. The production CNG key-ACL gate remains open until provider-specific access-mask behavior is established and tested on Windows 11 with the actual service and maintenance tokens.

Pure policy tests are in tests/test_guardian_windows_cng_policy.py and included in the focused Guardian smoke suite. The CNG signer is not yet provisioning keys and is not authoritative production key custody.

References:
- [Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) — NCRYPT_SECURITY_DESCR_PROPERTY and key usage/export properties.
- [Standard Access Rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights) — DELETE, READ_CONTROL, WRITE_DAC and WRITE_OWNER.
- [CNG Key Storage Providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) — provider differences and TPM-backed Platform Crypto Provider.

## 2026-12-14 — Authenticated SQLite prototype hosted validation

Hosted Windows run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937) passed **17/17 jobs**. The focused Guardian smoke passed **187 tests** and the full JARVIS suite passed **833 tests** on Python 3.15 run 3/3. All 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.

The authenticated SQLite tests use a synthetic HMAC signer and in-memory anchor store. This is not validation of CNG, HKLM, Windows registry ACLs, power-loss behavior or owner Windows 11 acceptance.


## 2026-12-14 — Protected HKLM anchor adapter prototype

guardian/windows_registry_anchor.py now provides a WindowsRegistryAnchorStore implementing the anchor-store CAS protocol:
- Opens only an already-provisioned HKLM subkey below SOFTWARE/JARVIS/Guardian; it never creates the key or changes its ACL.
- Requires a protected key descriptor with exactly the configured Guardian service SID and a distinct maintenance service SID as principals and a trusted owner.
- Reads a random Global mutex name from a protected REG_SZ value, creates/opens that named mutex with only SYNCHRONIZE and MUTEX_MODIFY_STATE rights for those two service SIDs, and rechecks the kernel-object descriptor.
- Serializes read/CAS operations across processes with WaitForSingleObject; accepts WAIT_ABANDONED only so the repository can reconcile the database/anchor pair and fail closed on mismatch.
- Writes a bounded REG_BINARY anchor, calls RegFlushKey, and reads the value back before returning success.
- Retains failed mutex handles for explicit close retry; unexpected wait/release/flush/readback failures poison the store.

The maintenance identity is constrained to a distinct NT SERVICE SID, not an interactive user SID, so same-user malware does not inherit mutex or anchor write access. Tests use a fake Win32/registry API and include repository integration; no real registry key is created or modified.

### Explicit limits
This remains an adapter prototype, not installed production persistence. The registry and mutex descriptor checks currently validate owner/principal structure but do not validate registry-specific ACE access masks. The new mutex SDDL grants only the rights needed to wait and release, but an existing mutex is not mask-verified. The installer/provisioning path, exact registry-key and mutex rights, actual service/maintenance tokens, protected key DACL creation, Windows 11 acceptance, power-loss/crash testing and independent review remain open. No HKLM key, registry value, service or privilege was created or changed on an owner machine.
