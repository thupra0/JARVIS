# JARVIS — Guardian Key Custody and Anti-Rollback Design

- Date: 2026-12-31
- Branch: `work`
- Status: **engineering proposal; not owner-approved production provisioning**
- Scope: key custody, key rotation/recovery, and a genuinely non-rollbackable local anchor for the same-user standard-user malware threat model.
- Budget: ₹0; Windows built-in APIs and existing TPM hardware only. No paid cloud dependency.
- Safety boundary: this document does not provision TPM objects, change TPM policy, install a service, elevate, change DACLs, or enable protected actions.

## 1. Executive conclusion

The most plausible local design is:

1. A Guardian service-scoped HMAC key protected at rest by a non-exportable key in the Windows **Microsoft Platform Crypto Provider** (TPM-backed CNG KSP).
2. A TPM 2.0 **NV counter** as the monotonic anti-rollback anchor, accessed through TBS only if the target Windows build, TPM firmware, command policy, index provisioning and per-index authorization are verified.
3. An anchor-first pending/finalize protocol so an interrupted commit can be recovered without decrementing or resetting the TPM counter.

This is a candidate, not a verified production design. The target device's TPM model, firmware, NV capacity, command availability, application-index provisioning path and service-account access have not been established. Windows permits standard users to access TBS on supported versions, so TBS access control itself is not a same-user security boundary. The NV index's TPM authorization and Guardian service isolation must carry that boundary.

**Release disposition:** no production key or anchor provider is selected or implemented. If a trustworthy anchor cannot be provisioned and verified on the target machine, Guardian protected actions remain disabled, as already required by `DECISIONS.md` §13.

## 2. Existing implementation and gap

`guardian/authenticated_sqlite.py` currently defines:

- `GuardianIntegrityKeyProvider.get_key()`
- `GuardianMonotonicAnchor.read()`
- `GuardianMonotonicAnchor.initialize_if_empty()`
- `GuardianMonotonicAnchor.advance()`

The authenticated repository binds a state MAC, audit-chain head and checkpoint digest to a revision. The test providers are in-memory only; they do not survive restart or resist a same-user attacker.

The current `_write_integrity()` path advances the external anchor **inside** the SQLite transaction and before SQLite `COMMIT`. If the TPM/provider advances but SQLite later rolls back or the process crashes before commit, the anchor is ahead of the database. The current implementation deliberately fails closed on that mismatch. This is safe against accepting rollback, but it can permanently block availability without a designed recovery protocol.

The existing `AnchorCheckpoint` stores both a counter and digest. A TPM NV counter stores a monotonic count, not an arbitrary digest. A production counter provider therefore needs a deliberate protocol change; it must not pretend that a normal file or registry value is equivalent to TPM NV state.

## 3. Key custody candidate

### 3.1 Service identity and key location

- Use the separately reviewed Guardian virtual service identity and its service SID. Do not use the interactive user's profile as the trust root.
- Store the wrapped integrity-key envelope and database under a service-only directory. DACLs must grant only the Guardian service SID and SYSTEM the required access; administrators remain outside the same-user threat model but are still privileged.
- Create a persistent **machine-scoped** key in the Microsoft Platform Crypto Provider. Verify that the selected provider is hardware-backed, that the key was created in the TPM, and that it is not exportable. Do not silently fall back to the Microsoft Software KSP or a plaintext file.
- Candidate use: generate a random 256-bit HMAC key, wrap it with a TPM-backed asymmetric key, and persist only the wrapped envelope plus key-version metadata. The Guardian service unwraps it at startup and keeps the plaintext HMAC key only in its isolated process memory while operating. This keeps the current HMAC repository contract viable, but still requires process-memory and service-token acceptance.
- Use a versioned key envelope. Bind the envelope to the repository identity, key version, service identity and schema version using authenticated metadata.

### 3.2 CNG requirements

The CNG provider must be the Microsoft Platform Crypto Provider, not merely a provider with a similar display name. At provisioning and startup:

- Verify the provider's hardware implementation property; reject a software implementation.
- Set a persistent machine key with no private-key export or plaintext-export policy.
- Query `NCRYPT_SECURITY_DESCR_SUPPORT_PROPERTY`. If the provider does not support key security descriptors, fail closed.
- Set and read back `NCRYPT_SECURITY_DESCR_PROPERTY`; only the Guardian service SID and SYSTEM should have the required key access.
- Use silent operations for service startup. Any interactive PIN/UI requirement, unsupported algorithm/property, access failure or unexpected provider selection is a hard failure.
- Verify that the TPM-backed key can perform the required wrap/unwrap operation on the actual device. Do not infer algorithm support from the generic CNG API alone.

Microsoft documents that the Platform Crypto Provider can create TPM-resident keys that are unique to the TPM and configured not to be exportable. CNG also exposes key export-policy and key security-descriptor properties, including a provider capability query. Those APIs do not prove that every TPM/KSP combination supports the exact required operation or DACL behavior; runtime verification remains mandatory.

### 3.3 Rejected shortcuts

- **DPAPI CurrentUser alone:** the interactive user is inside the same-user attacker boundary; user-profile protection is not a substitute for service isolation.
- **DPAPI LocalMachine alone:** it is not a monotonic anti-rollback anchor and does not by itself establish the required service-only key boundary.
- **HMAC key in a user-writable file or database:** a same-user attacker could copy, replace or replay it.
- **Registry timestamp, file counter, SQLite revision, hash chain stored only beside the database, or Windows clock:** all can be rolled back with the database or machine state.
- **Automatic key regeneration:** forbidden. Missing, invalid, inaccessible or changed key material leaves Guardian unavailable/action-disabled.

## 4. Anti-rollback anchor candidate

### 4.1 TPM NV counter, not a software counter

A TPM 2.0 NV index with the counter type is monotonic and may only be updated with `TPM2_NV_Increment`. The TPM initializes a new counter above any counter value previously reported by any NV counter on that TPM. A strict revision anchor should use a non-orderly counter: with `TPMA_NV_ORDERLY` set, the TPM may buffer increments and advance by `MAX_ORDERLY_COUNT` after an unorderly shutdown, which is not an exact one-commit/one-counter mapping. The candidate index should also set `TPMA_NV_NO_DA` (if supported by the target TPM) and use a uniformly random 256-bit index authorization value; this prevents wrong guesses against this index from consuming the TPM's global dictionary-attack lockout budget.

The Windows TPM command profile lists `NV_DefineSpace`, `NV_Increment` and `NV_Read` as included commands; `NV_Extend` is optional. Prefer the counter command for the first candidate and do not depend on NV_Extend unless the actual TPM and Windows profile explicitly support it.

### 4.2 Windows access and provisioning caveats

- Microsoft documents that TBS allows standard users and administrators on Windows 8 and later; command blocking restricts selected commands. The old TBS `SecurityDescriptor` registry setting is obsolete on those versions. Do not attempt to turn TBS into a service-SID ACL boundary by editing that setting.
- Every TBS command must be checked at two levels: TBS transport status and the TPM response code. A successful TBS submission is not proof that the TPM command succeeded.
- `TPM2_NV_DefineSpace` requires owner or platform hierarchy authorization. Windows does not retain the TPM owner password by default from Windows 10 version 1607 onward; it sets a random high-entropy value and discards it. Do not assume the application can retrieve owner authorization or silently provision an application NV index.
- A per-index high-entropy authorization value is required for writes. The service must protect that value using the TPM-backed key envelope and keep it out of ordinary user-readable storage. The exact NV read/write attributes, dictionary-attack behavior, index deletion policy and provisioning authority need a reviewed device-specific design.
- TPM dictionary-attack lockout is a shared availability risk. Microsoft documents TPM 2.0 lockout behavior configured by Windows (32 failed authorization attempts and a 10-minute healing interval). Because standard users can access TBS, a same-user attacker could intentionally submit bad NV authorization attempts. The proposed index should use `TPMA_NV_NO_DA` with a uniformly random 256-bit authorization value, subject to target-device verification; this trades per-index anti-hammering for an authorization secret that is infeasible to guess. Do not rely on global TPM lockout as a security control.
- Standard-user TBS access means a same-user attacker can still submit TPM commands and attempt resource exhaustion. The TPM index authorization must prevent unauthorized increments; TBS scheduling and denial-of-service resistance must be tested. The Guardian service SID alone does not restrict TBS callers.
- NV storage has finite implementation-dependent capacity and endurance. The TCG PC Client TPM profile states that the TPM specification does not define a universal NV lifetime/endurance; temperature, voltage and platform implementation matter. Counter increment rate, TPM wear, NV allocation and error behavior must be measured on the actual device.
- TPM clear, firmware change, motherboard replacement, index deletion/redefinition or missing anchor must be treated as trust-domain loss. Never recreate the index automatically.

### 4.3 Counter protocol

A future provider should expose a monotonic counter, not a mutable value:

- During owner-approved provisioning, define the NV counter with its final attributes and authorization. A newly defined counter is not yet marked written; perform exactly one initialization increment, then read the resulting value C0 and bind C0 as the immutable installation baseline for database revision 0. Do not assume the initial value is zero. If provisioning crashes after that increment but before the authenticated database is initialized, treat the orphaned anchor as a provisioning failure; do not silently reinitialize it.
- Map each authenticated repository revision N to exactly one counter value C0 + N relative to the immutable baseline C0.
- Permit only the expected next increment. If the counter is behind, ahead by more than one, missing, unreadable, redefined or inconsistent with the database revision, fail closed.
- Serialize all anchor writes through one Guardian writer. The provider must handle an ambiguous TBS timeout by reading the counter before deciding whether to retry; never blindly issue a second increment.
- The authenticated database MAC binds the state, audit head and checkpoint digest to the revision. The TPM counter protects that revision from rollback. A TPM counter does not need to store the digest itself if the database MAC is sound and the HMAC key remains service/TPM protected.
- The current `GuardianMonotonicAnchor` protocol and `AnchorCheckpoint` type need redesign before a TPM counter provider is implemented.

## 5. Anchor-first pending / finalize protocol

The order matters for JARVIS's irreversible DISENGAGING state. A design that commits a pending SQLite row **before** advancing the TPM counter is not sufficient: an attacker could roll the database back to the old revision before the counter changes, erasing evidence of a pending DISENGAGE intent. Do not use a prepare-first protocol for this system.

Recommended future protocol:

1. **Validate and calculate:** under a single-writer lock, verify database revision N, the authenticated state/audit chain and TPM counter N. Calculate the complete candidate revision N+1 and checkpoint digest in memory. No side effect is admitted.
2. **Advance the anchor first:** increment the TPM counter exactly once to N+1. Read it back. If the TBS response is ambiguous, read the counter before deciding whether the command succeeded; never blindly increment twice. If the counter remains N, no commit is accepted. If it is anything other than N or N+1, fail closed.
3. **Persist the pending commit:** only after the anchor is confirmed at N+1, commit an authenticated pending record in a separate SQLite transaction. It contains base revision N, candidate revision N+1, full candidate state, audit additions, key version and checkpoint digest. Use the existing FULL synchronous durability configuration.
4. **Finalize:** in a second SQLite transaction, verify the pending record, apply the candidate state and audit rows, write integrity metadata for N+1, remove the pending record, and commit.
5. **Expose success:** only after finalization succeeds may the repository return success to the controller or permit the corresponding side effect.

Crash/recovery matrix:

| Database state | TPM counter | Recovery |
|---|---:|---|
| Committed N, no pending | N | Normal verification |
| Committed N, authenticated pending N+1 | N+1 | Verify pending MAC/digest and finalize N+1 |
| Committed N, no pending | N+1 | Anchor advanced but pending record is missing/rolled back; fail closed |
| Committed N+1, no pending | N+1 | Normal verification |
| Committed N+1, pending N+1 remains | N+1 | Inconsistent with the atomic finalize transaction; fail closed and require review |
| Pending N+1 while anchor remains N | N | Impossible under this ordering; fail closed rather than discarding it |
| Database ahead of anchor, anchor behind, anchor greater than expected, missing or unreadable | Any | Fail closed; no reset or automatic reinitialization |

This ordering deliberately retains one irrecoverable availability window: a crash after the TPM increment but before the authenticated pending record is durably committed leaves the anchor ahead with no recovery payload. The system must remain unavailable/action-disabled and require the separately reviewed recovery procedure. It must never roll back the anchor or automatically resume from the older database.

The anchor increment is the durable commit boundary for an irreversible transition. In particular, DISENGAGING must not be reported as durably accepted until the anchor has advanced and its authenticated pending record is durable. If the anchor cannot be advanced, keep the gate closed and report failure/unavailability; do not silently treat the confirmation as committed. A pending DISENGAGING record at N+1 must be finalized on recovery, never aborted back to FROZEN.

The action gateway must not dispatch a side effect until the repository commit has returned success. The anchor counter protects the revision; the HMAC key binds the state, audit head and checkpoint digest to that revision. The TPM counter does not need to store the digest itself if the database MAC is sound and the HMAC key remains service/TPM protected.

This is a design proposal. It needs crash injection at every boundary, real power-loss testing, SQLite durability review, TPM counter response-loss testing, and proof that the controller does not expose a state transition before the durable commit boundary.

## 6. Rotation and recovery

### Key rotation

- Store a key-version identifier in every authenticated metadata envelope.
- Create the new TPM wrapping key and new random HMAC key without deleting the old key.
- Verify the existing database and audit chain with the old key and current anchor before migration.
- Re-authenticate the complete state/audit history under the new key in a controlled migration, using the same anchor-first pending/finalize protocol. Do not silently reset the anchor or truncate history.
- Create and verify a current authenticated backup. Verify restore against the same anchor.
- Revoke/delete the old TPM key only after the new key, migrated database and required backups are independently verified.
- A missing old key, invalid MAC, failed migration or lost anchor stops the process; no automatic replacement key.

### TPM loss, clear or replacement

A new TPM cannot prove that a local SQLite file is the latest state from the old TPM. A paper copy of the HMAC key alone does not restore the old monotonic counter. Therefore:

- Missing/changed TPM key or anchor means FROZEN/unavailable and all protected actions disabled.
- Preserve the old database and backups as evidence; do not overwrite or initialize them.
- Recovery requires an owner-authenticated, separately reviewed trust-domain reset or an independently maintained external anchor/backup that can prove the latest checkpoint.
- Do not conflate the DISENGAGED master recovery password with storage-key recovery or anti-rollback recovery.
- If no independent evidence can establish the latest state and resolve ambiguous actions, the old runtime is not recoverable to RUNNING.

## 7. Recommended implementation sequence

1. **No machine changes:** add a provider capability inventory and contract tests using fakes. Keep the default assembly disabled.
2. Obtain owner approval for a read-only target-device inventory. Confirm TPM 2.0 presence, manufacturer/model/firmware, Windows TPM provisioning state, Platform Crypto Provider availability, provider properties and TBS version. Do not define, clear, change or write any TPM index.
3. Obtain separate owner approval for a disposable TPM NV-index feasibility experiment. Verify index provisioning authority, `NV_Increment` access from the proposed Guardian service identity, per-index authorization, no-orderly semantics, response parsing, readback and same-user denial. Do not use the production Guardian index.
4. Independently review the key DACL, service process isolation, TBS abuse/DoS model, NV wear and crash protocol.
5. Implement the key provider and anchor only if all required capabilities are verified. No software fallback.
6. Implement anchor-first pending/finalize and crash-injection tests; then run the separately approved Windows 11 acceptance and restore drill.
7. Keep protected actions disabled until independent human security review and owner acceptance.

## 8. Unresolved gates

- Actual TPM presence/model/firmware and NV resource/endurance characteristics on the target laptop.
- A supported owner/platform-authorized application NV-index provisioning path on the target Windows 11 build without retaining or exposing global TPM owner authorization.
- Exact TBS command availability and behavior for the proposed service identity; same-user command flooding and TPM denial-of-service behavior.
- CNG Platform Crypto Provider algorithm, silent-operation and security-descriptor support on the target TPM; verified key DACL and process-memory boundary.
- Key rotation/recovery and the fate of old backups after TPM loss.
- Crash consistency and restore proof for every anchor-first pending/finalize boundary.
- Independent human security reviewer appointment and owner Windows 11 acceptance.

No TPM command, key creation, provisioning, owner-auth change, TBS policy change, DACL change, service installation or owner-machine test was performed during this design work.

## 9. Sources

- [Microsoft — How Windows uses the TPM](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm): Platform Crypto Provider and TPM-resident non-exportable keys.
- [Microsoft — CNG key storage property identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers): export policy, hardware/software provider type and key security-descriptor properties.
- [Microsoft — Using TBS](https://learn.microsoft.com/en-us/windows/win32/tbs/using-tbs): standard-user TBS access on Windows 8 and later; command blocking and obsolete legacy access registry settings.
- [Microsoft — TPM V2.0 command and signal profile](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/tpm-v20-command-and-signal-profile): Windows TPM command profile; NV_Increment is included while NV_Extend is optional.
- [Microsoft — Manage TPM lockout](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/manage-tpm-lockout): Windows TPM 2.0 dictionary-attack lockout behavior and recovery.
- [Microsoft — Change the TPM owner password](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/change-the-tpm-owner-password): Windows 10 version 1607 and later does not retain the TPM owner password by default.
- [Trusted Computing Group — TPM 2.0 Part 3: Commands](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-3-Commands-01.38.pdf): NV counter semantics, initialization, ORDERLY behavior, NV authorization and increment semantics.
- [Trusted Computing Group — PC Client Platform TPM Profile 1.07, Revision 28 (draft, 2025-12-08)](https://trustedcomputinggroup.org/wp-content/uploads/PC_Client_Specific_Platform_TPM_Profile_for_TPM_2p0_v1p07_rc1_121225_d871303e68.pdf): NV storage capacity and implementation-dependent endurance caveats.

**Disposition:** viable design direction identified, but no production key/anchor provider is selected. Guardian remains NOT PRODUCTION-READY and protected actions remain disabled.
