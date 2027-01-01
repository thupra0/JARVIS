# Guardian Registry Anchor Backend and Protocol Adapter Review — 2027-01-01

## Scope

This successor slice now contains two layers:

1. `WindowsRegistryAnchorStore`, a Windows HKLM byte-CAS backend ported from the historical prototype.
2. `RegistryAnchorProtocolAdapter`, which encodes/decodes the fixed-width checkpoint and implements the current `GuardianMonotonicAnchor` protocol over that backend.

The old prototype was not merged or rebased. Only this bounded implementation slice was ported onto the current PR branch.

## Native registry backend

`guardian/windows_registry_anchor.py`:

- Opens an already-provisioned HKLM key under `SOFTWARE\\JARVIS\\Guardian\\...`; it never creates keys or changes ACLs.
- Requests only query/set/read-control rights and the 64-bit registry view.
- Requires a random, provisioned `Global\\JARVISGuardianAnchor-<32 lowercase hex>` mutex name stored as REG_SZ.
- Requires a caller-supplied security-descriptor inspector and rejects descriptors unless they report a protected DACL, exactly the expected two principals, exactly two ACEs, exact masks and an allowed owner.
- Serializes cross-process operations with a bounded named-mutex wait.
- Accepts an abandoned mutex only so the authenticated SQLite repository can compare/reconcile the anchor with the signed database snapshot; it does not infer recovery success.
- Writes the REG_BINARY checkpoint, calls `RegFlushKey`, and reads the value back before reporting CAS success.
- Poisons the store after uncertain mutex ownership/release, invalid data, flush errors or readback mismatch.
- Retains failed native handles and permits explicit retry during cleanup.
- Never provisions the key, sets ACLs, creates a production mutex in advance, or changes machine state.

### Corrected historical defect

The historical prototype referenced undefined `MUTEX_ALL_ACCESS` when building the maintenance ACE and granted a broader mask than the verifier accepted. The port now uses `MUTEX_ACCESS_REQUIRED` for both the Guardian service SID and maintenance SID. A pure test pins the exact generated SDDL.

## Typed adapter and record format

The current authenticated SQLite adapter expects:

- `read() -> AnchorCheckpoint | None`
- `initialize_if_empty(counter, digest) -> bool`
- `advance(expected_counter, new_counter, digest) -> bool`

The byte-CAS backend exposes `read_anchor() -> bytes | None` and `compare_and_swap(expected_bytes, replacement_bytes) -> bool`. The protocol adapter encodes a fixed-width versioned record: magic/version, an 8-byte big-endian counter bounded to SQLite's signed 64-bit range, and exactly 32 digest bytes.

- Initialization is one CAS from `None`.
- Advancement is exactly one counter step.
- CAS compares the exact previously-read bytes under the backend's cross-process lock.
- A stale/concurrent writer returns `False`; it is never overwritten.
- Malformed records, unknown versions, invalid inputs, backend exceptions and malformed backend results fail closed.

## Tests added

- `tests/test_guardian_registry_anchor_adapter.py`: protocol encoding, initialization, exact-step advancement, stale/concurrent CAS, malformed records, input validation and backend error cases.
- `tests/test_guardian_windows_registry_anchor.py`: fake-API registry backend tests for minimal access, ACL masks/principals/owner, mutex-name validation, bounded REG_BINARY values, CAS/flush/readback, mutex timeout/abandonment/release failures, poisoned state, cleanup retry and typed-adapter integration.

These tests use fake registry/mutex APIs. They do not create or modify a real registry key or mutex.

## Explicit production limitations

The backend is not production-wired. A strict `WindowsSecurityDescriptorInspector` now parses self-relative Windows descriptors, rejects null/defaulted DACLs and owners, rejects deny/inherited/unsupported ACEs, extracts exact allow masks and checks duplicate principals. The backend uses this native inspector by default on Windows, while tests may inject a fake inspector. Its native parser has Windows-only tests that build synthetic descriptors; these are not registry provisioning tests. The HKLM key, owner, DACL, service SID, maintenance SID and random mutex value must be provisioned by a separately reviewed installer/maintenance flow. No such installer exists in this slice.

The backend's use of `RegFlushKey` plus readback is a necessary durability measure, not proof against all storage rollback, power-loss or firmware/TPM failure scenarios. The TPM-backed anchor/key-custody design and acceptance gates remain separate and unresolved. Registry ACL correctness and actual service identity access have not been tested on the owner's Windows 11 machine.

The historical CNG signer remains separate: its ECDSA API does not implement the current HMAC `GuardianIntegrityKeyProvider.get_key() -> bytes` contract. No key-export workaround is proposed.

No service installation, elevation, registry/DACL change, TPM operation, protected action or owner-machine test was performed. Guardian remains NOT PRODUCTION-READY.

## Validation status

Hosted Windows safety-core workflow [53136376451](https://github.com/thupra0/JARVIS/actions/runs/53136376451) passed 13/13 jobs across Python 3.11–3.14, three repetitions each. Inspected Python 3.13 run 1/3 passed 1,030 full-suite tests, including both native descriptor-inspector tests, registry backend tests, compileall and the Job Object/AppContainer/SCM probe steps. Full-history secret scan [53136376493](https://github.com/thupra0/JARVIS/actions/runs/53136376493) passed on the same final head `960ba8bc2ebcb5f1d4d0e95abe7692f5346e102e1b2498a0d552f54e81d22f19`. No local tests were run. The native descriptor tests use synthetic descriptors; no native HKLM key, mutex or installed service was exercised.


## Limited-access mutex handle correction

The native adapter now uses `CreateMutexExW` with `MUTEX_ACCESS_REQUIRED` as `dwDesiredAccess` for both creation and opening. This avoids the previous CreateMutexW/full-access-handle then OpenMutexW/close downgrade sequence, which could leak a full-access handle if the close failed. A hosted-Windows native test creates a Local mutex with synthetic SIDs, inspects the resulting protected DACL and exercises wait/release through the limited-access handle. This still does not validate the actual service token's default owner or provisioned machine-wide mutex.


## Limited-access handle verification

The hosted native mutex test additionally reapplies the same descriptor with `SetKernelObjectSecurity` through the returned handle and asserts `ERROR_ACCESS_DENIED`. This verifies that the `CreateMutexExW` handle does not have `WRITE_DAC`, while the existing test confirms it can read the descriptor, wait and release. The test uses a disposable Local mutex and synthetic SIDs only.

Final code/test head `06b0285645cee52e5a7120aba050284edb02589cd2ef94ca20d1ed6e1d4c954c` passed hosted Windows safety-core run [53138597337](https://github.com/thupra0/JARVIS/actions/runs/53138597337), 13/13 jobs. Inspected Python 3.13 run 1/3 passed 1,031 full-suite tests. Full-history secret scan [53138597340](https://github.com/thupra0/JARVIS/actions/runs/53138597340) passed.
