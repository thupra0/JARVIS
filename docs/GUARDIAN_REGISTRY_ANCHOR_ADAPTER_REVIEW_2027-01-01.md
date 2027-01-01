# Guardian Registry Anchor Protocol Adapter Review — 2027-01-01

## Scope

This successor slice adds a narrow adapter from the historical byte-oriented compare-and-swap (CAS) backend contract to the current `GuardianMonotonicAnchor` protocol used by `AuthenticatedSQLiteGuardianRepository`.

It does not port the historical Windows registry API implementation, provision HKLM keys, change registry ACLs, install a service, or enable protected actions.

## Current interface

The current authenticated SQLite adapter expects:

- `read() -> AnchorCheckpoint | None`
- `initialize_if_empty(counter, digest) -> bool`
- `advance(expected_counter, new_counter, digest) -> bool`

The historical registry prototype exposes `read_anchor() -> bytes | None` and `compare_and_swap(expected_bytes, replacement_bytes) -> bool`. The new `RegistryAnchorProtocolAdapter` bridges these contracts without pretending the old native backend is already compatible.

## Encoding and invariants

The adapter uses one fixed-width, versioned binary record:

- versioned magic prefix;
- unsigned 8-byte big-endian counter, restricted to SQLite's signed 64-bit range;
- exactly 32 digest bytes.

The adapter rejects malformed lengths, unknown versions, invalid counters, and invalid digest inputs. It never synthesizes a checkpoint for a missing anchor.

- Initialization is a single CAS from `None`.
- Advancement must be exactly one counter step.
- The backend must compare the exact previously-read bytes atomically across processes.
- A stale counter or concurrent writer returns `False`; it is never overwritten.
- Backend errors and malformed backend results fail closed.

## Tests added

`tests/test_guardian_registry_anchor_adapter.py` covers encoding round-trip, empty reads, first initialization, no overwrite, exact counter advancement, stale counter rejection, counter skip/rewind rejection, concurrent CAS conflict, corrupt/unknown record rejection, backend read/write failures, malformed backend results and strict input types.

## Explicit limitations

The backend is a protocol dependency, not a production implementation. It must provide:

1. cross-process atomic compare-and-swap;
2. durable persistence before returning success;
3. verified ownership and least-privilege ACLs;
4. fail-closed behavior on lock, flush and readback failures.

This adapter itself does not prove those properties, does not prevent rollback of the backend's storage medium, and is not wired into Guardian startup or production service composition.

The historical CNG signer remains a separate issue: its ECDSA signer API does not satisfy the current HMAC `GuardianIntegrityKeyProvider.get_key() -> bytes` contract, and the current `work` branch has no `WindowsCngApi`/NCrypt implementation. No key-export workaround is proposed.

## Validation status

Hosted CI and full-history secret scanning must pass on this exact branch head before this slice is considered ready for review. No local tests or native Windows registry tests were run. No owner-machine registry state was changed.
