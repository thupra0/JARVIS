# JARVIS — Authenticated Bounded Guardian Audit Archival Design

- Date: 2027-01-02
- Base: `work` at `090c82f0b9b35979d2ff584ef4bf5313989d3711bb7dd41964249853951cc06a`
- Status: **engineering design proposal for Issue #36; not approved for implementation or production**
- Budget: ₹0; built-in Windows and Python/SQLite only.
- Security posture: Guardian remains fail-closed; default operation registries remain empty; protected actions remain disabled.

## 1. Problem and constraints

PR #35 reconstructs durable action-start and reconciliation history from the authenticated SQLite audit chain. Its bounded reader currently rejects more than 8,192 relevant audit events or more than 4,096 unresolved action identities. This prevents silent truncation but makes a legitimate long-lived installation unavailable once either bound is exceeded.

The archive must reduce the active SQLite history read at startup without erasing the security meaning of prior events. In particular:

- Every original audit event must remain recoverable and independently verifiable.
- Every unresolved action identity must remain an operational blocker until trusted terminal evidence is accepted. Administrative APPROVED/DENIED reconciliation is not terminal evidence.
- `OUTCOME_UNKNOWN` remains unresolved.
- Archive compaction must never change the action identity tuple, authorize an action, clear an in-flight registry entry, or prove process termination.
- Database, archive, checkpoint, key, and anti-rollback state must be treated as one trust domain.
- Missing, corrupt, stale, rolled-back, truncated, duplicated, reordered or partially committed data must never be silently accepted.
- Startup memory and work must have explicit bounds. The unresolved-action set remains separately bounded; compaction is not permission to discard unresolved items.
- No TPM commands, service installation, elevation, registry/DACL changes, production key provisioning or owner-machine tests are included.

## 2. Current implementation facts

On `work`, `guardian/authenticated_sqlite.py` computes a keyed state MAC, streams the complete `guardian_audit` table to compute an HMAC chain head, and binds state MAC, audit head and revision into a checkpoint digest. It then advances the external monotonic anchor before the surrounding SQLite transaction commits. A failure after anchor advancement deliberately leaves a mismatch that fails closed.

The current `AnchorCheckpoint` contains both a counter and digest. The TPM NV-counter candidate in `docs/GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md` stores only a monotonic count; the current protocol therefore needs redesign before a TPM implementation.

PR #35's bounded history reader is a separate consumer of authenticated audit history. Its unresolved-action reconstruction and reconciliation semantics must be preserved exactly. This proposal does not change either implementation.

## 3. Proposed data model

The proposal separates three things that must not be conflated:

1. **Active audit tail:** a bounded set of recent SQLite audit rows after the last committed archive boundary.
2. **Archived event segments:** append-only, immutable-by-policy segments containing the exact original canonical audit events. Archival is relocation, not deletion of history.
3. **Authenticated compaction checkpoint:** a small, authenticated summary that binds the archive prefix, active-tail boundary, complete unresolved-action set, and current repository revision.

A versioned checkpoint should contain at least:

- repository UUID and archive format/schema versions;
- integrity-key version;
- repository revision and TPM counter value/baseline mapping;
- first and last archived audit sequence, archived event count and committed archive byte length;
- cumulative archive root and the prior checkpoint digest;
- final original audit-chain MAC at the archive boundary;
- the active-tail starting sequence and predecessor MAC;
- the complete bounded unresolved-action identity set, using the exact tuple already required by PR #32/#35: runtime ID, original action epoch, request ID, operation ID and canonical action digest;
- any durable reconciliation dispositions, kept separate from unresolved operational status;
- a checkpoint MAC with a domain-separated format/version tag.

The archive segment format should be deterministic and length-delimited. Each segment should bind repository UUID, generation, first/last sequence, event count, previous segment root, exact payload length, payload digest, and a domain-separated HMAC. A segment must not be accepted based only on its filename, directory order, timestamps or SQLite metadata.

The checkpoint is a compact index, not a replacement for the original audit events. Full history remains in the archive. No retention deletion is proposed.

## 4. Core invariants

### 4.1 Prefix continuity

For a committed checkpoint at audit sequence K:

- archived segments cover one contiguous prefix with no gaps or overlaps;
- each segment's first sequence follows the preceding segment's last sequence;
- each segment links to the preceding authenticated segment root;
- the checkpoint's final audit-chain MAC equals the exact MAC after event K;
- the active SQLite tail begins at K+1 and chains from that exact predecessor MAC;
- duplicate, reordered, overlapping, missing or truncated segments are rejected.

### 4.2 Unresolved-action preservation

The compaction routine must derive the unresolved set by replaying the verified prefix using the same lifecycle rules as PR #32/#35. It must compare the derived result against the current durable unresolved set before creating a checkpoint.

The checkpoint carries every unresolved identity forward. Reconciliation dispositions are retained as administrative facts but cannot remove an identity from the unresolved set. Only an exact trusted terminal event can resolve an action under the existing lifecycle rules. If the unresolved set exceeds its configured bound, compaction must refuse to proceed and Guardian must remain unavailable/action-disabled; it must not raise the cap automatically or discard items.

### 4.3 No implicit trust in an archive

Archive files are data, not instructions. Paths, names, lengths and manifests are untrusted until checked against the authenticated checkpoint. Reject reparse-point/symlink substitution, unexpected file types, path escape, duplicate segment IDs, unexpected extra committed segments, and any segment whose sequence, digest, HMAC or previous-root link is wrong.

## 5. Proposed commit protocol

This protocol must be reconciled with the anchor-first ordering in the existing key-custody design. It deliberately does not use a SQLite prepare row before the TPM increment.

Let N be the current authenticated repository revision and K the current archived audit sequence.

1. **Quiesce and serialize.** Acquire the repository's single-writer/compaction lock. Stop new repository commits for the bounded operation. Verify the current state, full active history and anchor. Confirm that no unresolved item or lifecycle event is omitted.
2. **Build candidate off to the side.** Stream the exact eligible audit prefix, validate its event chain and action lifecycle, produce immutable segment bytes, the candidate archive root, candidate checkpoint, new active-tail predecessor and unresolved-action summary. No action is dispatched during compaction.
3. **Durably stage archive bytes.** Write a uniquely named temporary segment in the service-only archive directory; flush file contents, close, atomically publish without replacing an existing name, and flush directory metadata using a reviewed Windows durability primitive. Re-open by handle and verify exact length, digest and HMAC. A staged but unreferenced segment is an orphan, not committed history.
4. **Advance external anchor once.** Advance the TPM counter from N to N+1 and read it back. Handle an ambiguous TBS response by reading the counter before deciding whether the increment happened. Never blindly retry. If the observed value is N, no commit occurred; if it is N+1, continue; any other value or unreadable state is fail-closed.
5. **Persist authenticated pending record.** Only after confirmed anchor advancement, commit a pending record containing the complete candidate checkpoint, archive segment references, candidate state/audit boundary, base revision N, target revision N+1 and key version. The pending record is authenticated. It must not depend on an untrusted filename lookup.
6. **Finalize atomically in SQLite.** In a second SQLite transaction, verify pending MAC and all referenced staged archive data, install the checkpoint and new active-tail boundary, remove only the archived rows from the active table, update authenticated integrity metadata for N+1, remove the pending record and commit.
7. **Verify before success.** Re-open the repository, verify the new checkpoint, active tail, unresolved set and anchor, and verify the archive boundary. Only then may the repository return success. No action side effect is coupled to or dispatched by the compactor.

The archive bytes are durable before the anchor is advanced. The anchor is advanced before the pending database record, preserving the existing anti-rollback rule that a rollback cannot erase a previously committed pending intent. The gap between anchor advancement and durable pending-record commit is intentionally unrecoverable automatically: Guardian stays unavailable/action-disabled and requires reviewed recovery. Do not roll the anchor back.

## 6. Crash and recovery matrix

| Crash / observed state | Required recovery |
|---|---|
| Before archive staging | Old checkpoint and anchor remain authoritative; retry only after full verification. |
| During temporary segment write | Ignore incomplete temporary file; never treat it as committed. Cleanup only after proving it is unreferenced. |
| After segment publish, before anchor increment | Old checkpoint remains authoritative; segment is an unreferenced orphan. Do not infer commit from its presence. |
| Anchor increment response lost | Read the anchor. If exactly N, no increment; if exactly N+1, continue only if the exact candidate is still available and independently verified; otherwise fail closed. Never increment again blindly. |
| Anchor is N+1, pending record absent | Fail closed. Do not reconstruct from an untrusted guess, delete the archive, or reset the counter. |
| Anchor N+1, authenticated pending record and all archive bytes valid | Finalize exactly that candidate; do not abort back to N. |
| Pending record references missing/corrupt/truncated/reordered/duplicate archive bytes | Fail closed; preserve evidence; no fallback to old checkpoint. |
| SQLite finalization transaction rolls back while anchor is N+1 | Pending record must remain available for exact finalization; if it does not, fail closed. |
| Finalization commits but response is lost | Re-open and verify exact N+1 checkpoint and anchor; return success only if all match. |
| Database or archive restored from an older backup | Reject because the external counter/checkpoint binding does not match. |
| Archive restored from a different repository/key generation | Reject repository UUID, key version, chain root or HMAC mismatch. |
| Checkpoint, pending row, active tail or anchor disagree | Fail closed; no automatic truncation, repair, key regeneration or anchor reset. |

The response-loss case after the anchor increment requires a carefully specified idempotent recovery record. If the exact candidate cannot be proven from authenticated durable data, the system must remain unavailable. Availability is subordinate to preventing rollback.

## 7. Startup bounds and archive verification model

A bounded startup path cannot synchronously re-hash an archive whose total size grows without limit. The design therefore distinguishes **trust needed to enforce current Guardian state** from **verification needed to return historical archive contents**:

- Startup verifies the current checkpoint MAC, repository identity/key version, external monotonic anchor, bounded active tail, bounded unresolved-action summary, committed archive length and checkpoint's archive-root metadata.
- The service-only archive store must be protected by a verified restrictive DACL. Open the archive through a retained handle; reject reparse points, path substitution and a committed length shorter than the checkpoint's length.
- Each archived segment is fully HMAC/hash/sequence/root verified before it is returned to any caller. Historical reads fail closed on the first invalid or missing segment.
- A bounded background scrubber may verify a fixed byte/event budget per interval and persist its verified cursor under the authenticated checkpoint. It must never mark unverified history as verified, skip a gap, or let a scrubber failure clear an action blocker.
- Any mismatch discovered by startup, an archive read or scrubber latches Guardian FROZEN/unavailable and blocks protected actions. It is not repaired by truncation or re-creation.

**Important unresolved trade-off:** this gives bounded startup work, but a corrupt old archive segment may be discovered only when that segment is read or reached by the scrubber. If the owner requires *all* archived bytes to be verified before every RUNNING transition, startup must scan the entire archive and is not bounded independently of lifetime history. The two requirements cannot both be claimed without a stronger storage primitive or a separately justified trust boundary. This proposal does not hide that trade-off; independent review must decide whether service-only ACLs plus authenticated checkpoint summaries and mandatory verification-on-read are acceptable.

The unresolved-action set remains bounded by the existing limit. Archival reduces the audit-event bound; it does not make an unbounded number of unresolved operations safe or compactable.

## 8. Threat analysis

| Threat | Required defence | Residual / fail-closed behaviour |
|---|---|---|
| Same-user attacker replaces DB with an older snapshot | TPM monotonic counter plus authenticated checkpoint revision/digest | Counter mismatch; Guardian unavailable. |
| Attacker rolls back DB and archive together | External counter and checkpoint root/revision binding | Mismatch; no recovery from older pair. |
| Attacker edits archive payload | Per-segment HMAC, digest and chain/root verification | Historical read/scrubber fails; latch unavailable. |
| Attacker truncates archive | Checkpoint committed byte length, segment boundaries and per-segment validation | Missing/short data fails closed. |
| Attacker duplicates or reorders segments | Repository/generation IDs, contiguous sequence ranges and previous-root links | Reject before returning history. |
| Attacker swaps segments between repositories or key generations | Repository UUID, key version and domain-separated HMAC | Reject. |
| Attacker replays a stale pending record | Exact base/target revision, anchor value, checkpoint digest and one-time pending generation | Reject; no second increment. |
| Attacker removes a pending record after anchor advancement | Anchor ahead with no pending record | Irrecoverable fail-closed state; no fallback. |
| Crash/power loss at any cross-store boundary | Staged immutable segment, anchor-first protocol, authenticated pending/finalize, fault injection | Finalize only exact authenticated pending state; otherwise unavailable. |
| Reconciliation APPROVED/DENIED used to erase an unresolved operation | Separate administrative disposition and operational unresolved set | Unresolved ID remains a blocker until trusted terminal evidence. |
| Archive path substitution/reparse point | Service-only directory, handle-based open, no-follow/reparse checks, exact file identity | Reject; do not follow attacker-controlled path. |
| Archive storage exhaustion / TPM wear / flooding | Bounded segment size, single writer, rate limits, quota and health checks | Stop compaction/commits safely; action gate remains closed if persistence cannot be trusted. |
| Key loss, TPM clear/replacement or counter loss | Existing key-custody and trust-domain recovery rules | No automatic key or counter recreation; preserve evidence; owner-reviewed recovery only. |

The initial same-user standard-user malware scope remains unchanged. Local-administrator compromise, kernel compromise and arbitrary code execution inside Guardian remain explicit exclusions, not silently solved by this design.

## 9. Required deterministic acceptance tests

Implementation must not begin until the design is independently reviewed. When separately authorized, tests must include:

1. Segment encoding/decoding round trips, canonicalization and size limits.
2. HMAC, digest, repository UUID, key-version, sequence, count and previous-root tampering.
3. Missing, truncated, appended, duplicated, reordered, overlapping and cross-repository segment cases.
4. Stale database + stale archive restore, current DB + stale archive, stale DB + current archive, and backup/restore across key rotation.
5. Every crash point in §6, with process termination and simulated power-loss ordering at each file flush, rename, anchor call, pending commit and finalize commit.
6. Anchor increment response lost before/after TPM acceptance; prove no blind second increment.
7. Pending record deletion/corruption after anchor advance; prove no fallback to prior revision.
8. Unresolved action starts across archive boundaries, including legacy incomplete identities, ABORTED/COMPLETED exact matches, mismatched terminal events, OUTCOME_UNKNOWN and later reconciliation dispositions.
9. Verify APPROVED/DENIED never removes an unresolved operational blocker.
10. Bounded-memory/startup tests over a large synthetic archive; measure worst-case work and enforce explicit budgets.
11. Archive verification-on-read and scrubber interruption/resume; cursor rollback or skip must fail closed.
12. SQLite transaction ordering, FULL durability, Windows file flush/rename/directory durability and service DACL acceptance on the target OS.
13. Concurrency: simultaneous commit, compaction, backup and restore attempts serialize or fail closed without lost events.
14. Existing audit-chain, authenticated SQLite, PR #32 lifecycle and PR #35 reconciliation tests remain passing.

No test that requires a real TPM, service identity, DACL mutation, elevation or owner-machine operation may be run without its separate approval.

## 10. Implementation sequence and gates

1. Independent human review of this design and the bounded-startup/archive-verification trade-off.
2. Owner decision on whether to proceed with the proposed model or require full archive verification before RUNNING.
3. Pure format/parser/state-machine tests using synthetic data only; no Windows security changes.
4. Implement archive codec and verifier as isolated, non-production modules; keep default registries empty.
5. Implement crash-injectable file-store and SQLite state machine with fake anchor; test every failure boundary.
6. Reconcile the anchor protocol with the TPM NV-counter design and revise the provider contract. Do not implement a TPM provider against the current digest-bearing `AnchorCheckpoint` API.
7. Separate approval for read-only target-device inventory; separate approval for disposable TPM feasibility testing; separate approval for production provisioning and service integration.
8. Independent security review, owner Windows 11 acceptance, backup/restore drill and CI evidence before any production consideration.

## 11. Explicit non-goals

This design does not select or implement a TPM provider, Windows Hello verifier, service installer, key provisioning, process containment, Windows IPC security boundary, archive retention deletion, protected action, real browser/ERP access, or production Guardian release. It does not close the existing independent-review or owner-machine acceptance gates.

## 12. References

- `guardian/authenticated_sqlite.py` on the stated base commit: current state/audit/checkpoint HMAC and anchor advancement implementation.
- PR #32: full action identity across durable lifecycle events.
- PR #35: bounded authenticated history reader and reconciliation semantics.
- `docs/GUARDIAN_KEY_CUSTODY_ANTI_ROLLBACK_DESIGN_2026-12-31.md`: TPM/CNG candidate and anchor-first pending/finalize proposal.
- Issue #36: authenticated bounded archival acceptance criteria.

**Disposition:** design-only proposal. No implementation or tests are claimed. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.
