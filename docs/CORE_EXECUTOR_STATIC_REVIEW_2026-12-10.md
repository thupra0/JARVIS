# Core and Executor Reference Implementation: Static Review

- Date: 2026-12-10
- Branch: `chatgpt-work`
- Scope: `core/task_graph.py`, Executor registry/canonicalizer/protocol/admission/output/dispatcher, `guardian/action_canonical.py`, `guardian/action_policy.py`, and their unit tests
- Review type: same-session static engineering review plus hosted Windows CI
- Independence: **not an independent third-party security review**
- Operational approval: none

## 1. Summary

Core has a bounded task-graph model and deterministic DAG validator. Executor now has typed operation metadata, bounded output capture, and a cooperative in-process reference dispatcher for explicitly trusted handlers. The default operation registry still contains zero operations.

The dispatcher is not a production security boundary: its authorizer is a same-process callback, it has no authenticated Guardian connection, and Python handlers can ignore cancellation/deadline checkpoints or perform side effects. There is no OS-isolated worker, process adapter, filesystem/browser/UI capability, or production action path. This is the intended safe scope while the owner-controlled Windows security decisions remain open.

## 2. Implemented and tested

### Core task graph

`core/task_graph.py` validates:
- task and node identifiers;
- exact tuple-based graph/node/dependency structure;
- registered operation membership from an explicit caller-supplied snapshot;
- duplicate node IDs and duplicate/self/unknown dependencies;
- per-node dependency, node-count and edge-count limits;
- timeout and per-node/aggregate output budgets using exact integer checks;
- dependency cycles;
- deterministic topological ordering.

The result is a structural validation record only. It is not a schedule, authorization or execution instruction. The validator does not parse operation parameters or claim to know whether an operation is safe.

### Executor operation registry

`executor/registry.py` provides:
- explicit `OperationSpec` metadata and schema versions;
- `ParameterRule` types for bounded strings, exact integers and exact booleans;
- exact parameter-key validation, unknown-field rejection and required-field checks;
- bounded timeout/output requests;
- deterministic sorted primitive parameter output;
- empty-by-default registry semantics;
- conservative construction rules: mutating/external-side-effect specs must require human approval and cannot claim automatic idempotent retry;
- a one-time snapshot of the caller-owned parameter dictionary before validation.

The registry returns metadata plus validated primitive parameters. A separate canonicalizer creates a deterministic action digest; neither component authorizes or executes anything.

## 3. Review findings and disposition

| ID | Finding | Disposition |
|---|---|---|
| CEX-01 | Re-reading a caller-owned mutable parameter dictionary at multiple validation stages could observe inconsistent contents if another thread changed it. | Fixed: copy the exact built-in dictionary once and validate the snapshot. |
| CEX-02 | A future mutating operation could be accidentally registered with human approval disabled. | Fixed: non-read-only specs now reject that configuration. |
| CEX-03 | A future mutating operation could be marked safe for automatic idempotent retry without a reconciliation step. | Fixed: non-read-only specs reject the generic IDEMPOTENT retry policy. |
| CEX-04 | Task-graph operation membership is supplied by the caller and is not authoritative. | By design: Guardian must independently apply its own registry and policy. |
| CEX-05 | Primitive string/integer/boolean validation is not path, URL, process-argument or filesystem-object canonicalization. | Open: no real operation schemas or target identity rules have been approved. |
| CEX-06 | Risk and human-approval fields are developer-authored metadata, not human authentication or Guardian authorization. | Open: Guardian must enforce policy using a trusted registry and authenticated human/Executor identities. |
| CEX-07 | A bounded transport-neutral frame codec exists, but no OS IPC transport, peer authentication, replay-resistant capability transport or OS role separation exists. | Open: owner must select threat model, privilege model and transport before implementation. |
| CEX-08 | No production Guardian-authorized dispatcher, isolated worker or operation adapter exists. | Open: the in-process reference dispatcher is only a trusted-handler test seam, not a production execution boundary. Do not add a generic shell or arbitrary-code escape hatch. |
| CEX-09 | No runtime scheduler, cancellation manager, process containment integration or crash reconciliation exists for Core task graphs. | Open: design after operation contracts and Guardian protocol are stable. |

## 4. Verification evidence

- Core task-graph validator: hosted Windows run [48525222272](https://github.com/thupra0/JARVIS/actions/runs/48525222272), 174 tests passed on Python 3.11, 3.12 and 3.13.
- Executor registry before the final parameter-snapshot hardening: hosted Windows run [48525788768](https://github.com/thupra0/JARVIS/actions/runs/48525788768), 202 tests passed on each Python version.
- Latest combined state including parameter-snapshot hardening and corrected push/PR path filters: hosted Windows run [48526524651](https://github.com/thupra0/JARVIS/actions/runs/48526524651), 202 tests passed on Python 3.11, 3.12 and 3.13. The preceding run [48525858066](https://github.com/thupra0/JARVIS/actions/runs/48525858066) also passed the same 202-test matrix.
- The earlier run executed 606 successful test cases across its three hosted Windows/Python jobs (202 per job).

These runs execute the repository's unittest suite on hosted Windows runners. They do not prove the user's local Windows environment, real IPC, role isolation, file/path security, process containment, persistence ACLs, DPAPI, or any production action.

## 5. Required next work

1. Define operation-specific schemas for synthetic fixture operations only.
2. Keep the default registry empty; register no file/process/browser/UI operations yet.
3. Define a transport-neutral typed protocol contract only after the owner selects the threat model and role-binding requirements.
4. Implement a strict parser/framing layer with size/depth/duplicate-field limits, but no real OS IPC until transport selection.
5. Define Guardian's independent canonicalization and authorization contract; do not trust Core's digest or Executor's risk label.
6. Add a no-side-effect diagnostic flow, then a disposable-fixture-only Executor adapter after the Windows boundary is approved.
7. Run laptop-only tests and independent review before any protected operation is enabled.

## 6. Verdict

**Reference scaffolding only. Not ready for operational automation.**

The new Core and Executor modules increase structural validation and make the future implementation sequence concrete. They do not change the Guardian operational verdict. Keep the default Executor registry empty and the default Guardian assembly disabled.


## 7. Branch divergence warning

The current branch comparison reports `chatgpt-work` 480 commits ahead and 6 commits behind `main`. The six main-side commits are not safe to merge blindly. In particular, main contains `tests/test_guardian_runtime_phases.py`, which imports `guardian.runtime`, but the main tree has no `guardian/runtime.py` path. The current `chatgpt-work` tree does contain `guardian/runtime.py` and already has `tests/test_guardian_runtime.py` covering the RESERVED/STARTED/COMPLETED/ABORTED lifecycle against the current method signatures. The main-side test appears to target a different/older code snapshot and must be reconciled, not merged as-is.

No merge, rebase, cherry-pick, force-push or history rewrite was performed. Main remains untouched.


## 8. Executor hardening addendum — 2026-12-10

The Executor registry and its tests were extended after the initial review:
- Aggregate UTF-8 parameter payload budget, independently bounded from each field's character limit.
- Maximum of 64 parameter definitions per operation.
- Strict UTF-8 validation for operation descriptions and parameter strings; unpaired surrogate values are rejected.
- Stable rejection code `PARAMETER_PAYLOAD_TOO_LARGE`.
- Added `executor/output.py`: a pure append-only byte buffer with an aggregate output cap, no partial write on overflow, latched overflow and immutable snapshots.
- Added `executor/dispatcher.py`: proposal revalidation, mandatory fail-closed authorizer callback, immutable handler parameters, serialized dispatch, bounded queue wait, cooperative deadline/cancellation checkpoints, strict byte output, and structured result statuses. This is a same-process reference seam only, not authenticated Guardian authorization or OS-enforced isolation.

### New finding

| ID | Finding | Disposition |
|---|---|---|
| CEX-10 | An operation could define many individually bounded fields whose aggregate parameter payload exceeded a sensible request size; an adapter also needs a reusable output cap that does not silently truncate. | Partially addressed: registry now bounds aggregate UTF-8 parameter payload and schema field count; output buffer rejects overflow without partial append. Actual producer cancellation and OS-level output enforcement remain open. |

### Latest hosted verification

- Final Executor/Guardian red-team run [48557310568](https://github.com/thupra0/JARVIS/actions/runs/48557310568): all nine hosted Windows jobs passed.
- Matrix: Python 3.11, 3.12 and 3.13, each repeated three times.
- Each job reports `Ran 319 tests`, for 2,871 successful test executions.
- The suite includes deterministic Executor and independent Guardian canonicalization, strict frame parsing, 200 randomized protocol round trips, per-dispatcher token-bucket admission and static API-boundary checks.
- This is hosted unit-test evidence only. No local Windows tests, real output producer, hard process cancellation, authenticated IPC or production adapter were exercised.


## 9. Executor/Guardian red-team and protocol addendum — 2026-12-10

- Added `executor/canonical.py`: deterministic action digest binds request ID, runtime ID, epoch, operation/schema, timeout/output budgets, risk/retry metadata and sorted typed parameters.
- Added `guardian/action_canonical.py`: independent implementation with no Executor import. Cross-component tests verify byte-for-byte equality and digest changes on altered action fields. It is wired into the in-memory Guardian capability ledger's issue/consume path; trusted operation policy validation and authenticated IPC remain open.
- Added `guardian/action_policy.py`: empty-by-default Guardian-owned operation allowlist with independent schema/risk/retry/approval/parameter/state/epoch/principal checks. It has no production operation registrations or real human-approval adapter.
- Added `executor/protocol.py`: strict transport-neutral frame codec with a fixed versioned header, 64 KiB payload bound, duplicate-key rejection, strict UTF-8, no floats/non-finite values, bounded nesting/items/strings/integers, exact envelope keys, and immutable decoded data. It is not a pipe/socket or authenticated IPC implementation.
- Added `executor/admission.py`: per-dispatcher token bucket charged before proposal validation/authorization; fail-closed clock handling and concurrency tests.
- Hardened registry exact-type and Unicode format-control checks; included authorizer latency in the cooperative deadline.
- Added a static AST regression guard against process/network/dynamic-code primitives in the current Executor package. This is not a sandbox.
- Added OWASP/NIST/ACSC/MITRE research mapping and proposed HUB boundary documents. The repository still contains no defined HUB implementation; HUB has no authority in the proposed model.
- The default registry remains empty. No production worker, OS role isolation, authenticated IPC, path/handle canonicalizer or real adapter exists.
