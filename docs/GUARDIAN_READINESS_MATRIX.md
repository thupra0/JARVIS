# Guardian Readiness Matrix

- Branch: `chatgpt-work`
- Updated: 2026-12-10
- Purpose: distinguish implemented reference code from production security boundaries and owner-controlled gates.
- This is an engineering status record, not a certification or authorization to run JARVIS automation.

## 1. Implemented reference components

| Area | Current implementation | Evidence and limitation |
|---|---|---|
| State policy | Pure state model and transition graph | Unit-tested; policy predicates are not authentication |
| Controller | Serialized in-process `GuardianController`, epochs, fail-closed startup, FREEZE, verifier-gated RESUME/DISENGAGE, bounded queue | Unit-tested with injected adapters; not an OS isolation boundary |
| Capabilities | Bounded, one-use, short-lived, epoch/runtime/action/connection-bound in-memory grants | Unit-tested; not durable, not a wire protocol, and depends on a trusted IPC adapter that does not exist |
| In-flight lifecycle | RESERVED/STARTED/COMPLETED/ABORTED phases; exact identity/action/epoch/runtime checks; shutdown visibility | Unit-tested; no real Executor adapter or side-effect dispatcher |
| Peer handoff | Typed FREEZE, RESUME and graceful-shutdown ports with retry/acknowledgement gates | In-process fake/unavailable adapters only; no authenticated cross-process receiver |
| SQLite repository | Transactional state + audit append, revision CAS, schema checks, quick integrity check, explicit FROZEN initialization | Candidate adapter only; no authenticated integrity, anti-rollback, approved ACL/key custody or recovery policy |
| Disabled assembly | Default composition has no persistence/authentication/IPC/evidence providers and remains fail-closed | Unit-tested; this is the only built-in assembly and is intentionally non-operational |
| Windows Job Object adapter | Standalone `guardian/windows_job.py`: create suspended, assign, resume; retained process handles; membership, wait, terminate and close operations | Reference adapter only; not wired into GuardianController, no creator-death/complete-descendant proof, no authenticated process identity |
| Windows harnesses | Standalone adapter and failure-path harnesses under `tools/windows_job_harness/` | Owner reports both harnesses passed locally on Windows 11 before the latest handle-cleanup hardening; rerun is still required on the current branch |\n| Core planner | Pure bounded task-graph schema and DAG validator in `core/task_graph.py` | Structural validation only; no task execution, parameter canonicalization, Guardian authorization or Executor integration |\n| Executor registry | Typed operation metadata, primitive parameter rules and proposal validator in `executor/registry.py`; empty default registry | Deny-by-default metadata only; no configured operations, OS-aware canonicalization, IPC, dispatcher or side effects |
| Executor output capture | `executor/output.py`: bounded append-only byte buffer, strict aggregate limit, latched overflow and immutable snapshots | Pure buffer only; no stream attachment, producer termination, adapter, dispatch or OS containment |

## 2. Not implemented

- Authenticated Guardian IPC transport, endpoint ownership/ACLs, mutual peer authentication and replay-resistant framing.
- OS-enforced Core/Executor role identity and the selected same-user attacker/privilege model.
- Guardian-controlled human authentication and confirmation UI, lockout/recovery and emergency interaction.
- Authenticated, anti-rollback durable state/audit storage and approved Windows ACL/key custody.
- Operation-specific schemas for real file/process/browser/UI operations, OS-aware canonicalizer, handle-based target validation and side-effect dispatcher. The current Executor registry is empty by default and validates only primitive proposal metadata; bounded output capture is a standalone pure buffer.
- A trusted Executor adapter that owns operations and reports actual termination/completion.
- A Guardian-owned production launch coordinator, complete process-creation accounting, creator-death recovery and independently verified descendant containment.
- Core conversation/provider runtime and task-planner orchestration beyond the pure task-graph validator.\n- Executor operation registry, canonical operation schema, canonicalizer, IPC client and side-effect dispatcher.\n- Browser adapter, credential handling, real ERP access or school-data processing.
- Full secret scanning across every reachable commit, branch, tag and deleted object.

## 3. Owner decisions and external gates

The following must not be inferred by an AI contributor:

1. Same-user attacker scope and Guardian privilege model.
2. Core/Executor role-binding and IPC transport selection.
3. Human authentication, resume, DISENGAGE confirmation and failed-attempt recovery UX.
4. Graceful-shutdown timeout/escalation and treatment of stalled operations.
5. Interrupted-shutdown recovery and first-install/recovery semantics.
6. Persistence integrity, anti-rollback, Windows ACLs, key custody and backup strategy.
7. Operation-specific cancellation/containment policy for already-started work during FREEZE.
8. Branch protection, author-email policy, history cleanup and any integration into `main`.
9. Any real ERP pilot or credential use.

The owner-approved Windows harness setup defaults do not approve any local harness stage. Each local stage and optional/race test remains separately gated in `OWNER_REVIEW.md`.

## 4. Verification evidence

- Hosted Windows CI run [48135607442](https://github.com/thupra0/JARVIS/actions/runs/48135607442) passed the Guardian unit-test matrix on Python 3.11, 3.12 and 3.13 after the capability-race test correction.
- Hosted Windows CI run [48139619345](https://github.com/thupra0/JARVIS/actions/runs/48139619345) passed all three Python matrix jobs after the standalone Windows supervisor adapter was added.
- Hosted Windows CI run [48526524651](https://github.com/thupra0/JARVIS/actions/runs/48526524651) passed 202 tests on each of Python 3.11, 3.12 and 3.13 after adding Core task-graph validation, the Executor registry, parameter-snapshot hardening and the corrected push/PR path filters.
- The standalone Windows supervisor harnesses are intentionally outside ordinary unittest discovery and are not automatically run by the Guardian policy workflow. A supplemental static review is recorded in `docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md`; it records three fixed handle-ownership/cleanup defects and four remaining adapter/production blockers.
- The owner previously reported 144 unit tests passing locally on Windows 11/Python 3.13.17, plus both standalone Windows supervisor harnesses passing. Those reports predate the current 202-test suite and latest Windows supervisor cleanup changes; rerun the current suite and both real-process harnesses locally when the laptop is available.
- Green CI validates only the tests actually executed. It does not certify IPC, OS role separation, authenticated storage, complete process containment, or production readiness.

## 5. Safe next engineering work

Continue with static review, contract consistency, deterministic tests for platform-independent policy, documentation and CI integrity. The pure Core task-graph validator and deny-by-default Executor metadata registry now exist. Next is the protocol parser with no OS IPC or execution authority, followed by operation-specific schemas only after their security properties are specified. See `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md` and the static review `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`. Do not invent unresolved security policy, wire formats, key custody, OS identity, cancellation semantics or production allowlists merely to make the implementation appear complete.

## 6. Operational verdict

**NOT READY FOR OPERATIONAL DESKTOP AUTOMATION OR REAL ERP ACCESS.**

The current Guardian is a tested reference safety core with a disabled default assembly and a standalone Windows supervision spike. It is not yet a production enforcement boundary. Keep protected actions disabled until every applicable implementation, owner decision, independent review and platform verification gate is closed.
