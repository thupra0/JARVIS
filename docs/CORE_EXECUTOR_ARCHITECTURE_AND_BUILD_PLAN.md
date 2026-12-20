# JARVIS Core and Executor Architecture: Build Plan

- Status: **proposed target architecture; not an implementation approval**
- Branch: `chatgpt-work`
- Updated: 2026-12-10
- Scope: Core, Guardian, Executor, operation adapters, IPC, lifecycle, verification
- Constraints: ₹0 development budget; Windows 11 first target; 8 GB RAM-class laptop; standard-library-first
- Authority: `DECISIONS.md`, `PROJECT_RULES.md`, and explicit owner approval remain controlling

## 1. Executive design

JARVIS should be built as three authorities with deliberately unequal power:

1. **Core is the planner and conversational interface.** It hears the user, manages context, asks AI providers for help, turns intent into a typed proposal, explains what will happen, and reports verified results. Core is not trusted to authorize or perform computer actions.
2. **Guardian is the policy and emergency authority.** It owns the state machine, human authentication, action policy, authorization leases, process supervision, audit trail, and FREEZE/DISENGAGE. Guardian does not become a general-purpose shell or file manager.
3. **Executor is the constrained mechanism.** It accepts only a narrow, typed, Guardian-authorized operation, validates the exact target again, performs that operation, and reports evidence. It does not interpret open-ended model instructions and cannot grant itself new permissions.

The central invariant is:

> Core proposes. Guardian decides. Executor performs only the exact authorized operation. Guardian verifies lifecycle and emergency state.

A fourth conceptual layer, **operation adapters**, lives inside the Executor boundary. File, process, browser, UI and other adapters each expose narrow capabilities. They are not independent agents and do not receive broad generic powers.

The existing repository has meaningful reference implementations for state policy, the in-process Guardian controller, one-use capabilities, an in-flight action registry, a SQLite candidate repository, a standalone Windows Job Object adapter, a pure Core task-graph validator and an empty-by-default Executor operation registry. It does not yet have the authenticated cross-process boundary or a production Executor. This document is the target and sequence, not a claim that those missing pieces exist.

## 2. Process topology and authority

### 2.1 Target topology

```text
 Human
   | voice / text / emergency controls
   v
+---------------------------+
| Core process              |
| - conversation / voice    |
| - AI provider clients     |
| - planner / task graph    |
| - request proposal only   |
+-------------+-------------+
              | untrusted typed request
              v
+---------------------------+
| Guardian process          |
| - state + epoch           |
| - human auth              |
| - policy / capability     |
| - audit / persistence     |
| - process supervisor      |
| - FREEZE / DISENGAGE      |
+-------------+-------------+
              | one-action lease, exact digest
              v
+---------------------------+
| Executor process          |
| - schema validation       |
| - canonical action check  |
| - bounded dispatcher      |
| - operation adapters      |
| - evidence/result         |
+-------------+-------------+
              |
       +------+------+------+
       |      |      |      |
      File  Process Browser UI
      adapter adapter adapter adapter
```

The diagram is logical. The selected IPC transport, OS role identity and deployment privilege model are still open. Separate processes alone do not prove isolation from malicious software running under the same Windows account.

### 2.2 Authority matrix

| Capability | Core | Guardian | Executor |
|---|---:|---:|---:|
| Read conversation context | Yes | Minimal | No |
| Call AI providers | Yes | No | No |
| Propose a task or action | Yes | No | No |
| Approve a protected action | No | Yes | No |
| Authenticate human for resume / shutdown confirmation | No | Yes | No |
| Issue/revoke one-use authorization | No | Yes | No |
| Execute user-facing file/process/browser/UI action | No | No | Yes, exact lease only |
| Start/supervise JARVIS component processes | No | Yes, narrow internal authority | No |
| Activate FREEZE | May request; cannot block it | Yes, authoritative | May request; cannot block it |
| Declare DISENGAGED | No | Yes, after verified evidence | No |
| Change policy or allowlists | No | Owner-controlled Guardian setup | No |

Guardian's internal authority to launch and supervise JARVIS components must remain distinct from Executor's user-requested computer-action authority. Do not solve one problem by giving Guardian a generic command runner.

### 2.3 Trust labels

- **Trusted policy code:** Guardian state transition and authorization logic, after code integrity and process boundary are established.
- **Untrusted requester:** Core, AI provider output, voice transcription, clipboard, browser content, documents and user-provided files.
- **Constrained worker:** Executor and each child operation. It is not a policy authority.
- **Owner policy:** human-selected allowlists, authentication method, emergency semantics and risk limits.
- **Evidence provider:** a Guardian-owned adapter that derives facts from retained OS handles or trusted local state. A worker's self-reported Boolean is not evidence.

## 3. Core: planner, not operator

Core should be a modular application with these internal subsystems:

| Module | Responsibility | Must never do |
|---|---|---|
| Input gateway | Voice/text input, transcription, normalization | Treat transcription as authorization |
| Conversation manager | Session history, user-facing dialogue | Store secrets in model context |
| Provider router | Select ChatGPT/Claude/Gemini/local provider; quotas and fallback | Give providers Guardian credentials or Executor handles |
| Task planner | Convert intent into a typed task graph | Emit shell scripts as executable authority |
| Context broker | Supply minimum relevant context to a task | Leak unrelated files, cookies or credentials |
| Proposal renderer | Explain exact operations, targets and expected effects | Claim an action is approved before Guardian says so |
| Result verifier | Compare Executor evidence with requested outcome | Convert a worker's unverified success string into truth |
| Notification layer | Progress, denials, FREEZE and shutdown status | Suppress emergency controls when an AI call hangs |

Core's output is a **proposal**, not a command. The proposal should contain:
- schema version;
- unique task ID and idempotency key;
- human-readable purpose;
- a bounded list of operation proposals;
- explicit dependencies between operations;
- requested input references, not embedded secrets;
- expected output shape;
- risk classification requested from Guardian, never self-assigned as final authority;
- timeout/resource budget;
- cancellation policy identifier, if that operation has an approved policy.

AI-generated plans are untrusted. A deterministic validator must reject unknown operation IDs, unknown fields, excessive task size, invalid dependency graphs, cycles, duplicate IDs, out-of-range budgets and malformed values before Guardian sees a request.

Core's structural task-graph validator now exists in `core/task_graph.py`. It checks operation registry membership, graph identifiers, dependency integrity, cycles, deterministic topological ordering and aggregate budgets. It does not validate operation-specific parameters, canonicalize targets, contact Guardian or execute nodes.

Core may ask an AI to revise a rejected plan, but it cannot silently broaden an approved operation. A changed target, argument, URL, file identity, environment or dependency is a new proposal and needs a new Guardian decision.

### 3.1 Task graph rules

Use a small directed acyclic graph, not an unrestricted autonomous agent loop.

- Each node is one operation from a versioned registry.
- Edges mean “must complete and verify before this node may be proposed.”
- No implicit shell chaining, arbitrary scripts, dynamic code loading or hidden sub-steps.
- A node may emit typed output references for later nodes; it must not pass raw credentials or unrestricted process handles.
- Guardian authorizes each side-effecting node independently. A multi-step task is not one broad approval.
- Read-only operations are still bounded and can disclose private data; they are not automatically low risk.
- On failure, downstream nodes are blocked unless a reviewed compensation operation is explicitly defined.
- Retry only operations whose idempotency and outcome-uncertainty semantics are known. Never blindly retry a possibly completed write.

## 4. Guardian: policy kernel and emergency authority

Guardian is the only component allowed to turn a proposal into an authorization.

### 4.1 Required subsystems

1. **State owner:** current state, epoch, runtime ID and revision. The existing `GuardianController` is the in-process reference.
2. **Human authorization service:** Guardian-controlled authentication and deliberate DISENGAGE confirmation. No implementation until the owner selects UX, threat model, lockout and recovery policy.
3. **Policy engine:** operation registry, per-operation risk policy, allowlists, resource bounds and deny-by-default decisions.
4. **Canonical request verifier:** independently validates typed parameters and computes the canonical digest. It must not trust a digest supplied by Core.
5. **Capability ledger:** short-lived, one-use authorization bound to one authenticated Executor connection, one request, operation, canonical digest, epoch and runtime.
6. **Action lifecycle registry:** RESERVED -> STARTED -> COMPLETED or safe pre-start ABORTED. Started work remains visible until a trusted adapter proves it stopped.
7. **IPC server:** authenticated local endpoint, role binding, bounded framing, replay resistance and explicit protocol versioning.
8. **Persistence/audit:** atomic state plus audit, integrity, anti-rollback, ACL and recovery guarantees.
9. **Process supervisor:** sole component launch path, retained handles, Job Object lifecycle, descendant accounting and shutdown evidence.
10. **Emergency coordinator:** FREEZE closes the gate first; DISENGAGE prevents new work and verifies all required cleanup before terminal success.

### 4.2 Authorization transaction

The logical sequence for one operation is:

1. Core sends a bounded proposal to Guardian.
2. Guardian authenticates the peer and derives its role from the OS-backed boundary, not a role string.
3. Guardian validates the protocol version, message size, schema, request ID, operation ID and parameter types.
4. Guardian applies owner-approved policy and allowlists.
5. Guardian canonicalizes the full operation and computes its own digest.
6. Guardian obtains human authorization when required. AI output is never a human approval.
7. Guardian records the authorization attempt and issues a short-lived, one-use lease to the exact Executor identity/connection.
8. Executor validates the lease and the same canonical operation; it must not re-resolve or mutate the target after authorization.
9. Immediately before a side effect, Executor asks Guardian to atomically consume the lease and reserve the operation.
10. Executor crosses RESERVED -> STARTED through Guardian's serialized gate. If FREEZE wins first, the operation must not begin.
11. Executor performs the operation with bounded resources.
12. Executor reports completion only after its operation-specific stop/verification condition is met.
13. Guardian closes the reservation and appends the terminal audit event. Uncertain outcomes remain unresolved and block unsafe retries or shutdown success.

The existing controller and capability/runtime reference code cover parts of steps 6-13 using injected adapters. They do not authenticate the transport, implement the real Executor, or prove side-effect completion.

### 4.3 Emergency ordering

**FREEZE**
- Guardian closes its own action gate immediately.
- It invalidates unused grants and rejects new reservations.
- It cancels local queued proposals.
- It sends idempotent peer notifications; notification failure never reopens the gate.
- Core may continue conversation and microphone handling, but no protected action may start.
- Already-started actions follow their operation-specific cancellation/containment policy. FREEZE must not claim rollback merely because a message was sent.

**RESUME**
- Requires the approved Guardian-controlled human authentication path.
- Guardian must establish that peer FREEZE gates are closed/ready before starting resume.
- Guardian persists the new epoch/state, keeps its local gate closed, then requires a current peer acknowledgement before opening the gate.
- A stale, failed or missing acknowledgement leaves the action gate closed.

**DISENGAGE**
- Requires deliberate human confirmation before entering DISENGAGING.
- Entering DISENGAGING is irreversible for that runtime.
- Guardian blocks new operations, requests cooperative shutdown, terminates only tracked processes under the approved escalation policy, and verifies all process/resource/action evidence.
- A timeout or unknown process is a stalled shutdown, never success.
- DISENGAGED is recorded only after complete evidence. Restart/recovery is a separate human-led flow and never silently resumes the old runtime.

## 5. Executor: constrained operation engine

Executor should be deliberately boring. It is a typed dispatcher, not a second AI agent. The reference implementation now includes an empty-by-default `executor/registry.py`, typed primitive parameter rules, deterministic action canonicalization, a static `executor/adapters.py` binding registry, and a cooperative in-process dispatcher. The adapter registry requires an exact one-to-one mapping between registered operation IDs/schema versions and fixed handler callables; it performs no dynamic import or operation discovery. These are reference contracts and test seams, not a production security boundary. There is still no production IPC client, isolated worker process or real-world side-effect adapter.

### 5.1 Internal structure

| Module | Responsibility |
|---|---|
| IPC client | Authenticate Guardian, receive one-action lease, send lifecycle messages |
| Request parser | Strict versioned schema, size/depth limits, reject unknown/duplicate fields |
| Canonicalizer | Normalize values and bind exact target identity |
| Lease verifier | Verify lease binding, freshness, one-use and state epoch with Guardian |
| Dispatcher | Map allowlisted operation IDs to fixed adapter functions |
| Resource governor | Per-operation timeout, memory/output bounds, concurrency cap |
| Adapter registry | Explicitly registered operations, no dynamic imports from writable paths |
| Evidence collector | Capture operation-specific result and stop evidence |
| Audit-safe reporter | Return typed status and redacted metadata, not secrets |

The Executor must not expose a generic `run(command)`, `run_python(code)`, `run_powershell(script)`, `open_url(anything)` or unrestricted mouse/keyboard API to Core. If a capability cannot be represented narrowly, it is not ready to register.

### 5.2 Operation adapter contract

Each adapter should implement a small interface conceptually equivalent to:

- `validate(proposal, owner_policy) -> canonical_operation`
- `describe(canonical_operation) -> human_review_summary`
- `execute(canonical_operation, cancellation_token, resource_budget) -> adapter_result`
- `verify_stopped(adapter_result) -> stop_evidence`
- `classify_retry(adapter_result) -> NEVER | SAFE_IF_IDEMPOTENT | OWNER_REVIEW`

The actual implementation must use typed records and explicit protocols, not a generic dictionary passed through the whole stack.

Every adapter must declare:
- stable operation ID and schema version;
- exact required parameters and rejected fields;
- allowed targets/origins/roots;
- whether it reads, writes, deletes, launches or submits;
- whether human confirmation is required;
- maximum duration, output size and concurrency;
- cancellation mechanism and its limits;
- idempotency classification;
- evidence required for success and shutdown;
- privacy classification and log-redaction rules.

### 5.3 Proposed adapter order

1. **No-side-effect diagnostic adapter:** return fixed environment/build facts from an allowlisted set. Use this to validate IPC and reporting without touching user data.
2. **Read-only fixture adapter:** operate only on generated test fixtures in a temporary sandbox. Never scan the user's real Documents/Desktop folders.
3. **File read adapter:** exact owner-approved root, handle-based resolution, strict size limits and no network namespaces.
4. **File create adapter:** create-new only in an owner-approved test/output root; no overwrite by default.
5. **File update/delete:** later, separate capabilities with backup/recovery semantics and explicit human approval.
6. **Process launch adapter:** fixed executable allowlist, structured argv, explicit working directory/environment, Job Object containment and no generic shell.
7. **Browser adapter:** exact HTTPS origins, redirect and DNS/IP validation, isolated profile, download policy and prompt-injection isolation.
8. **UI automation:** last, because screen/UI state is dynamic and side effects are hard to prove.
9. **ERP adapter:** separate pilot, read-only first, synthetic/test data, explicit data minimization and owner approval. No real school credentials in development or tests.

No adapter is enabled merely because its code exists. Registration requires Guardian policy, tests, review and owner approval.

#### Registry-level cancellation contract (2026-12-20)

`OperationSpec` now carries an explicit `CancellationContract`, and `OperationRegistry` rejects registered operations that omit it or declare cancellation unsupported. The contract requires:
- a cancellation mode (`COOPERATIVE`, `SAFE_POINT`, `CONTAINED_PROCESS`, or `UNSUPPORTED`);
- one or more named, unique safe-point IDs;
- a positive maximum safe-point interval that cannot exceed the operation timeout;
- an escalation mode, with `TERMINATE_CONTAINED_JOB` permitted only for `CONTAINED_PROCESS`;
- mandatory terminal evidence;
- outcome-unknown semantics on timeout; and
- an explicit prohibition on claiming rollback.

This is registry metadata and validation, not runtime cancellation enforcement or permission to terminate a process. The Executor runtime still needs to instrument each declared safe point, enforce measured cancellation latency, report terminal evidence and integrate with Guardian FREEZE. No production operation is registered; the default registry remains empty.

## 6. Canonical operation envelope

The wire format remains unselected. The semantic envelope should include:

| Field | Rule |
|---|---|
| protocol_version | Exact supported version; unknown versions rejected |
| request_id | Random unique identifier; never reused with a different payload |
| runtime_id / epoch | Guardian-issued values; client copy is advisory and must be checked |
| requester_identity | Derived from authenticated connection, not request text |
| executor_identity | Bound by Guardian to the authenticated Executor connection |
| operation_id | Exact registered identifier |
| operation_schema_version | Exact version accepted by the adapter |
| parameters | Strict operation-specific typed structure |
| target_identity | Canonical final identity, not only a display path/URL |
| resource_budget | Bounded duration, output, memory and concurrency |
| idempotency_key | Stable per intended operation; does not authorize retries |
| canonical_digest | Computed by Guardian over validated canonical content |
| lease_id / nonce / expiry | Guardian-generated, one-use and short-lived |

Canonicalization rules:
- Reject duplicate keys, unknown fields, ambiguous Unicode/encoding and non-finite numeric values.
- Distinguish missing, null, empty string, empty list and zero.
- Normalize before hashing, but preserve exact semantics for arguments and paths.
- Include all security-relevant inputs: operation, target identity, arguments, working directory, environment allowlist, resource limits and schema version.
- Any change after authorization invalidates the lease.
- The Executor must use the exact validated handles/objects used during canonicalization wherever the OS supports handle-based operations.

## 7. Windows security boundary

The design must explicitly decide whether malicious same-user processes are in scope. If they are, a separate process under the same user SID is not sufficient role separation by itself.

Before production IPC:
- Compare at least two Windows-local IPC options against endpoint ownership, ACLs, peer authentication, impersonation, replay, message framing, local-only enforcement and testability.
- Define how Guardian distinguishes Core from Executor using an OS-enforced identity mechanism compatible with the selected threat model.
- Protect endpoint creation against squatting and stale/duplicate Guardian instances.
- Verify peer process identity using retained handles and creation identity; PID and image path strings alone are insufficient.
- Do not distribute a shared Guardian authorization secret to Core.
- Bind every lease to one authenticated Executor connection and runtime.
- Define service/elevation boundaries only after the owner approves the privilege model.

### 7.1 Process supervision

The current Job Object adapter is a useful reference spike, not a complete supervisor. Production acceptance needs:
- one Guardian-owned launch gate;
- process creation suspended and assignment before execution;
- retained process handles and creation identity;
- a defined creator-death/Guardian-crash strategy;
- verified Job Object limits and breakaway policy;
- complete process-creation accounting for all allowed launch paths;
- descendant and external-broker policy;
- handle inheritance restrictions;
- termination request plus wait/signalled evidence;
- unresolved-handle retention and retryable cleanup;
- no DISENGAGED while any required process or action is unresolved.

## 8. Persistence, audit and recovery

The SQLite repository is a transactional candidate. It is not production-secure storage.

Production design must decide and test:
- exact directory/database/journal/backup locations;
- restrictive Windows DACLs and verification of effective ACLs;
- integrity authentication and key custody;
- anti-rollback strategy and what monotonic guarantee it can actually provide;
- DPAPI or other OS-protected key use, if selected;
- atomic state + audit commit and crash/power-loss behaviour;
- backup/restore and corruption UX;
- first-install FROZEN provisioning;
- interrupted DISENGAGING recovery;
- terminal DISENGAGED and new-runtime identity rules;
- retention, privacy and export policy for audit records.

Do not claim a hash stored beside mutable data prevents rollback or tampering. The threat model determines what storage guarantee is possible.

## 9. Resource model for the first laptop

Keep the first implementation compatible with an 8 GB Windows laptop and a ₹0 budget:
- Core owns one primary conversation process and uses provider APIs only when the owner configures them; no paid API is assumed.
- Guardian should remain small, deterministic and independent of AI/provider availability.
- Executor should be a single bounded worker process initially, not a pool of agents.
- Start with one side-effecting operation at a time; a queue cap and per-operation limits are mandatory.
- Avoid local LLM hosting as a prerequisite. Remote provider usage is optional and must degrade cleanly when unavailable.
- Use Python standard library for Guardian policy, storage candidate and harnesses unless a reviewed need justifies a dependency.
- Keep browser automation and heavy UI tooling out of the resident baseline until that stage is approved.
- Never let a model/provider call block FREEZE or DISENGAGE.

## 10. Verification strategy

### 10.1 Tests that can run in hosted CI without the laptop

| Test family | Required cases |
|---|---|
| State model | Every allowed/forbidden transition; invalid state values |
| Controller | Stale human approval, storage failure, epoch race, FREEZE/DISENGAGE ordering |
| Capabilities | Wrong connection, wrong principal, wrong digest, wrong operation, wrong epoch/runtime, expiry, replay, concurrent consume |
| Action lifecycle | Duplicate IDs, capacity exhaustion, RESERVED/STARTED rules, stale completion, wrong executor, shutdown visibility |
| Persistence | CAS conflict, audit atomicity, corrupt schema, truncation, invalid records, concurrent repository instances, unresolved action reconstruction |
| Protocol parser | Version mismatch, oversized frame, duplicate fields, unknown fields, invalid encoding, excessive nesting, trailing bytes |
| Canonicalization | Same semantic input stable digest; any security-relevant change changes digest; ambiguous inputs rejected |
| Planner | Cycles, unknown operations, oversized graphs, duplicate IDs, dependency failure, untrusted model fields |
| Adapter contract | Deny-by-default registry, no generic shell, per-adapter budget and retry semantics |
| CI integrity | Python 3.11/3.12/3.13 matrix, deterministic tests, no network dependency in policy tests |

Hosted CI can test pure policy, mocked APIs, protocol parsers and deterministic state machines. It cannot certify the real Windows security boundary.

### 10.2 Laptop-only tests

Run only after the owner approves each stage:
- real IPC endpoint ACL and peer identity tests;
- real Windows token/session/role separation;
- process handle identity and PID-reuse tests;
- Job Object assignment, inheritance, breakaway and creator-death tests;
- process termination and descendant accounting;
- DACL effective-permission checks;
- DPAPI/key custody and persistence ACL tests;
- path/reparse/ADS/UNC/hard-link/TOCTOU tests on disposable fixtures;
- process argument quoting and environment isolation;
- browser redirect, DNS rebinding and isolated-profile tests.

Never test against real school ERP accounts or personal documents during the first implementation. Use synthetic data and disposable fixtures.

### 10.3 Release gates

A feature is not “done” until all apply:
1. Contract is documented and owner policy is explicit.
2. Implementation is deny-by-default and bounded.
3. Unit and adversarial tests pass in CI.
4. Windows-specific tests pass on the target machine.
5. Independent review examines the exact commit.
6. Failure and recovery semantics are demonstrated.
7. The feature is disabled by default until the owner approves enablement.

## 11. Build sequence and definition of done

| Phase | Deliverable | Exit condition |
|---|---|---|
| 0. Reference core hardening | Existing controller/capability/runtime/repository tests; static review; no operational assembly | CI clean; unresolved gaps listed honestly |
| 1. Core planner | Typed task proposal schema, DAG validator, provider-independent planner interface | Malformed/hostile plans rejected; no execution path |
| 2. Executor contract | Operation registry, canonical operation records, adapter interface, deny-all dispatcher | Unknown operations and generic commands impossible |
| 3. Protocol prototype | Versioned parser/framing and deterministic in-memory transport tests | Strict parser and replay tests pass; no OS IPC yet |
| 4. Owner security decisions | Attacker scope, privilege model, role identity, IPC, human auth, cancellation and recovery | Decisions recorded in `DECISIONS.md` |
| 5. Windows IPC | Authenticated Guardian endpoint and Core/Executor roles | Real ACL/identity/replay tests pass |
| 6. Process supervisor | Guardian launch gate, Job Object lifecycle, creator-death and descendant evidence | Windows failure-path suite passes |
| 7. Storage productionization | Authenticated integrity, anti-rollback, ACLs, recovery and backup | Threat-model-specific tests and independent review pass |
| 8. Diagnostic + fixture Executor | No-side-effect diagnostic and isolated fixture operations | End-to-end tests pass; default remains disabled |
| 9. Narrow file/process adapters | Separate read/create/process capabilities | Handle-based validation and Windows adversarial tests pass |
| 10. Browser pilot | Isolated browser adapter, strict origins and redirect controls | Synthetic test site only; security review passes |
| 11. ERP pilot | Read-only synthetic/test tenant workflow | Explicit owner approval and data-protection review |

Phases 1-3 are the next sensible software work while the laptop is unavailable. Phases 4 and 5 require owner decisions. Phases 6-9 require real Windows validation before any operational claim. ERP is intentionally last.

## 12. Current repository mapping

| Existing code | Target responsibility | Current limit |
|---|---|---|
| `guardian/state.py`, `transitions.py` | Pure state policy | Not authentication |
| `guardian/controller.py` | Guardian in-process state/authorization orchestration | No authenticated IPC or production assembly |
| `guardian/contracts.py` | Typed records and dependency ports | Not a wire protocol |
| `guardian/capabilities.py` | One-use in-memory capability ledger | No production key custody/transport |
| `guardian/action_canonical.py` | Independent Guardian-side action digest reconstruction, no Executor import | Wired into the in-memory capability ledger for digest recomputation on issue/consume; owner-approved operation specs, a real human-approval adapter and authenticated IPC remain open |
| `guardian/action_policy.py` | Guardian-owned empty-by-default operation allowlist and independent schema/risk/parameter/approval policy | No production allowlist or human approval adapter; not connected to authenticated IPC/OS identity |
| `guardian/runtime.py` | In-flight lifecycle registry | In-memory; no real Executor |
| `guardian/sqlite_repository.py` | Transactional storage candidate | No anti-rollback, authenticated integrity or approved ACL |
| `guardian/windows_job.py` | Windows Job Object reference adapter | Standalone; incomplete creator-death/descendant proof |
| `guardian/unavailable.py` | Safe disabled default assembly | Must remain the default until gates close |
| `core/task_graph.py` | Pure Core planner DAG validator | No execution or Guardian authority |
| `executor/registry.py` | Deny-by-default operation metadata, primitive proposal validation and strict Unicode/type checks | Empty registry; no real operation schemas or OS target canonicalization |
| `executor/adapters.py` | Static one-to-one operation/schema-to-handler binding registry; no dynamic discovery | Explicit trusted callables only; not a sandbox, OS identity boundary or production adapter framework |
| `executor/canonical.py` | Deterministic versioned action digest bound to request/runtime/epoch/operation/schema/budgets/typed parameters | Digest builder only; Guardian must independently recompute; not path/URL/handle canonicalization |
| `executor/output.py` | Bounded append-only output capture | No process stream attachment or producer termination |
| `executor/dispatcher.py` | Cooperative in-process reference dispatcher with fail-closed callback, cancellation/deadline and bounded output | Trusted test handlers only; not a production security boundary |
| `executor/protocol.py` | Versioned, bounded transport-neutral JSON frame codec with duplicate-key and malformed-frame rejection | No actual IPC transport, peer authentication, capability validation or message-specific policy |
| `executor/admission.py` | Thread-safe per-dispatcher token bucket; attempts are charged before validation/authorization | No per-client identity, cross-process rate limiting or OS resource enforcement |
| `executor/receipts.py` | Immutable metadata-only execution receipt and protocol status envelope; hashes output without retaining it | Unsigned/unauthenticated and not durable; Guardian must verify origin and own authoritative audit persistence |
| `tests/test_executor_static_boundary.py` | AST regression guard against process/network/dynamic-code APIs in current Executor package | Not a sandbox; cannot prove arbitrary future code safe |

No Core planner or production Executor should be wired directly into these modules until the contracts and security decisions above are complete.

## 12.1 Executor reference hardening and red-team status

The current reference code now includes a deterministic, versioned action digest builder in `executor/canonical.py`. It binds the exact request ID, Guardian runtime ID, state epoch, operation ID/schema version, timeout/output budgets, risk/retry/approval metadata and typed parameters. It is intended to produce the digest passed to Guardian's existing `ActionRequest` contract. Guardian must independently reconstruct and verify the digest; trusting a digest supplied by Core or Executor would defeat complete mediation. The independent pure helper exists in `guardian/action_canonical.py`, with cross-component tests, but is not yet connected to capability issuance/consumption.

The registry rejects subclassed proposal/spec/rule objects and Unicode control/format/surrogate characters in free-form strings. The in-process dispatcher validates cancellation tokens before authorization and includes synchronous authorization latency in the cooperative request deadline. It cannot preempt a blocked callback or handler.

The dispatcher also applies a bounded per-dispatcher token bucket before validation/authorization. The static boundary test scans the current Executor package for process creation, networking, dynamic-code execution and direct file-opening primitives. The protocol tests exercise malformed headers, duplicate JSON keys, invalid UTF-8, floats, non-finite numbers, oversized/deep payloads, truncation, trailing bytes and deterministic randomized round trips. This is a regression tripwire, not an execution sandbox.

Research and attack mapping are recorded in `docs/EXECUTOR_RED_TEAM_2026-12-10.md`. Any future user-interface layer must remain outside Guardian's authorization authority and must never become a required dependency for Guardian FREEZE. Its design is deferred to the owner.

## 13. Owner decisions that must remain explicit

The following cannot be silently selected by an AI contributor:
- malicious same-user process scope and Guardian privilege model;
- Core/Executor OS role identity and IPC transport;
- human authentication, lockout and recovery UX;
- DISENGAGE timeout/escalation;
- FREEZE semantics for already-started operations;
- interrupted-shutdown and first-install recovery;
- persistence integrity, anti-rollback, key custody and backup;
- owner-approved file roots, executable allowlists, browser origins and ERP data scope;
- branch protection, review and merge policy.

Until these decisions are made, implement only pure schemas, validators, mocks, deterministic tests and documentation. Do not weaken the disabled default assembly to make a demo appear functional.

## 14. Operational verdict

This plan makes the Core/Executor boundary concrete enough to implement in stages. It does **not** make JARVIS ready for desktop automation. The current safe milestone is a tested reference Guardian core with no operational action path. Keep real actions, browser automation and ERP access disabled until their individual release gates are satisfied.
