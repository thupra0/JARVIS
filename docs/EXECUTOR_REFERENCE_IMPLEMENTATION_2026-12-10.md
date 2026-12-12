# Executor Reference Implementation: Status and Boundaries

- Date: 2026-12-10
- Branch: `chatgpt-work`
- Status: **reference implementation; not operational for real-world side effects**

## Implemented

### Operation registry

`executor/registry.py` provides:
- explicit operation IDs and schema versions;
- typed bounded string, integer and boolean parameter rules;
- exact key validation and rejection of unknown/missing parameters;
- exact integer checks for time and output budgets;
- aggregate UTF-8 parameter-payload limits;
- a maximum of 64 declared parameters per operation;
- exact-type proposal/spec/rule checks to reject subclassed input objects;
- rejection of Unicode control, format and surrogate categories, including bidi/zero-width format controls;
- strict UTF-8 validation, including rejection of unpaired surrogates;
- immutable registry snapshots and deterministic parameter ordering;
- mandatory human-approval metadata for mutating and external-side-effect operations;
- rejection of automatic idempotent retry metadata for non-read-only operations;
- an empty default registry.

The aggregate parameter-byte budget is a resource bound, not a canonical serialization or action digest. Guardian must independently canonicalize and authorize.

### Static operation adapter bindings

`executor/adapters.py` provides an immutable adapter-binding registry:
- each binding declares one exact operation ID and schema version;
- every operation in the supplied immutable operation registry must have exactly one binding;
- missing, duplicate, unregistered and schema-mismatched bindings are rejected at construction;
- handler maps are returned as fresh exact dictionaries for the existing dispatcher contract;
- a binding registry can only produce handlers for the exact operation-registry instance it was created with;
- no dynamic imports, plugin discovery, process APIs or I/O are used.

This is static wiring validation only. A callable is not made trustworthy by registration; it must be reviewed trusted code. The binding layer does not enforce Guardian authorization, isolate a handler, terminate it, or verify a side effect. Both the product operation registry and default adapter registry remain empty.


### Redacted execution receipts

`executor/receipts.py` defines an immutable metadata-only receipt for a correlated action: request/runtime/epoch, operation and action digest, result status, monotonic start/finish values, output byte count and SHA-256, evidence-completeness flag, and bounded reason/error-type codes. `receipt_message()` creates the protocol envelope used for a read-only status view.

Raw output is never retained in the receipt. Exception messages, secrets and page/document content are not fields. The receipt is not signed, authenticated or durable; Guardian must verify its source and persist authoritative audit evidence before a status consumer treats it as trusted.

### Admission control

`executor/admission.py` provides a thread-safe per-dispatcher token bucket with a fixed burst capacity, bounded refill rate and fail-closed clock handling. The dispatcher consumes admission budget before proposal validation and authorization, so malformed requests also consume budget. The default reference dispatcher allows a burst of 10 and refills at 5 requests/second.

This is not a per-user quota, cross-process limit, OS CPU/memory control, or protection against an attacker who can flood the process before the dispatcher. Production limits must also exist at the authenticated IPC boundary and worker supervisor.

### Guardian policy and capability binding

`guardian/action_policy.py` provides an independent, empty-by-default Guardian operation registry and policy evaluator. It checks the trusted operation/schema, risk and retry policy, approval requirement, parameter names/types/ranges, output/time budgets, Guardian state/runtime/epoch and an explicit Executor principal allowlist. Side-effecting operations cannot be registered without approval metadata and a non-idempotent retry policy.

`guardian/capabilities.py` now requires a typed canonical action description, independently recomputes its digest on both capability issue and consume, and binds it to the current Guardian runtime and epoch. This is reference in-process enforcement. No real operation specs are registered, the principal assertion is not OS-authenticated identity, and the human-approval verifier remains an interface with no production UI.

### Action canonicalization

`executor/canonical.py` builds a versioned deterministic binary representation and SHA-256 digest bound to request ID, Guardian runtime ID, state epoch, operation/schema, timeout/output budget, risk/retry/approval metadata and sorted typed parameters. Parameter insertion order does not change the digest; changing a bound field does. The resulting digest fits Guardian's `ActionRequest` contract.

This is a digest builder, not a security decision. Guardian must independently reconstruct the same canonical action and verify the digest. It does not resolve Windows paths, URLs, reparse points, file handles or executable identity.

### Transport-neutral frame codec

`executor/protocol.py` provides a versioned fixed-header frame codec with a 64 KiB payload cap, strict UTF-8 JSON, duplicate-key rejection, exact top-level envelope fields, bounded depth/item/string/integer values, no floats/non-finite numbers, exact frame-length checking, and immutable decoded values.

It opens no pipe or socket, authenticates no peer, defines no operation-specific authority, and verifies no capability. It is a parser/encoder only; transport and role identity remain owner/security decisions.

### Authenticated session framing

`executor/authenticated_protocol.py` adds a bounded HMAC-SHA-256 authenticated wrapper around the strict inner frame codec. Version 2 binds the session ID, sender identity, intended recipient identity, sequence number, frame length and complete inner frame under a domain-separated MAC. The intended recipient is part of the authenticated context, so a frame for one configured peer cannot be redirected to another peer merely because the same key/session pair was reused. Each endpoint maintains independent send/receive counters; receive order is exact, replay and out-of-order delivery are rejected, authentication uses constant-time tag comparison, and failed verification does not consume the receive sequence. Keys must be at least 32 bytes and session IDs are exactly 16 bytes. The bootstrap must provision a fresh key/session pair per connection; this module does not provision, rotate, persist or revoke either value.

The authenticated-frame wire version is now 2 and is intentionally incompatible with version 1; both endpoints must be upgraded together. This is useful protocol hardening, **not authenticated IPC by itself**. It does not create a named pipe, authenticate Windows process tokens/SIDs, establish a secure key exchange, protect key provisioning, or stop a same-user process that can steal the key. The session key must come from a trusted bootstrap outside this module. Transport framing, DACLs, process identity, key lifecycle/rotation and Guardian capability verification remain mandatory before production use.

### Output capture

`executor/output.py` provides a bounded append-only byte buffer backed by one bytearray, avoiding per-fragment object growth:
- exact bytes only;
- a strict aggregate limit;
- no partial append on overflow;
- overflow is latched, so later writes remain rejected;
- immutable snapshots.

It does not attach to stdout/stderr, launch processes, open files, or terminate a producer. A future adapter must enforce producer termination and report whether the producer actually stopped.

### In-process reference dispatcher

`executor/dispatcher.py` provides a narrow orchestration seam for trusted, explicitly registered Python handlers:
- handler IDs must exactly match the explicit registry;
- proposal validation is repeated at dispatch time;
- an authorizer callback is mandatory and must return the exact boolean `True`;
- authorization exceptions and malformed proposals fail closed;
- handlers receive immutable parameter snapshots;
- dispatch is serialized within this process, with synchronous authorization latency and queue wait included in the cooperative request deadline;
- handlers can check cooperative cancellation and deadlines;
- output is aggregated under the proposal's strict byte budget;
- output overflow, timeout, cancellation and handler failure have distinct result statuses;
- exception messages are not copied into results.

**Critical limits:** this dispatcher is not a security boundary. The authorizer callback is supplied by the same process and is not authenticated Guardian IPC or proof of human approval. A Python handler can ignore cancellation/deadline checkpoints, block forever, mutate process state, or perform side effects. The timeout is cooperative and cannot forcibly stop a handler. The request deadline covers authorization callback latency, time waiting for the process-local serial slot and handler work, but cannot preempt a blocked synchronous callback or handler. Proposal validation happens before the request budget begins. The serialization lock is process-local. Register only trusted, side-effect-free test handlers. Never register planner-generated code, shell commands, or real-world adapters here.

## Intentionally not implemented

The following remain blocked by unresolved Guardian/Windows security requirements and owner decisions:
- production worker process and OS-enforced isolation;
- OS-authenticated Core/Executor identity and a real IPC transport (the authenticated session wrapper is not a transport and cannot authenticate Windows process identity);
- authenticated capability transport, owner-approved operation specs and a real Guardian-controlled human-approval adapter;
- filesystem, shell, process, browser, UI, network or ERP adapters;
- hard cancellation, hard timeout enforcement, descendant accounting and crash reconciliation;
- target canonicalization for paths, URLs, reparse points, handles or executable identity;
- persistence of execution receipts and recovery of interrupted actions;
- trusted packaging, deployment and update integrity for workers.

No generic shell or arbitrary-code operation is registered. Do not add one as a shortcut.

## Verification

The repository workflow runs the complete unittest suite three times on each of Python 3.11, 3.12 and 3.13 using hosted Windows runners. Final current code verification: [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069), with all nine hosted Windows jobs passing and 339 tests per job (3,051 successful test executions). Matrix: Python 3.11, 3.12 and 3.13, each repeated three times. This includes the independent Guardian digest recomputation, Guardian-owned policy, protocol parser and flood/admission tests.

Hosted tests cannot certify local Windows IPC, process containment, DACLs, path/reparse behaviour, or cancellation of real processes. Those remain laptop-only gates. The local Windows harnesses and the full current suite still need to be rerun on the owner's laptop.

## Verdict

The registry, bounded output capture, cooperative in-process reference dispatcher, deterministic action digest builder, independent Guardian digest helper, empty-by-default Guardian operation policy, bounded transport-neutral frame codec, HMAC-authenticated replay-resistant session framing, redacted receipt contract and per-dispatcher admission limiter are implemented as reference components. The Executor is **not complete for operational use** and must not execute real-world side effects. The missing Guardian authorization bridge and OS-enforced worker boundary are deliberate release blockers, not optional polish.


## Additional in-process boundary hardening

The registry now rejects string subclasses for operation IDs, parameter names, descriptions and rejection codes. The dispatcher requires the exact registry class, exact string handler IDs, exact cancellation-event type, and exact proposal type before reading proposal fields. This avoids executing caller-overridden Python methods during trust-boundary validation. These checks reduce surprising behavior at the reference boundary but do not make same-process Python callbacks an authentication or isolation mechanism.

The deterministic protocol fuzz regression suite is in `tests/test_executor_protocol_fuzz.py`. It covers arbitrary byte inputs, single-byte authenticated-frame mutation, receive-sequence preservation after rejection, valid-frame recovery and generated round trips. The hosted run for the latest test commit is [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377); consult its final status before treating the newest tests as verified.


## Verification addendum: latest Executor hardening

- Hosted Windows workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) completed successfully across all nine jobs. Each job ran 360 tests (3,240 successful test executions total), including the strict-type registry and dispatcher regression cases.
- Latest code/test commit: [66ffc4b](https://github.com/thupra0/JARVIS/commit/66ffc4b333c80c6329f6e63b6dcc677c8ed10a1b5aaec98b39ac0ba1b6293811). It additionally makes bounded output capture thread-safe and adds a concurrent aggregate-budget regression test.
- Workflow [48596832027](https://github.com/thupra0/JARVIS/actions/runs/48596832027) checked the 361-test suite on all nine Windows/Python matrix jobs. All nine test steps report success; the workflow was still completing runner cleanup when this note was written. A full terminal workflow conclusion is not claimed here.
- The test suite is hosted Windows CI, not execution on the owner's Windows 11 laptop. No real IPC, OS identity separation, key provisioning, worker isolation, hard cancellation, path/handle security or production action adapter has been validated.

## Follow-up: authorization ordering and lifecycle limitation

The dispatcher now acquires its process-local serial execution slot before invoking the authorizer. This prevents a request from consuming a Guardian one-use capability and then timing out while queued behind another handler. Queue wait, authorization and handler execution remain inside the same cooperative deadline. A regression test verifies that a queued request which expires does not call the authorizer.

Important remaining limitation: the synthetic Guardian integration demonstrates only the happy path and manually calls `complete_authorized_action()` after dispatch. It does not yet provide a trusted, unified terminal-path adapter for handler failure, cancellation, timeout, output overflow, or a capability/start transition followed by failure before handler entry. In-flight reservations must remain visible until truthful completion/abort evidence exists. This lifecycle adapter is still open work; do not treat the reference flow as production completion handling.

## Latest hosted verification

Commit [63029b9](https://github.com/thupra0/JARVIS/commit/63029b9ec69aaeb407f2d4856e17c0ac4edcc9db0f5de9da70769819a1efbac0) passed hosted Windows workflow [48599383518](https://github.com/thupra0/JARVIS/actions/runs/48599383518): all nine jobs passed, 364 tests per job, 3,276 successful test executions across Python 3.11, 3.12 and 3.13 (three repetitions each). This is not local laptop verification.

## Protocol complexity hardening

`executor/protocol.py` now enforces a total JSON value-node budget of 4,096, not merely a per-container item limit. This bounds aggregate validation work for deeply branching values supplied to the encoder. A regression test covers a branching tree that stays within each container's local limit but exceeds the total-node cap. Hosted Windows CI [48599926871](https://github.com/thupra0/JARVIS/actions/runs/48599926871) passed all nine jobs (364 tests per job). Current code/test commit: [5edb5aa](https://github.com/thupra0/JARVIS/commit/5edb5aa7d2cc4e9b86ddd1459a1bedafee738b11e3de90ff64bb24492f0c4ef7).

## Terminal lifecycle observer

`InProcessDispatcher` accepts an optional `terminal_observer` callback. After the authorizer is entered, the observer is invoked for all terminal paths before the serial dispatch lock is released. A bridge should inspect its Guardian reservation: abort a reservation only if it remains RESERVED; complete a STARTED reservation only after the handler or isolated worker has actually stopped; do nothing if no reservation was created. If the observer cannot establish terminal evidence it must raise, preventing a normal `DispatchResult` from being returned as if finalization succeeded.

This is only an extension point. The repository still needs a concrete, trusted Guardian bridge and real worker stop evidence. The in-process callback is not an authenticated Guardian transport or process isolation boundary.

## Guardian dispatch lifecycle adapter

Added `executor/guardian_lifecycle.py`. The one-shot adapter binds one capability and exact Guardian ActionRequest to one validated proposal, checks all security-relevant operation metadata and parameters, consumes and starts through GuardianController, then uses the dispatcher's terminal observer to abort a still-RESERVED action or complete a STARTED action. Failure to record the terminal transition raises rather than being silently converted into a normal dispatch result. Integration tests cover success, handler failure, and a FREEZE-before-start race.

This adapter remains in-process and assumes the synchronous handler has stopped when dispatch returns. It is not suitable as proof that an external worker/process tree or real-world side effect has stopped. Capability issuance and authenticated transport are still external responsibilities.

## Split reservation from the side-effect start boundary

The Guardian bridge no longer crosses RESERVED -> STARTED inside the authorizer. Authorization consumes the one-use capability and leaves a RESERVED action. The dispatcher then performs cancellation/deadline checks and invokes a dedicated `start_callback` immediately before handler entry. If authorization exceeds the deadline, the handler is skipped and the terminal observer safely aborts the still-RESERVED action. A regression test covers this exact overrun.

Terminal observation is exercised for handler success, handler exception, cancellation, timeout and output overflow. The bridge completes STARTED work only after the synchronous handler returns; it aborts only RESERVED work. This remains in-process and does not establish external process-tree or real-world side-effect termination.

## Windows supervisor lifecycle hardening

The standalone Job Object supervisor now serializes `terminate_all()` waits under the ownership lock so `close()` cannot race and close a HANDLE being waited on. Both termination and close use aggregate deadlines. Argument vectors are exact list/tuple values, bounded to 256 arguments, reject NULs and overlong UTF-16 command lines. Direct process launches are capped; `ResumeThread` must return the expected initial suspend count of exactly one. Failed thread-handle closes remain tracked for retry. `KILL_ON_JOB_CLOSE` is mandatory and cannot be disabled. Managed process tokens require exact types.

Hosted Windows CI [48604934299](https://github.com/thupra0/JARVIS/actions/runs/48604934299) passed all nine jobs, 385 tests per job. The Win32 calls are mocked in these ownership tests; actual process-tree behavior still requires local Windows validation. This standalone adapter is not yet wired into GuardianController and is not a sandbox, identity boundary, or secure IPC transport.

## Explicit start boundary and Job Object process-tree cap

When a dispatcher terminal observer is configured, an explicit `start_callback` is now mandatory. This prevents a lifecycle observer from being wired without the RESERVED -> STARTED boundary. The Guardian bridge uses authorization to consume/reserve, the start callback to cross the boundary after deadline/cancellation checks, and the terminal observer to abort RESERVED or complete STARTED.

The Windows Job Object now sets `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` with a bounded total process-tree cap (default 128), in addition to the direct-launch cap.

Hosted Windows CI [48605561392](https://github.com/thupra0/JARVIS/actions/runs/48605561392) passed nine jobs, 387 tests per job (3,483 successful executions). Win32 API calls remain mocked in the unit harness; real local process-tree testing is still required.

## Launch path and cleanup policy

The Windows supervisor rejects UNC/device-namespace executable and working-directory paths. Its default working directory is the resolved executable's parent, not the ambient caller directory. This is still path-based CreateProcessW launch and does not pin the executable file identity or defeat reparse-point/TOCTOU replacement. Environment inheritance remains unchanged pending a reviewed allowlist.

A concurrency regression test covers two simultaneous close() calls. Hosted Windows CI [48606479678](https://github.com/thupra0/JARVIS/actions/runs/48606479678) passed nine jobs with 391 tests per job (3,519 executions). Win32 APIs are mocked in unit tests; real process-tree and path security checks remain open.

## Guardian contract validation

Immutable Guardian contracts now enforce exact built-in types and bounded values. `GuardianSnapshot` validates all fields and queue IDs. `ShutdownEvidence` enforces exact frozensets, exact process identities, bounded collection sizes, safe identifier strings and signed-64-bit epochs. Persisted state, audit events, action requests, process identities, executor identities and SQLite persistence inputs reject hostile subclasses.

Hosted Windows CI [48607895493](https://github.com/thupra0/JARVIS/actions/runs/48607895493) passed nine jobs with 396 tests per job (3,564 executions). This does not establish OS-level identity or process isolation.
