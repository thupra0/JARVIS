# Executor Red-Team Review and Hardening Record

- Date: 2026-12-10
- Reviewed branch: `chatgpt-work`
- Scope: Executor registry, canonical action binding, in-process dispatcher, bounded output, Guardian handoff boundary
- Status: iterative internal review; **not an independent audit or penetration test**

## Executive result

The Executor remains non-operational for real computer actions. This review adds a deterministic action digest builder, stricter Unicode/type handling, authorization-deadline accounting, and static regression checks that keep process/network/dynamic-code primitives out of the current Executor package.

These controls improve proposal integrity and reduce accidental expansion of authority. They do not authenticate a process, isolate Python handlers, stop malicious code, or replace Guardian's independent policy and authorization.

## Research basis

### OWASP Top 10 for Agentic Applications 2026

The 2026 OWASP agentic list identifies goal hijacking, tool misuse, identity/privilege abuse, agent supply-chain vulnerabilities, unexpected code execution, memory/context poisoning, insecure inter-agent communication, cascading failures, human-agent trust exploitation and rogue agents.

Relevant project mapping:

| OWASP risk | Executor / peer-UI implication | Current control or gap |
|---|---|---|
| ASI01 Goal hijack | A prompt or page must not redefine the approved action | Proposal schema is explicit; no untrusted content is executable |
| ASI02 Tool misuse | Avoid broad shell/URL/file tools | Default registry empty; static tests prohibit process/network APIs in Executor package |
| ASI03 Identity and privilege abuse | Bind every action to authenticated Executor identity and Guardian grant | Guardian has a reference capability ledger; real OS identity and IPC are missing |
| ASI04 Supply chain | Pin and review adapters/dependencies | No production adapters or third-party runtime dependencies added |
| ASI05 Unexpected code execution | Never run model-generated code | No generic shell/Python/script operation; static boundary test |
| ASI06 Memory/context poisoning | Memory is data, never authority | No memory-to-action authorization path |
| ASI07 Insecure inter-agent communication | Bind request, operation, digest, epoch and runtime | New canonical digest builder; authenticated transport still missing |
| ASI08 Cascading failures | Bound queues, outputs, concurrency and time | Proposal/parameter/output limits and one-at-a-time reference dispatcher; hard process containment missing |
| ASI09 Human-agent trust exploitation | Approval must be explicit and action-specific | Registry marks side effects for approval; Guardian human-auth adapters remain unimplemented |
| ASI10 Rogue agents | Compromised Core or future UI must not gain Executor authority | Core and any future UI are not authorization authorities; OS role separation and authenticated IPC remain missing |

### OWASP LLM03:2026 Excessive Agency

OWASP recommends minimizing tools, minimizing each tool's functionality, avoiding open-ended tools, executing in the user's own authorization context, requiring human approval for high-impact actions, complete mediation, monitoring and rate limiting.

JARVIS implications:
- no generic `shell.run`, `python.exec`, `browser.navigate_anywhere`, or arbitrary command tool;
- split read, create, overwrite, rename and delete into distinct operation IDs if/when file adapters are approved;
- require Guardian to re-evaluate every request and the exact canonical digest;
- bind authorization to one request, one operation, one runtime and one state epoch;
- no automatic retries for mutating operations without explicit reconciliation;
- record safe metadata and outcomes without secrets or raw sensitive content.

### NIST software and AI-agent identity/authorization work

NIST's 2026 concept paper raises agent identification, authentication, authorization, delegation, human binding, auditing/non-repudiation and prompt-injection impact reduction. Its identity-management tenets emphasize short-lived, audience-specific, revocable grants and runtime verification.

JARVIS already has a Guardian reference capability ledger with one-use grants bound to request, operation, digest, Executor connection assertion, runtime, epoch and short TTL. This is the correct direction, but the connection assertion is not OS proof and the ledger is not yet connected to a real IPC channel.

### Australian Cyber Security Centre: Securing AI testing environments (12 Nov 2026)

The guidance warns that prompts and model safeguards are not containment. It recommends isolated environments, least privilege, restricted networking, short-lived credentials, independent monitoring, tested emergency stop, explicit scope, and review of near misses.

JARVIS implication: never treat a Python callback, an instruction prompt, or a green unit-test suite as an execution sandbox. Production Executor work must be isolated outside the agent process and monitored by a Guardian-controlled path.

### MITRE ATLAS

ATLAS tracks AI-specific adversary behaviours such as prompt infiltration, tool invocation, context poisoning, tool poisoning, credential harvesting, supply-chain compromise, escape to host, and data exfiltration. The table above is a design mapping, not a claim that every technique has been reproduced in a live JARVIS runtime.

## New hardening in this review

### 1. Deterministic action canonicalization

New `executor/canonical.py` creates a versioned, typed binary representation and SHA-256 digest for:
- request ID;
- Guardian runtime ID and state epoch;
- operation ID and schema version;
- timeout and output budget;
- risk/retry/approval metadata;
- sorted, typed parameter names and values.

Parameter insertion order cannot change the digest. Changing any action parameter, request, runtime, epoch or resource budget changes the digest. Unicode is encoded strictly and is not silently normalized. The digest can populate Guardian's `ActionRequest.canonical_action_digest`.

**Important:** Guardian now independently reconstructs and verifies the canonical action in the reference capability ledger. This helper is not itself a complete Guardian authorization decision or a Windows path/URL canonicalizer.

### 2. Independent Guardian digest recomputation

New `guardian/action_canonical.py` independently reconstructs the canonical byte representation and SHA-256 digest without importing Executor code. Cross-component tests verify that the Guardian implementation produces exactly the same bytes/digest for a validated action and that changes to request, runtime, epoch, timeout, output budget or parameters alter the digest.

The independent helper is now wired into the reference `ActionCapabilityLedger.issue()` and `consume()` paths. Both recompute the digest and bind the description to the current Guardian runtime and epoch before issuing/consuming a grant. This closes the in-process digest-consistency gap, not the production authorization gap: Guardian still needs a trusted operation registry/policy validator and authenticated IPC identity.

### 3. Stricter registry input checks

- Reject subclasses of proposal/spec/rule dataclasses at trust boundaries to reduce surprising overridden accessors.
- Reject Unicode control, format and surrogate categories in descriptions and string parameters, including bidi overrides and zero-width format controls.
- Preserve strict UTF-8 and bounded aggregate parameter bytes.

### 4. Guardian-owned operation allowlist

New `guardian/action_policy.py` independently validates a canonical action against a Guardian-owned, empty-by-default operation registry. It independently recomputes the action digest, then checks operation/schema, trusted risk/retry/approval metadata, parameter names/types/ranges and aggregate bytes, output/time budgets, Guardian state/runtime/epoch, and an explicit Executor principal allowlist. Mutating/external operations cannot be registered without human approval metadata and a non-idempotent retry policy. The policy requires a Guardian-controlled approval verifier for such actions and fails closed on missing/throwing/malformed approval results.

No production operations are registered. The principal value is still only a reference identity assertion until authenticated OS IPC proves it. The approval verifier is an interface, not a working human-authentication UI.

### 6. Authenticated session framing and replay checks

New `executor/authenticated_protocol.py` wraps the bounded frame codec with HMAC-SHA-256 authentication. The MAC covers a domain separator, session identifier, sender identity, monotonically increasing sequence, exact inner-frame length and complete inner frame. The receiver requires the configured peer identity and exact next sequence, compares MACs in constant time, and does not advance receive state on failed verification.

Regression tests cover two-way traffic, wrong peer, wrong key, wrong session, tampering, replay, out-of-order delivery, malformed/trailing frames and sequential message handling.

**Boundary:** this is not a named-pipe/socket transport, Windows token/SID authentication, key exchange, secure bootstrap or key custody. A compromised process that obtains the shared key can impersonate that endpoint. Do not describe this module as production authenticated IPC until Guardian provisions session keys through a trusted mechanism, Windows endpoint ACLs and process identity are verified, and the transport is integrated and locally tested.

### 7. Dispatcher deadline and cancellation ordering

- Reject invalid cancellation tokens before calling the authorizer.
- Pre-cancelled requests do not call the authorizer.
- The cooperative request deadline now starts before the authorizer and covers authorization latency, serial queue wait and handler work.
- If a synchronous authorizer returns after the deadline, the handler is never invoked.

A synchronous callback that blocks forever still cannot be preempted by this in-process design. Production authorization must use bounded authenticated IPC and a separately supervised worker.

### 6. Transport-neutral frame codec

New `executor/protocol.py` provides a versioned fixed-header frame codec:
- 64 KiB payload cap and exact frame-length enforcement;
- strict UTF-8 JSON parsing and deterministic serialization;
- duplicate object-key rejection;
- no floats or non-finite numeric values;
- bounded depth, item count, string size and signed integer range;
- exact top-level envelope keys and immutable decoded mappings/sequences.

It does not open a pipe/socket, authenticate a peer, validate a capability, or decide what a message is allowed to do. Message-specific schemas and transport remain separate gates.

### 7. Redacted receipts and status-data minimization

New `executor/receipts.py` creates immutable status receipts containing action correlation, result status, monotonic timestamps, output byte count and SHA-256, and bounded reason/error-type codes. The status protocol envelope deliberately omits raw output, exception messages, credentials, page content and document content.

The receipt is unsigned, unauthenticated and not durable. It is only a display payload until Guardian verifies its origin and stores authoritative audit evidence. A status consumer must never treat a receipt as proof that an operation was authorized or completed successfully without that verification.

### 8. Flood and admission controls

New `executor/admission.py` adds a bounded token bucket. The dispatcher consumes a token before proposal validation and before calling the authorizer, so invalid requests cannot bypass the local attempt budget. The bucket is thread-safe, caps bursts, refills at a bounded rate and fails closed on invalid/regressing clocks.

The default reference settings are 5 requests/second with a burst of 10. This is only a per-dispatcher-instance admission control. It does not cap CPU/memory consumed before dispatch, does not distinguish users/clients, and does not replace IPC rate limits or OS resource controls.

### 9. Static security boundary regression

New `tests/test_executor_static_boundary.py` scans the Executor package AST and rejects imports/calls associated with process creation, networking, dynamic code execution and direct file opening. It also asserts that the default registry is empty and no shell/script/command operation is registered.

This is a regression tripwire, not a sandbox: malicious code in a future adapter could evade static checks. The primary control remains process isolation and Guardian authorization.

## Red-team cases now covered by automated tests

- parameter order changes do not change the canonical digest;
- request/runtime/epoch changes do change it;
- independent Guardian canonicalization matches Executor byte-for-byte without importing Executor code;
- Guardian policy rejects unregistered operations, spoofed risk/approval metadata, stale epochs, untrusted principals, invalid parameters and missing/failed human approval;
- synthetic end-to-end flow verifies Guardian issue/consume, in-flight reservation/start, Executor dispatch, verified completion, freeze denial and expired-grant denial;
- operation parameters, types, timeout and output budgets are digest-bound;
- malformed IDs and epochs fail closed;
- unregistered operations cannot be canonicalized;
- bidi and zero-width format controls are rejected;
- subclassed proposals/specs are rejected;
- invalid/pre-cancelled requests do not reach the authorizer;
- authorization latency consumes the request budget;
- frame parser rejects duplicate JSON keys, floats, non-finite values, malformed UTF-8, oversized/deep payloads, invalid headers, truncation and trailing bytes;
- deterministic randomized protocol round-trips exercise 200 generated envelopes;
- receipt tests prove raw output is omitted from status envelopes and only output length/hash are exposed;
- token-bucket tests cover burst limits, refill, clock rollback/failure, concurrency and denial before authorization;
- static checks prohibit current Executor package from importing process/network/dynamic-code primitives;
- output overflow, cancellation, exceptions, immutable parameters and queue timeouts remain tested.

## Attack scenarios still requiring the owner-controlled Windows environment

| Attack / failure | Required real control | Status |
|---|---|---|
| Core impersonates Executor | Distinct OS identity or Guardian-created unforgeable endpoint handles | Open |
| Untrusted peer sends forged approval | Guardian-authenticated, audience-bound IPC; No peer UI has approval authority | Open |
| Replay after FREEZE/restart | Guardian epoch/runtime binding, one-use grants and persistent replay protection | Reference ledger only |
| IPC pipe squatting / ACL weakness | Secure endpoint creation, SDDL/DACL review, client PID/creation-time/image identity | Open |
| Path traversal / UNC / ADS / reparse point swap | Handle-based Windows path resolution and same-handle operation | Design contract only |
| Parent exits while child survives | Job Object lifecycle, creator-death handling and retained-handle verification | Reference adapter only |
| Handler ignores timeout/cancel | Killable isolated worker with Guardian-owned supervisor | Open |
| Output flood / queue flood | OS-level memory/CPU limits, bounded queues, circuit breaker | Partial in-process bounds |
| Malicious document or webpage prompt injection | Treat content as data; no tool authority; per-action Guardian mediation | Design-only browser contract |
| Dependency or adapter compromise | Pinned dependencies, provenance, hashes, review, minimal permissions | No adapters yet |
| Audit tampering | Guardian-owned append-only authenticated persistence, ACLs and anti-rollback | Open |

## Required next milestones

1. Define operation-specific message schemas and fuzz the transport-neutral frame parser; do not mistake parsing for authentication.
2. Define and test an OS identity strategy that distinguishes Core, Executor and Guardian.
3. Build a disposable worker supervisor with hard termination, resource limits and retained-handle evidence.
4. Populate only owner-approved synthetic operation specs in the Guardian-owned registry, implement a real Guardian-controlled human approval adapter, and bind both to authenticated OS IPC.
5. Add only synthetic-fixture adapters first; no shell or real ERP/browser action.
6. Add an external read-only review of the exact commit before any production execution path is enabled.

## Verification evidence

Latest hosted Windows CI run: [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069). All nine jobs passed, each running 339 tests. Python 3.11, 3.12 and 3.13 were each run three times, for 3,051 successful test executions.

This evidence covers unit tests and deterministic randomized inputs on hosted Windows runners. It does not prove local Windows 11 IPC security, OS role separation, process containment, hard cancellation, path/reparse-point safety or resistance to a malicious same-user process.

## Sources

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [NIST: Design Tenets for Agent Identity Management Systems](https://www.nist.gov/comment/167791)
- [NIST NCCoE: Software and AI Agent Identity and Authorization concept paper](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf)
- [Australian Cyber Security Centre: Securing AI testing environments (12 Nov 2026)](https://www.cyber.gov.au/publication/securing-ai-testing-environments)
- [MITRE ATLAS](https://atlas.mitre.org/)

## Verdict

Executor integrity and regression coverage have improved. The code remains a non-production reference. No real computer action is enabled, no external target was tested, and no claim of exploit resistance is made.


### 10. Deterministic protocol fuzz regression

Added `tests/test_executor_protocol_fuzz.py` to the hosted unittest suite. It exercises:
- 753 deterministic arbitrary byte strings against the bounded frame decoder, checking that malformed input is rejected through the documented parser exception rather than an unexpected runtime exception;
- 500 deterministic arbitrary byte strings against authenticated session decoding, checking fail-closed rejection and an unchanged receive sequence;
- every single-byte mutation of a valid authenticated frame, checking that no mutation is accepted and no failed frame advances receive state;
- recovery after a rejected tampered frame, followed by successful decoding of the original valid frame;
- 200 deterministic generated protocol-envelope round trips.

This is a deterministic regression corpus, not coverage-guided fuzzing, exhaustive parser verification, a transport test, or proof of security. It does not replace an independent fuzzing campaign or the Windows IPC tests.


## Additional review update: strict Python object boundaries

A follow-up audit found that some Executor trust-boundary checks accepted subclasses of built-in strings, the operation registry, and cancellation events. Those subclasses can override methods such as hashing, equality, attribute access or event checks. The registry and dispatcher now require exact built-in types at these boundaries, validate handler-key types before set comparisons, and reject custom registry/cancellation-token subclasses before invoking their overrides.

Regression tests cover hostile string subclasses in operation IDs, parameter names, descriptions and rejection codes; malicious registry subclasses; handler keys with hostile equality; cancellation-event subclasses; and proposal subclasses with overridden attribute access. These are input-hardening measures for the in-process reference code, not a substitute for process isolation.

### Latest hosted verification

Workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) was triggered for the commit containing the complete new regression tests. Its final conclusion is pending at the time this document was updated. The preceding code commit's Windows matrix passed the expanded 356-test suite; the new dispatcher-boundary tests still require the run above to complete before they can be called CI-verified.


## Verification addendum: latest Executor hardening

- Hosted Windows workflow [48596455377](https://github.com/thupra0/JARVIS/actions/runs/48596455377) completed successfully across all nine jobs. Each job ran 360 tests (3,240 successful test executions total), including the strict-type registry and dispatcher regression cases.
- Latest code/test commit: [66ffc4b](https://github.com/thupra0/JARVIS/commit/66ffc4b333c80c6329f6e63b6dcc677c8ed10a1b5aaec98b39ac0ba1b6293811). It additionally makes bounded output capture thread-safe and adds a concurrent aggregate-budget regression test.
- Workflow [48596832027](https://github.com/thupra0/JARVIS/actions/runs/48596832027) checked the 361-test suite on all nine Windows/Python matrix jobs. All nine test steps report success; the workflow was still completing runner cleanup when this note was written. A full terminal workflow conclusion is not claimed here.
- The test suite is hosted Windows CI, not execution on the owner's Windows 11 laptop. No real IPC, OS identity separation, key provisioning, worker isolation, hard cancellation, path/handle security or production action adapter has been validated.

## Follow-up: authorization and queue linearization

A deeper lifecycle review found a capability-consumption race in the in-process dispatcher: authorization previously ran before acquiring the serial execution lock. A request could consume a one-use Guardian capability, then expire while waiting for the handler slot. The dispatcher now reserves the serial slot before invoking the authorizer. Queue wait, authorization latency and handler work share one deadline. A new regression test holds the first handler, queues a short-deadline second request, and proves the second request times out without invoking the authorizer or consuming another capability.

This closes that specific queue-after-authorization gap in the reference dispatcher. It does **not** close the broader Guardian action lifecycle gap: the reference integration still needs a trusted adapter contract for every terminal path (handler success, handler exception, cancellation, timeout, output overflow, and failure before handler entry) so RESERVED/STARTED reservations are only aborted/completed with truthful evidence. The current synthetic happy-path flow manually reports completion after dispatch. Do not infer that all terminal paths are wired to Guardian completion.

The change does not make the callback authenticated or preemptible, and does not supply OS process isolation. It is still a same-process test seam.

## Verification addendum: authorization linearization and protocol hardening

- Current code/test commit: [63029b9](https://github.com/thupra0/JARVIS/commit/63029b9ec69aaeb407f2d4856e17c0ac4edcc9db0f5de9da70769819a1efbac0).
- Hosted Windows workflow [48599383518](https://github.com/thupra0/JARVIS/actions/runs/48599383518) completed successfully across all nine jobs: Python 3.11, 3.12 and 3.13, each repeated three times. Each job ran 364 tests, for 3,276 successful test executions.
- This is hosted Windows CI, not a run on the owner's Windows 11 laptop. IPC, process identity, Job Object integration, real side-effect adapters and local path/handle safety remain unverified.

## Follow-up: aggregate protocol complexity bound

The bounded frame codec previously limited each individual list/object but did not impose a total node budget across the JSON value tree. A compact nested branching structure could therefore cause disproportionately expensive validation during local encoding. The validator now enforces a 4,096-node aggregate budget in addition to depth, per-container, string and frame-byte limits. A regression test builds a branching nested value whose individual containers remain small but whose total node count exceeds the budget.

Hosted Windows CI [48599926871](https://github.com/thupra0/JARVIS/actions/runs/48599926871) completed successfully on all nine Python 3.11/3.12/3.13 matrix jobs. The run executed 364 tests per job. The current code/test commit is [5edb5aa](https://github.com/thupra0/JARVIS/commit/5edb5aa7d2cc4e9b86ddd1459a1bedafee738b11e3de90ff64bb24492f0c4ef7). Hosted CI does not replace local Windows validation.

## Follow-up: terminal lifecycle observer seam

The in-process dispatcher now accepts an optional `terminal_observer` callback. Once the authorizer is entered, the observer runs on every exit path, including authorization denial/exception, successful handler return, cooperative cancellation/timeout, output overflow and handler exception. It runs before the dispatch serialization lock is released. If terminal evidence cannot be established, the observer must raise; the dispatcher does not silently return a success result after a failed observer. The callback must be idempotent and must inspect Guardian reservation state: abort only RESERVED actions and complete STARTED actions only after the handler/worker is known to have stopped. It must no-op when authorization created no reservation.

This is a lifecycle hook, not a completed Guardian bridge. The reference flow still needs a concrete adapter that maps validated proposals to Guardian ActionRequests, performs consume/start through GuardianController, and implements the observer using GuardianController abort/complete APIs. A callback can still lie; only an independently trusted process/transport and operation-specific stop evidence can make the claim authoritative. The callback runs synchronously under the dispatch lock and must be bounded, local and non-reentrant.

## Concrete in-process Guardian dispatch bridge added

Added `executor/guardian_lifecycle.py` with a one-shot `GuardianDispatchLifecycle` adapter. It binds one exact ActionRequest and capability token to one validated proposal, checks the proposal's operation/schema/timeout/output/risk/retry/approval/parameter fields against the Guardian canonical action, consumes the capability through `GuardianController`, crosses RESERVED -> STARTED through the controller, and on every dispatcher terminal path aborts RESERVED work or completes STARTED work through the controller. If Guardian refuses the terminal transition, the observer raises instead of silently treating dispatch as fully finalized. Integration tests cover successful handler completion, handler failure, and FREEZE winning before the start boundary.

Limitations remain material: the adapter is in-process, one-shot, and depends on a trusted caller to issue the capability and construct the ActionRequest. Completion means the synchronous handler has returned; this is not proof that an independently spawned process, descendant process, browser action, or external side effect has stopped. It is not a Windows IPC identity boundary.

## Critical follow-up: reserve first, start at handler boundary

A second lifecycle review found that the first bridge version crossed RESERVED -> STARTED inside the authorization callback. If authorization consumed the capability but then ran past the dispatch deadline, the dispatcher could time out before calling the handler while the bridge had already marked the action STARTED. That would make terminal handling report completion for work that never entered its handler.

The bridge now separates the phases: authorization consumes the capability and leaves the Guardian reservation RESERVED; a new dispatcher `start_callback` crosses to STARTED only after the dispatcher's cancellation/deadline checks and immediately before handler entry. If authorization overruns, the start callback is skipped and the terminal observer aborts the still-RESERVED action. An integration regression test forces authorization past the deadline and verifies no handler call and no remaining in-flight reservation. The observer is also tested across success, handler exception, cancellation, timeout and output overflow.

This remains an in-process synchronous reference. A slow or malicious start callback is not preempted; handlers must checkpoint before side effects. The design does not prove external process-tree or real-world side-effect termination.

## Windows Job Object supervisor hardening

The standalone Windows supervisor review found several lifecycle and input-boundary issues. `terminate_all()` previously released the ownership lock before waiting on retained process handles, allowing `close()` to race and close/reuse a HANDLE while another thread was waiting on it. It now holds the lock through termination and waits, validates its timeout, and uses one aggregate wait deadline. `close()` now serializes its entire retry sequence and uses one total cleanup deadline rather than multiplying the timeout by process count.

Launch inputs are bounded (exact list/tuple argument vectors, at most 256 arguments, no NULs, and Windows command-line length checked in UTF-16 units). Directly launched process count is capped. `ResumeThread` must report the expected initial suspend count of exactly one. Failed thread-handle closes are retained for retry instead of being silently discarded. The supervisor now requires `KILL_ON_JOB_CLOSE`; callers cannot disable that invariant. Managed process tokens require exact types.

Hosted Windows CI [48604934299](https://github.com/thupra0/JARVIS/actions/runs/48604934299) passed all nine jobs on Python 3.11/3.12/3.13 (three repetitions each), with 385 tests per job. These are mocked Win32 API ownership tests plus the full unit suite; they do not replace real process-tree tests on the user's laptop. The adapter remains standalone and is not wired into GuardianController. It does not establish restricted tokens/AppContainer isolation, authenticated IPC, clean environment inheritance, or handle-pinned executable identity. Path/UNC/reparse-point/TOCTOU review and actual Windows integration remain open.

## Latest lifecycle and Windows supervisor verification

The Guardian dispatch adapter now requires an explicit dispatcher `start_callback` whenever a terminal observer is configured. This prevents accidentally wiring the observer but forgetting the RESERVED -> STARTED boundary, which could otherwise let a handler run while its reservation remained RESERVED. The bridge is wired as authorizer + start callback + terminal observer. Authorization consumes/reserves; start occurs after deadline/cancellation checks immediately before handler entry; terminal handling aborts RESERVED or completes STARTED.

The Windows Job Object now also applies `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` with a configurable bounded total process-tree cap (default 128), in addition to the direct-launch cap. This limits descendants inside the Job Object, not merely processes launched directly through the supervisor.

Hosted Windows workflow [48605561392](https://github.com/thupra0/JARVIS/actions/runs/48605561392) passed all nine jobs across Python 3.11/3.12/3.13, three repetitions each: 387 tests per job, 3,483 successful test executions. This is still mocked Win32 API testing, not a real local process-tree integration run. The Windows adapter remains standalone and is not yet wired into GuardianController.

## Additional Windows launch-path and cleanup hardening

The supervisor now rejects UNC and device-namespace executable/working-directory paths by default. When no working directory is supplied, it uses the resolved executable's parent directory instead of inheriting the caller's ambient current directory. The path is still resolved by name and then passed to `CreateProcessW`; this does not pin file identity or eliminate reparse-point/TOCTOU replacement races. The child still inherits the parent environment because no reviewed environment allowlist exists yet.

A concurrent-close regression test also verifies that two close callers cannot release the same retained process handle twice. The complete hosted Windows workflow [48606479678](https://github.com/thupra0/JARVIS/actions/runs/48606479678) passed all nine jobs (Python 3.11/3.12/3.13, three repetitions each), 391 tests per job, 3,519 successful test executions. This suite mocks Win32 API calls; actual process-tree behavior and path security remain local Windows validation work.

## Guardian contract boundary hardening

Guardian's immutable contracts now reject string/enum/frozenset/dataclass subclasses at trust boundaries rather than allowing caller-overridden behavior through validation. `GuardianSnapshot` now validates every field, including epoch/revision ranges, runtime identity, exact booleans, and a bounded unique queue-ID tuple. `ShutdownEvidence` now requires exact immutable sets, exact `ProcessIdentity` values, bounded collection sizes, safe identifier strings, and signed-64-bit epoch values. Persisted state, audit events, action requests, process identities, executor identities, and SQLite commit inputs now enforce exact types and bounded numeric ranges.

Hosted Windows workflow [48607895493](https://github.com/thupra0/JARVIS/actions/runs/48607895493) passed all nine jobs across Python 3.11/3.12/3.13, three repetitions each: 396 tests per job, 3,564 successful test executions. This verifies the repository's current mocked/unit contracts, not real IPC identity or OS process isolation.
