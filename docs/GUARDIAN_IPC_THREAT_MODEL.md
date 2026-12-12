# JARVIS — Guardian IPC Threat Model

- Status: **design draft; same-user attacker scope owner-approved 2026-12-11; enforcement mechanism not implemented**
- Branch: `chatgpt-work`
- Date: 2026-12-08
- Authority: `DECISIONS.md` and `PROJECT_RULES.md` remain authoritative.
- Implementation status: an in-process controller core and reference one-use capability/in-flight registry exist. No authenticated Windows IPC server/client, OS-backed Core/Executor role identity, or production authorization lease transport exists.

## 1. Purpose

Define the security properties required for communication between Guardian, Core and Executor before selecting a Windows IPC transport or writing production code.

The central rule is simple: **Core may request an action, but only Guardian may authorize it; Executor may perform only the exact action Guardian authorized.** A model response, UI event, worker message, Boolean flag or cached approval is never authority.

This document deliberately does not select named pipes, local sockets, RPC, a service model, or a cryptographic token format. Those choices need a technology-specific design and review.

## 2. Scope and non-goals

In scope:
- Guardian state and authorization authority.
- Core-to-Guardian action requests.
- Guardian-to-Executor authorization.
- Client authentication, message integrity, replay resistance and freshness.
- FREEZE/DISENGAGE races with queued and in-flight actions.
- Windows local-process trust boundaries and test requirements.

Out of scope:
- User-interface design for authentication or confirmation.
- The exact DISENGAGE timeout/escalation policy.
- Process launch/Job Object implementation.
- Browser/ERP action semantics.
- Protection against a fully privileged local administrator, kernel compromise, or arbitrary code already executing inside Guardian.
- A claim that Windows process separation alone isolates hostile software running as the same user.

## 3. Actors and trust

| Actor | Trust | Permitted authority |
|---|---|---|
| Human owner | Final policy authority | Approves project policy and explicitly confirms DISENGAGE through Guardian |
| Guardian process | Local policy authority | Authenticates requests, owns state, evaluates policy, issues and revokes one-action authorization |
| Core process | Untrusted requester | Sends bounded requests; cannot grant itself permissions or authorize Executor |
| Executor process | Constrained action worker | Performs the exact action covered by a fresh Guardian authorization |
| Worker/child process | Untrusted | Executes one bounded task; cannot authorize launches or descendants |
| Browser/page/document/model output | Untrusted data | Supplies content only; never grants authority |
| Other same-user process | Potentially hostile | Must not be trusted merely because it runs under the same Windows account |
| Administrator/kernel | Out of scope for this user-mode design | Can potentially inspect, alter, or terminate local processes |

Separate processes reduce accidental coupling but are not automatically a security boundary against malicious code running with the same user token. The owner-approved attacker model includes malicious software already running under the same standard Windows user account. The implementation must demonstrate OS-enforced isolation against that attacker; a protocol role label, PID/path check, shared SID, shared secret, or process split alone is insufficient. Protection against a fully privileged local administrator, kernel compromise, and arbitrary code already executing inside Guardian remains out of scope for this initial user-mode design.

## 4. Assets to protect

1. Guardian's live emergency state and monotonically increasing state epoch.
2. Human authentication and DISENGAGE confirmation results.
3. Authorization decisions and any one-time action capability.
4. Executor's ability to launch applications, read/write files, control UI, or run commands.
5. Guardian's process registry, launch gate and retained process handles.
6. Secrets, credentials, cookies, tokens and private user data.
7. Integrity and availability of the emergency controls and audit trail.

## 5. Security objectives

- **Authority separation:** Guardian is the only authorization authority.
- **Action binding:** approval covers one exact action, target and parameter set, not a broad session.
- **Freshness:** authorization is short-lived, one-use, and bound to the current Guardian state epoch.
- **Replay resistance:** a captured request or authorization cannot be reused.
- **Fail-closed operation:** Guardian unavailability, malformed messages, stale epochs, authentication failure or ambiguous state deny protected actions.
- **Emergency priority:** FREEZE immediately prevents new authorizations and invalidates outstanding unused authorizations; in-flight work is cancelled or contained according to the approved action contract.
- **Least privilege:** IPC clients receive no more access than their role requires.
- **Bounded parsing:** message size, nesting, request rate, queue length and execution duration have explicit limits.
- **Auditability:** logs record decisions and identifiers, never passwords, tokens, cookies, private keys or raw authentication material.

## 6. Transport-neutral protocol requirements

### 6.1 Endpoint creation and discovery

- Guardian creates and owns the endpoint; clients must not be able to pre-create or replace it.
- Clients must independently authenticate the Guardian server endpoint before sending sensitive requests or accepting authorization responses. A familiar pipe/socket name alone is not proof that the peer is Guardian.
- Endpoint names must be unpredictable or otherwise protected against squatting, and must be scoped to the intended local logon/session.
- Remote clients must be rejected. A local-only design must not silently accept network clients.
- Endpoint ACLs must grant access only to the intended principal(s) and minimum required rights.
- Guardian must verify the connecting client's effective Windows security token, including user SID and logon/session context. A process ID or executable path alone is not authentication.
- The implementation must consider stale endpoints, duplicate Guardian instances, startup races, inherited handles, and endpoint replacement.
- Do not expose the endpoint name, client identity or authorization state as a secret-bearing value in logs.

### 6.2 Client authentication

- Guardian authenticates each client connection using OS-backed identity and a documented trust policy.
- If the design uses impersonation, Guardian must revert impersonation on every success and failure path and must not accidentally perform privileged work under a client token.
- Client process identity may be corroborating evidence only. PID reuse, process replacement and same-user access must be considered.
- Authentication must not depend on a path string supplied by the client.
- The protocol must distinguish Core from Executor and reject role confusion.
- A shared user SID, logon SID and session ID do not distinguish Core from Executor when both run under the same account. PID and executable path are not authentication, and a shared secret known to Core is not an acceptable role discriminator.
- Unknown, unexpected, stale or duplicate clients are denied and logged without exposing secret material.

#### Role identity decision gate

The production role-binding mechanism remains unimplemented and unverified. The owner-approved threat model includes malicious software running as the same standard Windows user. `DECISIONS.md` §10 records the current engineering direction: a restricted virtual-service identity for Guardian, distinct AppContainer identities for Core and Executor, and a narrow untrusted interactive broker. This is a prototype direction, not production approval or proof of isolation. Candidate mechanisms and limitations are recorded in `docs/IPC_ROLE_IDENTITY_OPTIONS.md`. Token-SID equality, PID, image path, a protocol role label, or inherited channel alone must never be described as proof of Core/Executor identity. Production IPC implementation remains gated on owner approval of the Guardian service installation/runtime model and demonstrated OS-enforced isolation.

### 6.3 Message framing and parsing

- Use a versioned, length-delimited message format with strict schema validation.
- Reject unknown protocol versions, duplicate fields, invalid encodings, excessive lengths, excessive nesting, invalid enum values and trailing ambiguous data.
- Bound each message, connection, outstanding request count and queue.
- Treat every field as untrusted, including operation name, path, URL, command arguments, working directory, environment and document metadata.
- Never accept raw shell text, arbitrary Python, arbitrary PowerShell, arbitrary browser JavaScript or unrestricted UI input as an authorization request.
- Do not log full request payloads by default; redact sensitive values and record a stable request ID plus safe metadata.

### 6.4 Request and authorization binding

A future request should identify, at minimum:
- protocol version;
- unique request ID;
- requesting client role and authenticated connection identity;
- current Guardian state epoch observed by the client (advisory only);
- narrow operation identifier;
- exact target and canonicalized parameters;
- bounded resource/time limits;
- digest of the complete canonical action specification.

Guardian independently validates and authorizes the request. It does not trust the client's claimed state, role, human approval, or verification result.

An authorization delivered to Executor must be bound to:
- the exact Executor identity/connection;
- one request ID;
- one operation identifier;
- the exact target and canonical parameter digest;
- the current Guardian state epoch;
- a short expiry;
- a one-time sequence/nonce.

Guardian maintains the authoritative record of issued and consumed authorizations. Executor cannot mint, broaden, renew, or transfer an authorization. A request to change any argument creates a new request and requires a new Guardian decision.

Consumption must be atomic and occur before the protected side effect begins. A duplicate request ID may retrieve the recorded outcome but must never execute the side effect a second time. If a disconnect or crash leaves the side-effect outcome uncertain, the client must not blindly retry; the operation remains unresolved until Guardian reconciles it under a separately defined recovery policy.

The precise wire format and cryptographic construction are open design choices. Do not invent a shared secret and distribute it to Core as a shortcut.

### 6.5 Replay and freshness

- Use cryptographically unpredictable per-connection challenges/nonces where the chosen protocol requires them.
- Enforce monotonic request sequencing or an equivalent replay-resistant mechanism.
- Authorizations are single-use and expire quickly.
- Duplicate request IDs with changed payloads are rejected.
- A previously consumed authorization is rejected even if its signature/MAC remains valid.
- A new Guardian runtime must not accept authorizations issued by an earlier runtime.
- State-epoch changes invalidate all outstanding authorizations that are no longer valid under the new state.

### 6.6 FREEZE and DISENGAGE races

- Guardian serializes state transitions and authorization issuance through one controller-owned synchronization boundary.
- FREEZE must close the protected-action gate immediately. Its linearization point is the Guardian-owned atomic gate closure and state-epoch advance; no new authorization may be issued after that point.
- FREEZE invalidates every outstanding unused authorization and cancels queued work. A request racing with FREEZE has one deterministic ordering: it was committed before the freeze boundary and is classified as in-flight, or it is denied.
- In-flight work is not automatically safe merely because the state changed to FROZEN. Each permitted operation must declare a bounded cancellation/containment contract before it is enabled. Until that contract is approved, actions with unbounded or non-cancellable side effects must remain unavailable.
- The UI/state may report FROZEN immediately while separately reporting cancellation pending or outcome unknown for an already-started operation. Do not delay closing the authorization gate while waiting for a worker, and do not claim that an in-flight side effect was rolled back unless that is verified.
- No client-side cached state may keep an action authorized after FREEZE.
- **Resume is a two-phase peer-gate handoff.** Before Guardian begins human resume authentication, it must establish that the peer components acknowledged the current FROZEN gate for the current runtime and epoch. If acknowledgement is unavailable or stale, resume is denied and the local gate remains closed.
- After Guardian verifies the human and durably commits the transition to RUNNING with a new state epoch, the local action gate remains closed while Guardian sends a resume notification bound to that exact runtime/epoch. Only a current peer acknowledgement plus successful audit persistence may open Guardian's local action gate.
- If resume notification fails, times out, or returns for a stale epoch, the local action gate remains closed. Retry must be idempotent for the same runtime/epoch. A concurrent FREEZE advances the epoch and makes any delayed resume acknowledgement invalid.
- A peer's resume acknowledgement is not an action authorization. Every protected operation still requires a fresh, exact, one-use Guardian capability after the handoff is complete.
- DISENGAGE confirmation must be established through Guardian-controlled human interaction; Core cannot send `disengage_confirmed=true` as proof.
- Entering DISENGAGING closes the launch/action gate and invalidates all outstanding unused authorizations.
- DISENGAGING remains irreversible for the current runtime.
- Guardian disconnect or protocol failure causes Executor to stop accepting new protected work and enter its fail-closed behaviour.

## 7. Windows-specific controls to evaluate

The transport-specific design must evaluate the following rather than assume them:

- Endpoint ACL/DACL construction and inheritance.
- Local-only endpoint settings and rejection of remote clients.
- Token inspection: user SID, logon SID, session ID, integrity level and relevant privileges.
- Client impersonation/reversion semantics and error handling.
- Client PID lookup only as supplementary evidence; verify process creation identity if used.
- Endpoint squatting, stale server instances and duplicate Guardian prevention.
- Handle inheritance and accidental disclosure of privileged handles.
- Whether same-user malware can open, inject into, debug, or terminate Guardian under the selected process token and default DACL.
- Whether the design needs a stronger OS identity boundary than three same-user desktop processes can provide.

A named pipe may be a candidate, but choosing it does not by itself solve same-user impersonation, process injection, replay, authorization binding or availability. A local socket or RPC alternative has its own ACL and identity requirements. Compare transports against the same threat model before selecting one.

## 8. Threat and abuse-case matrix

| Threat | Required defence | Minimum test |
|---|---|---|
| Core sends a forged approval Boolean | Ignore caller-supplied proof; Guardian verifies human authorization itself | Forged `human_authorized` and `disengage_confirmed` fields are rejected |
| Core impersonates Executor | Authenticate role and bind authorization to Executor connection | Cross-role request and response substitution denied |
| Unknown same-user process connects | Explicit token/role policy; no trust by username alone | Unapproved client token denied |
| Pipe/endpoint squatting | Guardian-owned endpoint and secure creation/ACL | Pre-created endpoint cannot impersonate Guardian |
| Remote connection attempt | Local-only endpoint configuration | Remote client rejected |
| Replay of old authorization | Single-use nonce/sequence, expiry and runtime epoch | Replayed and already-consumed capability denied |
| Modified target/arguments | Canonical action digest binding | One-byte/field mutation invalidates authorization |
| Stale approval after FREEZE | State epoch and revocation | Outstanding lease rejected after FREEZE |
| Concurrent action/FREEZE race | Serialized controller decision | Deterministic race tests prove no post-boundary authorization |
| Guardian disconnect | Fail-closed Executor behaviour | Kill/disconnect Guardian; new protected actions denied |
| Message/parser abuse | Strict framing and bounded inputs | Fuzz malformed, oversized, nested and truncated messages |
| Queue flooding | Per-client limits and bounded queues | Flood test preserves emergency-control responsiveness |
| Duplicate Guardian instances | Single-instance/endpoint ownership protocol | Concurrent startup test allows only one authority |
| Log leakage | Structured redacted audit records | Inject secrets into requests and verify logs contain none |
| Same-user process compromise | Explicitly bounded attacker model; stronger OS boundary if required | Demonstrate what same-user process can read/open; do not overclaim isolation |

## 9. Required verification before implementation approval

- [x] Document the owner-approved attacker model: malicious software running as the same standard Windows user is in scope; local administrator compromise, kernel compromise and arbitrary code execution inside Guardian remain out of scope for the initial user-mode design. This is a policy decision, not evidence that implementation meets it.
- [ ] Compare at least two plausible Windows IPC transports against the same requirements.
- [ ] Define endpoint ACLs, client identity checks and role separation.
- [ ] Define the canonical action schema and parameter normalization rules.
- [ ] Define a reviewed authorization capability format, one-time consumption and runtime epoch semantics.
- [ ] Specify concurrency ordering for action authorization versus FREEZE/DISENGAGE.
- [ ] Specify peer-gate close acknowledgement before resume and two-phase resume acknowledgement after the persisted RUNNING transition; stale/failed acknowledgements must keep the local action gate closed.
- [ ] Specify Guardian crash, restart, duplicate-instance and stale-endpoint handling.
- [ ] Specify bounded queue, message, timeout and denial-of-service behaviour.
- [ ] Define safe audit events and secret redaction.
- [ ] Add adversarial tests from §8 and independent review before production implementation.
- [ ] Confirm that the chosen Windows process security boundary matches the claimed attacker model.

## 10. Open decisions

These choices remain unresolved or gated; do not conflate an engineering prototype direction with owner approval or verified implementation:
1. IPC transport and endpoint type.
2. Guardian service installation, virtual service identity, restricted service SID and runtime privilege model. `DECISIONS.md` §10 records a prototype direction; `OWNER_REVIEW.md` §F2 remains OPEN pending owner approval of the installation/runtime model.
3. Production Core/Executor identity and role-binding mechanism. Distinct AppContainer identities are the current prototype direction, not an accepted production boundary.
4. Authorization capability wire format, cryptographic construction and key custody.
5. Canonical action schema, parameter digest and expiry bounds.
6. Request-rate, message-size and queue limits.
7. Guardian restart, duplicate-instance and endpoint recovery policy.
8. Human authentication for FROZEN resume and Guardian-controlled DISENGAGE confirmation.
9. Compatibility of AppContainer restrictions with browser, desktop UI, file selection, network and child-process requirements.

The same-user attacker scope is owner-approved in `DECISIONS.md` §9; it is not an open policy question. Do not silently choose the remaining owner decisions in implementation. Record owner policy decisions in `DECISIONS.md` and technical alternatives/evidence here.

## 11. Relationship to project contracts

- `DECISIONS.md` controls owner-approved emergency semantics.
- `ARCHITECTURE.md` defines the three-process model and broad authority.
- `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` defines process launch/termination evidence.
- `docs/REQUIREMENTS_TRACEABILITY.md` maps requirements to implementation and tests.
- This document defines IPC security requirements only. It does not implement or authorize a controller, endpoint, transport, process launch or local-machine experiment.


## 12. Supplemental design gate: role identity and action input normalization

The role-identity problem is not solved by checking the connecting process's PID, image path, user SID or logon SID. Core and Executor launched under one account normally share the latter two identity values. The owner must choose an OS-backed role boundary appropriate to the threat model before selecting a transport. See `docs/IPC_ROLE_IDENTITY_OPTIONS.md`.

All file paths, URLs, command arguments, working directories and environment values are untrusted request data. The IPC protocol must not hash raw strings and then authorize them before canonicalization. The exact normalization and deny-by-default rules are specified in `docs/EXECUTOR_INPUT_BOUNDARY.md`; the canonical operation object must be validated first and only then digested and bound to a one-use authorization.

FREEZE is an immediate authorization-gate operation, not a promise that every external side effect can be rolled back. The action contract must define how in-flight work is cancelled or contained and how uncertain outcomes are surfaced. Until then, do not enable actions whose in-flight cancellation semantics are undefined.

## 12. Component emergency-notification semantics

The in-process controller now defines two notification ports. They are contracts only; no Windows transport or Core/Executor receiver is implemented.

### 12.1 FREEZE notification

- Guardian closes its own action gate, advances the state epoch, clears its local queue and attempts durable state/audit persistence before notifying peers. The in-memory gate closure is the immediate local linearization point and is not delayed waiting for IPC.
- The notification is bound to the Guardian runtime identity and current state epoch. A transport adapter must authenticate Guardian to each component and prevent stale/replayed notifications from reopening or changing state.
- Core and Executor must close their local action-acceptance gates, reject new protected work, invalidate unused action capabilities and discard their queued work for the affected epoch.
- The conversational Core and microphone path remain available. FREEZE is not DISENGAGE.
- Receipt/delivery acknowledgement means only that the peer accepted the gate-closure directive. It is not proof that every queued item or side effect was stopped.
- No component may claim an in-flight operation was cancelled, rolled back or terminated unless its operation-specific contract and evidence establish that fact. Until those policies are approved, uncertain in-flight work remains separately tracked and prevents a false shutdown-complete claim.
- Notification must be nonblocking and idempotent for a given runtime/epoch. Failure leaves Guardian FROZEN; retrying the same epoch must not broaden permissions or duplicate side effects.

### 12.2 DISENGAGE notification

- Guardian first obtains human confirmation through the Guardian-controlled path, closes the local gate, enters irreversible DISENGAGING and commits that state/audit event.
- The graceful-shutdown notification is sent only after this transition. The component coordinator must be nonblocking and idempotent for `(runtime_id, state_epoch, request_id)`.
- An accepted notification means the component coordinator accepted a cooperative stop request. It does not mean workers exited, processes terminated, handles closed or resources released.
- The coordinator must not choose unapproved timeouts/escalation or force-terminate processes. Those actions belong to a separately approved process-supervision design.
- Guardian must refuse to report DISENGAGED until the separate trusted shutdown-evidence provider verifies process identities, complete launch reconciliation, process-creation coverage and all required resource releases.
- If notification fails, Guardian remains DISENGAGING and can retry the same idempotent request. It must never return to RUNNING/FROZEN.

### 12.3 Required transport tests

- Guardian-to-Core and Guardian-to-Executor notification authentication and role binding.
- Stale epoch, duplicate notification, reordered notification and replay rejection.
- Core/Executor gate closure and queue discard after FREEZE while chat/microphone remain available.
- FREEZE notification failure and retry without action-gate reopening.
- DISENGAGE cooperative-stop request delivery and idempotent retry.
- Explicit proof that notification acknowledgement cannot be converted into process-termination evidence.
- Disconnect, component crash and partial-delivery handling with fail-closed behaviour.

## 13. One-use capability and in-flight action lifecycle

The in-process reference implementation now includes `guardian/capabilities.py` and `guardian/runtime.py`. This section specifies how a future authenticated transport/action adapter must preserve their invariants; it does not authorize a production IPC or Executor implementation.

- A grant is opaque, short-lived, one-use and bound to the authenticated Executor connection, request ID, operation ID, canonical action digest and current Guardian epoch.
- A grant token is not permission to reuse the connection for other operations. Any change to action target or parameter digest requires a new Guardian policy decision and grant.
- Capability consumption atomically creates a bounded in-flight reservation. The reservation must be visible to the Guardian shutdown verifier before the Executor can begin its protected side effect.
- The identity structure passed to the in-process ledger is not proof. Only a selected OS-backed IPC adapter can construct it after mutual endpoint authentication and distinct Core/Executor role authentication.
- FREEZE/DISENGAGE invalidates unused grants by epoch change, but does not erase an action reservation that was already consumed. In-flight work remains visible until a trusted Executor adapter records actual completion/stop.
- The adapter must not call completion merely because it requested cancellation, lost a connection or timed out. Unknown outcomes remain unresolved and block DISENGAGED.
- The registry is process-local; a Guardian restart invalidates all grants, and interrupted DISENGAGING remains blocked until a separate recovery procedure reconciles the OS processes/resources.

Required additional transport/runtime tests: role identity spoofing; connection replacement; token replay; changed action digest; reservation/consume racing FREEZE; reservation held through DISENGAGE; completion identity mismatch; crash after consume before side effect; crash after side effect before completion acknowledgement; registry capacity exhaustion; restart with stale capabilities; and unknown-outcome fail-closed recovery.


## 13. Reference implementation alignment — 2026-12-08

The repository now contains an in-process reference implementation of the controller's action lifecycle:

- A bounded one-use capability ledger binds grants to the authenticated-connection assertion, request ID, operation, canonical action digest, state epoch and runtime ID.
- Capability consumption registers an in-flight action in the Guardian-owned registry within the same controller state-lock boundary. The reservation is visible before the consume operation returns success.
- FREEZE and DISENGAGE invalidate unused capabilities and prevent new reservations. Existing reservations remain visible until a trusted adapter reports completion.
- Completion is bound to the original Executor connection, request parameters, state epoch and Guardian runtime ID. Stale completion from a previous runtime cannot clear a current reservation.
- The controller will not finalize DISENGAGED while an action reservation remains.

The controller also implements typed FREEZE and resume peer-coordinator ports. The resume port uses a two-phase handoff: peer gate closure must be acknowledged before human resume verification, and peer resume acknowledgement after the persisted RUNNING transition is required before Guardian's local action gate opens.

These components are in-process reference logic and unit tests. They do **not** implement an authenticated IPC transport, Windows token/role verification, a production canonicalizer, an action dispatcher, durable capability replay storage, or process termination. The default assembly remains disabled. The transport and role-binding options in `docs/IPC_ROLE_IDENTITY_OPTIONS.md` and owner gates in `OWNER_REVIEW.md` remain authoritative.


## 14. Status reconciliation — 2026-12-12

The owner-approved same-user attacker scope and the subsequent engineering direction are recorded in `DECISIONS.md` §§9–10. This section supersedes stale wording above that described the attacker scope itself as unresolved.

- Same-user standard-user malware is in scope. This is an approved requirement, not a claim of achieved protection.
- The current prototype direction is Guardian under a restricted virtual service identity, distinct AppContainer identities for Core and Executor, and a narrow untrusted interactive broker.
- `OWNER_REVIEW.md` §F2 remains OPEN. The service installation/runtime privilege model has not been owner-approved.
- No production IPC transport, service identity boundary, AppContainer role boundary, or broker has been implemented or adversarially verified.
- No protected desktop action, credential access, or ERP operation is authorized by this documentation update.
- Microsoft documents AppContainer process creation using `SECURITY_CAPABILITIES` and `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`; API availability is not evidence that JARVIS's required desktop/browser workflows are compatible or safely brokered.
