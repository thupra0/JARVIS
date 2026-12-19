# Guardian IPC transport and protocol decision record

- Repository: `thupra0/JARVIS`
- Working branch: `chatgpt-work`
- Date: 2026-12-19
- Status: **OWNER-APPROVED TRANSPORT SELECTION — PRODUCTION ACCEPTANCE OPEN**
- Scope: local Guardian ↔ Executor authenticated IPC. This record does not approve production deployment or protected actions.

## 1. Decision summary

**Owner decision: Windows named pipes were approved as JARVIS's selected Guardian ↔ Executor IPC transport on 2026-12-19.** Continue the existing implementation on that basis, subject to the security constraints and production acceptance gates in this record.

The owner approval selects the transport only. It does not approve production deployment or protected actions. The existing named-pipe implementation remains a prototype until every required acceptance gate passes.

The prototype currently provides:
- Guardian-owned first-instance local named-pipe creation in the AppContainer-qualified namespace.
- `PIPE_REJECT_REMOTE_CLIENTS`, explicit pipe DACL construction and individual client access rights.
- Client-side verification of the connected server process token against the expected restricted Guardian service SID.
- Server-side pre-HELLO process-token preflight, exact AppContainer SID/user SID/integrity checks, process-creation-time binding, session verification and a second message-bound identity check.
- Fresh per-connection HMAC session framing with strict sequence, sender/recipient binding, replay and tamper rejection.
- Bounded message parsing and a Guardian action gateway with exact action digest, request, Executor connection, runtime and epoch binding.
- One-use capability consumption before the Executor reference runtime may invoke its synthetic handler; the handler waits for authenticated `ACTION_STARTED`.
- Fail-closed handling for transport errors and ambiguous/lost acknowledgements. No automatic retry of consumed authorizations.

These are prototype capabilities. They are not proof of a production service trust boundary.

## 2. Transport comparison

| Candidate | Advantages | Security/engineering concerns for JARVIS | Assessment |
|---|---|---|---|
| Windows named pipes | Native Windows service IPC; explicit security descriptors/DACLs; client and server process identity can be checked from connected pipe handles; message mode and local-only rejection are available; existing code and hosted probes already exercise this path. | DACLs must be exact; generic write rights can accidentally include pipe-instance creation; a same-user full-trust process can still reach the current user-SID ACE and consume connection work before being rejected; logon-SID scoping, service availability under flood, Session 0 ↔ interactive-session operation and real SCM service behaviour remain unverified. | **Owner-approved transport selection**. |
| Windows AF_UNIX sockets | Supported by Windows for local inter-process communication; familiar socket programming model. | The current design still needs a reviewed Windows peer-credential and endpoint ACL strategy. Socket use alone does not prove process role or same-user isolation. No JARVIS AF_UNIX identity, endpoint-squatting or service/session test harness exists. | Not preferred for this Windows service boundary unless named-pipe acceptance fails. |
| Windows RPC | Mature Windows authentication facilities; supports authenticated client/server calls and packet integrity/privacy levels. | Requires interface/runtime design, endpoint security configuration, authenticated principal mapping and its own local-only/availability/replay/authorization tests. It is a larger new implementation with no current JARVIS prototype. | Viable alternative, but highest migration and validation cost for the current codebase. |

### Evidence and platform constraints

- Microsoft documents that named-pipe security descriptors control access, recommends logon-SID ACLs for terminal-session scoping, and warns that `FILE_GENERIC_WRITE` includes `FILE_CREATE_PIPE_INSTANCE`; use individually selected rights rather than generic write.
- Microsoft documents `PIPE_REJECT_REMOTE_CLIENTS` as a pipe open-mode control and explains that named pipes can otherwise be remotely accessible when the Server service is running.
- Microsoft documents that the pipe server impersonates the identity associated with the last message read; impersonation failure must be treated as authentication failure, and the server must reliably revert its thread token.
- Microsoft documents Windows AF_UNIX as a local IPC option, but that does not itself supply JARVIS's role-authentication or same-user isolation proof.
- Microsoft RPC supports authenticated calls and packet integrity/privacy, but JARVIS has no RPC implementation or tests today.

References:
- https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes
- https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client
- https://learn.microsoft.com/en-us/windows/win32/ipc/interprocess-communications
- https://learn.microsoft.com/en-us/windows/win32/rpc/security
- https://learn.microsoft.com/en-us/windows/win32/rpc/authentication-levels

## 3. Required named-pipe design constraints

The selected named-pipe design must retain and prove all of the following before production use:

1. Guardian creates the endpoint; use first-instance creation and fail if an unexpected endpoint already exists.
2. Use the reserved local namespace and `PIPE_REJECT_REMOTE_CLIENTS`.
3. Use a reviewed explicit DACL with individual data-I/O rights only. Do not grant `FILE_GENERIC_WRITE` or `FILE_CREATE_PIPE_INSTANCE` to clients.
4. Add and verify logon-SID scoping so unrelated terminal-service logons cannot reach the endpoint. The current implementation does not yet prove this.
5. Authenticate both directions from OS-derived process/token evidence. Never trust a role string, caller-supplied PID, executable path, shared user SID or HMAC alone as process identity.
6. Keep Guardian under the owner-approved restricted virtual service identity. Bind Executor to its provisioned AppContainer SID, exact process instance and intended interactive session.
7. Keep the HMAC key bootstrap inside the OS-authenticated pipe session. Use fresh per-connection keys and session identifiers; do not persist or distribute a shared Core-visible secret.
8. Preserve strict framing, bounded parsing, sequence/replay checks, sender/recipient binding and connection teardown on every authentication or protocol failure.
9. Keep one-use grants bound to the exact operation, canonical parameters, request ID, connection, runtime, epoch and expiry. Consume atomically before any side effect.
10. Do not automatically retry after a lost response. Keep unknown outcomes unresolved and fail closed.
11. Bound unauthenticated connection time, concurrent sessions, message counts, queues and audit growth. Emergency FREEZE must not wait for an IPC peer.
12. Do not treat authenticated Executor completion messages as independent proof that arbitrary processes or side effects stopped.

## 4. Missing cross-process emergency-control protocol

The current authenticated channel handles Executor action lifecycle messages (`ACTION_AUTHORIZE`, `ACTION_EXECUTE`, `ACTION_ABORT`, `ACTION_COMPLETE`). It does **not** yet carry the Guardian coordinator ports as a complete, integrated cross-process control protocol.

The transport-neutral envelope contract exists in `guardian/ipc_control.py`, with 12 focused test cases in `tests/test_guardian_ipc_control.py`. It models FREEZE, RESUME and SHUTDOWN requests/acknowledgements, binds messages to runtime ID/epoch/request ID, rejects mismatched acknowledgements, and does not treat SHUTDOWN_ACK as termination evidence. A reusable receive-pump/multiplexer now exists in `ipc/multiplexer.py`. A security-hardening pass adds serialized writes, an explicit inbound request/response allowlist, bounded inbound dispatch workers and queue, a total inbound-message budget, and connection retirement after a bounded request count so request-ID replay tracking cannot grow without limit. The correlation contract permits an explicit finite set of valid response types, which is required for action denials as well as successful action acknowledgements. The pipe receive deadline is terminal because the current authenticated Windows channel closes itself on receive errors; request-response deadlines are separately bounded and close the session on ambiguity. The adapter must not treat a pipe timeout as an idle keepalive. Thirteen focused tests cover duplex correlation, same-ID opposite-direction traffic, allowlist rejection, slow-handler receive progress, connection and total-message budgets, explicit response alternatives, capacity and terminal receive-timeout handling. Four inbound workers allow the receive pump to continue correlating responses while a handler runs; this does not promise ordering between peer-initiated requests, so handlers must enforce runtime/epoch ordering and idempotency. Verification: GitHub Actions run 1035 (source commit `b22bf554cb58a89ba35314703a137c6db4e09b8526a7532d282ad9336cdb2a4e`) completed successfully across all 12 Windows/Python matrix jobs. Each job completed the 713-test full suite; the dedicated multiplexer step also passed in all 12 jobs. Full-history secret scan run 78 on the same source commit completed successfully. A later commit changed only type annotations in the multiplexer, followed by documentation updates; no production service integration was included. Neither module is integrated into the live Guardian coordinator ports, service loop or Executor client.

The next protocol increment must implement and test these distinct transitions:

### FREEZE

- Guardian closes its own action gate and advances the state epoch first.
- Guardian then sends an idempotent `CONTROL_FREEZE` notification bound to runtime ID and epoch.
- Executor closes its local admission gate, discards queued work and acknowledges that gate closure.
- Missing acknowledgement does not reopen Guardian's gate and does not mean an in-flight side effect was cancelled.
- The control path must not shut down Core conversation or microphone availability.
- A delayed/stale FREEZE acknowledgement is recorded as stale and cannot change current state.

### RESUME

- Guardian first obtains a current-epoch peer acknowledgement that the FROZEN gate is closed.
- Guardian then performs Guardian-owned human authentication and durably commits RUNNING with a new epoch.
- Guardian sends an idempotent `CONTROL_RESUME` bound to the exact runtime and new epoch.
- Executor acknowledges only after its local gate is prepared for that epoch.
- Guardian opens its own action gate only after the current peer acknowledgement and successful audit persistence.
- Failure, timeout, disconnect, stale epoch or concurrent FREEZE leaves Guardian's gate closed.
- A RESUME notification is not an action grant; each operation still needs a fresh one-use capability.

### DISENGAGE

- The confirmation remains Guardian-controlled; no Executor/Core message can claim human confirmation.
- Guardian commits DISENGAGING, closes its own gate and invalidates unused capabilities before notifying peers.
- A `CONTROL_SHUTDOWN` notification may request cooperative shutdown, but its acknowledgement is not process-termination evidence.
- Guardian must use independently trusted process/resource evidence before declaring DISENGAGED. Unknown or missing evidence leaves it DISENGAGING.

### Concurrency and channel architecture

The current Executor client uses a synchronous request/response exchange. Do not add server-push control messages to that channel without a receive multiplexer or equivalent correlation layer: otherwise a control notification could be consumed as the response to an unrelated action request. The `request_id` in the reference contract is a correlation value only; the adapter still needs explicit duplicate-delivery/idempotency handling across reconnects. The design must define message correlation, ordering, cancellation, reconnect, duplicate delivery and peer restart semantics before wiring the coordinator ports to the transport.

## 5. Acceptance matrix

| Requirement | Current evidence | Remaining acceptance |
|---|---|---|
| Mutual OS endpoint authentication | Prototype verifies Guardian service token client-side and Executor AppContainer token server-side. | Real installed service and interactive Executor; process-handle/DACL/handle-theft review. |
| Endpoint ownership and remote rejection | First-instance pipe, reserved local namespace and `PIPE_REJECT_REMOTE_CLIENTS` in code. | Native endpoint-squatting test against the installed service; verify all creation flags and DACLs on Windows 11. |
| Role binding | Provisioned user/package SID, Low integrity, exact process creation time and session checks. | Protected provisioning and same-user adversarial tests against the actual installed components. |
| Message integrity/replay | HMAC framing, sequence checks, sender/recipient binding and protocol tests. | Independent cryptographic/protocol review and production key bootstrap/custody. |
| Exact action authorization | One-use capability and exact action binding; synthetic handler waits for STARTED. | Persistent crash/recovery semantics and complete zero-side-effect attacker matrix. |
| FREEZE/RESUME over IPC | In-process coordinator ports only. | Implement authenticated cross-process messages, peer gates, two-phase resume and failure/race tests. |
| DISENGAGE over IPC | In-process shutdown coordinator port only. | Guardian-controlled confirmation, peer shutdown notification and independent termination evidence. |
| Availability | One active service session, bounded handshake/message timeouts; three sequential same-user full-trust attempts were rejected in an earlier hosted harness. | Sustained/concurrent flood, slow-client, starvation, rate limiting, endpoint squatting and emergency responsiveness. |
| Session 0 ↔ interactive session | Session-qualified namespace and pipe-session checks exist in prototype. | Real SCM-installed Session 0 service to interactive-session Executor on owner's Windows 11 laptop. |
| Production deployment | None. | SCM installation, service/process DACLs, maintenance principal, protected provisioning, recovery and rollback. |

## 6. Owner decision recorded

F3 in `OWNER_REVIEW.md` and §12 of `DECISIONS.md` record the owner's approval on 2026-12-19. Windows named pipes are the selected transport. The approval does not waive any production acceptance gate:

No production service installation, elevation, production key provisioning, real desktop action or protected-action enablement is authorized by this transport decision.

## 7. Current verdict

**Authenticated Executor action IPC prototype: implemented and covered by hosted tests for the exercised same-session paths.**

**Emergency-control message contract and generic receive multiplexer: implemented as reference components; integration remains open.**

**Transport selection: APPROVED. Production authenticated Guardian IPC: NOT COMPLETE.** Missing cross-process FREEZE/RESUME/DISENGAGE integration, production identity/key provisioning, logon-SID and availability acceptance, installed service and Session 0 validation prevent a production-ready claim.
