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
| Windows named pipes | Native Windows service IPC; explicit security descriptors/DACLs; client and server process identity can be checked from connected pipe handles; message mode and local-only rejection are available; existing code and hosted probes already exercise this path. | DACLs must be exact; generic write rights can accidentally include pipe-instance creation; a same-user full-trust process can still reach the current user-SID ACE and consume connection work before being rejected; a per-process-instance pre-auth throttle has since been added, but process churn/global flood, logon-SID scoping, Session 0 ↔ interactive-session operation and real SCM service behaviour remain unverified. | **Owner-approved transport selection**. |
| Windows AF_UNIX sockets | Supported by Windows for local inter-process communication; familiar socket programming model. | The current design still needs a reviewed Windows peer-credential and endpoint ACL strategy. Socket use alone does not prove process role or same-user isolation. No JARVIS AF_UNIX identity, endpoint-squatting or service/session test harness exists. | Not preferred for this Windows service boundary unless named-pipe acceptance fails. |
| Windows RPC | Mature Windows authentication facilities; supports authenticated client/server calls and packet integrity/privacy levels. | Requires interface/runtime design, endpoint security configuration, authenticated principal mapping and its own local-only/availability/replay/authorization tests. It is a larger new implementation with no current JARVIS prototype. | Viable alternative, but highest migration and validation cost for the current codebase. |

### Pre-auth same-process throttling

The service now maintains a bounded sliding-window attempt counter keyed by the connected client's OS-derived PID, process creation FILETIME and session. It permits 16 attempts per process instance in a 60-second window and a further 64-attempt aggregate budget across untrusted processes in that service window. The exact supervised Executor PID + creation FILETIME + session is exempt; at most 1,024 process keys are tracked. Excess attempts are rejected before AppContainer token inspection and before reading HELLO. The callback receives these values from the retained OS process handle and pipe APIs, never from HELLO.

This is a narrow mitigation against one process repeatedly consuming the single pipe instance. A same-user attacker that spawns many process instances can create new keys; this does not establish global flood resistance, endpoint-squatting resistance or availability under sustained concurrent load. The first per-process limiter commit `aa631ca51eea065a7fa9915f035eaaf35fe03da0988e0bbe419fc43da1f56db4` passed safety-core run 1138 (12/12 jobs, 754 full-suite tests and 130 Guardian smoke tests per job). The aggregate process-churn follow-up passed safety-core run 1149: 12/12 jobs, 757 full-suite tests and 130 Guardian smoke tests per job; focused Windows identity and IPC service suites passed 79 and 18 tests. Full-history secret scan run 248 passed (2,233 commits, about 3.94 MB, no leaks).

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

## 4. Duplex emergency-control protocol — integrated prototype

The authenticated duplex channel now carries both Executor action lifecycle messages (`ACTION_AUTHORIZE`, `ACTION_EXECUTE`, `ACTION_ABORT`, `ACTION_COMPLETE`) and Guardian-initiated `CONTROL_FREEZE`, `CONTROL_RESUME` and `CONTROL_SHUTDOWN` messages. The transport-neutral envelope contract in `guardian/ipc_control.py` binds each control message to runtime ID, epoch and request ID, validates exact acknowledgements, and does not treat SHUTDOWN_ACK as process-termination evidence.

Integration now exists in `guardian/windows_ipc_control.py`, `guardian/windows_ipc_service.py`, `guardian/action_gateway.py`, `guardian/controller.py`, `executor/windows_client.py` and `executor/guardian_runtime.py`. The service requires the exact same coordinator object to own the controller's FREEZE/RESUME/SHUTDOWN ports. A fresh peer session resets readiness; a RUNNING Guardian is forced to FROZEN, an already-FROZEN/terminal state is synchronized, and action requests are denied until the current Executor peer acknowledges RESUME. Executor starts FROZEN, checks exact runtime/epoch transitions, rejects changed-content request-ID reuse, and keeps DISENGAGED terminal. FREEZE rejects new and queued handler entry; already-entered work is not forcibly cancelled and remains subject to Guardian in-flight reconciliation.

`ipc/multiplexer.py` uses one reader, serialized writes, explicit response-type and inbound-request allowlists, a bounded queue and pending-request set, a total inbound-message budget, bounded outbound request count, and separate receive/request deadlines. The generic multiplexer supports a configurable bounded worker pool (default four). The Guardian service explicitly selects one inbound worker because ACTION_AUTHORIZE/EXECUTE/ABORT/COMPLETE are causally ordered lifecycle messages on one authenticated connection; parallel workers could overtake one another even though the reader enqueues in FIFO order. Correlated control responses are still handled by the reader thread, so the ordered action worker does not block response correlation. Generic parallel mode does not promise handler order. Request correlation checks both request ID and response type. The same logical action request ID is allowed across distinct lifecycle phases, but not reused for the same phase or while pending. Pipe receive deadlines are terminal, not idle keepalives. The service also has a stop-event path to close a long-lived session promptly.

Verified hosted baseline: GitHub Actions run 1129 on commit `e32a0d9b9d517dea699f6ff7186941ff7198177916926ea3fadc5b54f83cce4a` passed all 12 Windows/Python matrix jobs (751 full-suite tests and 130 Guardian smoke tests per job). The later hardening snapshot `9f522954cadf6e1e70dd65a7c21a468bf8736790d1cc9b0bd771bb593cc372fd` passed GitHub Actions run 1124: 12/12 Windows/Python jobs, 749 full-suite tests and 130 Guardian smoke tests per job. Focused tests passed in each job: control contract (12), coordinator adapter (17), multiplexer (16), service host (17), Executor client (17), Executor runtime (17) and Guardian↔Executor end-to-end composition (46). The same snapshot's full-history secret scan run 202 scanned 2,188 commits (about 3.89 MB) and found no leaks. A later commit `0b0f5e68310da40b3d083208635eb98668c2df2a2c330cbe2fe0f5fe0cbf1530` only clarifies the already-tested PENDING contract docstring. End-to-end IPC composition tests use fake/in-memory channel callbacks; they do not prove actual OS named-pipe communication between separate processes or an installed SCM service.

The integrated prototype is intended to satisfy these transition semantics. The acceptance requirements below describe behavior that must remain true and still require independent review and real Windows cross-process acceptance:

### FREEZE

- Guardian closes its own action gate and advances the state epoch first.
- Guardian queues an idempotent `CONTROL_FREEZE` notification bound to runtime ID and epoch on a background worker; `freeze()` returns without waiting for the IPC peer.
- Peer readiness remains false while notification is pending. A correlated acknowledgement marks the peer FROZEN; if notification is pending or fails, RESUME must retry/confirm the current peer gate before proceeding.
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

The Executor client now uses the receive multiplexer; control messages cannot be consumed as unrelated action responses. The multiplexer correlates by request ID and response type, serializes writes, bounds pending work and inbound dispatch, and closes the session on ambiguous timeout or protocol failure. The control adapter applies per-session request-ID idempotency and runtime/epoch state checks. A new service session resets peer readiness and forces or synchronizes FROZEN before action admission. This is fail-closed restart handling, not a durable replay journal: production persistence, authenticated key lifecycle and actual process restart tests remain open. In-flight handler cancellation is not claimed; Guardian must reconcile in-flight work before reopening.

## 5. Acceptance matrix

| Requirement | Current evidence | Remaining acceptance |
|---|---|---|
| Mutual OS endpoint authentication | Prototype verifies Guardian service token client-side and Executor AppContainer token server-side. | Real installed service and interactive Executor; process-handle/DACL/handle-theft review. |
| Endpoint ownership and remote rejection | First-instance pipe, reserved local namespace and `PIPE_REJECT_REMOTE_CLIENTS` in code. | Native endpoint-squatting test against the installed service; verify all creation flags and DACLs on Windows 11. |
| Role binding | Provisioned user/package SID, Low integrity, exact process creation time and session checks. | Protected provisioning and same-user adversarial tests against the actual installed components. |
| Message integrity/replay | HMAC framing, sequence checks, sender/recipient binding and protocol tests. | Independent cryptographic/protocol review and production key bootstrap/custody. |
| Exact action authorization | One-use capability and exact action binding; synthetic handler waits for STARTED. | Persistent crash/recovery semantics and complete zero-side-effect attacker matrix. |
| FREEZE/RESUME over IPC | Duplex control messages, exact runtime/epoch gates, peer readiness and fresh-session FROZEN synchronization are implemented and covered by hosted tests. | Real OS cross-process named-pipe acceptance, actual restart/flood races, and independent review. |
| DISENGAGE over IPC | Guardian sends CONTROL_SHUTDOWN; Executor runtime treats DISENGAGED as terminal; service resynchronizes terminal state. | Actual process shutdown/termination evidence and production service lifecycle. ACK is not termination proof. |
| Availability | One active service session, bounded pending/queue/message/request budgets, receive deadlines, explicit stop-event close, and a slow-handler queue-saturation test. | Sustained/concurrent same-user flood, slow-client starvation, connection-attempt rate limiting, endpoint squatting and emergency responsiveness under load. |
| Session 0 ↔ interactive session | Session-qualified namespace and pipe-session checks exist in prototype. | Real SCM-installed Session 0 service to interactive-session Executor on owner's Windows 11 laptop. |
| Production deployment | None. | SCM installation, service/process DACLs, maintenance principal, protected provisioning, recovery and rollback. |

## 6. Owner decision recorded

F3 in `OWNER_REVIEW.md` and §12 of `DECISIONS.md` record the owner's approval on 2026-12-19. Windows named pipes are the selected transport. The approval does not waive any production acceptance gate:

No production service installation, elevation, production key provisioning, real desktop action or protected-action enablement is authorized by this transport decision.

## 7. Current verdict

**Authenticated duplex Guardian↔Executor IPC prototype: integrated and covered by hosted Windows CI for the exercised fake/in-memory channel composition and same-session protocol paths.**

**Cross-process control integration code: present. Actual OS-level named-pipe communication between separately running Guardian and Executor processes, installed SCM service operation, Session 0 handoff and production key/identity lifecycle remain unverified.**

**Transport selection: APPROVED. Production authenticated Guardian IPC: NOT COMPLETE.** Logon-SID and endpoint ownership, same-user flood/endpoint-squatting resistance, production identity/key provisioning, service DACLs, process termination evidence, owner Windows 11 acceptance and independent security review remain release blockers.


## OS-bound capability principal update — 2026-12-20

The Windows named-pipe handshake now derives a versioned `AuthenticatedExecutorConnection.principal_id` from the already OS-verified peer identity. The digest binds:
- role = Executor;
- user SID and AppContainer SID;
- integrity RID and AppContainer flag;
- process ID and process-creation FILETIME;
- interactive session ID.

The capability ledger binds this principal digest **and** the independently random per-session connection ID, request ID, operation/schema, canonical action digest, Guardian runtime, state epoch, expiry and one-use token. OS peer verification and HMAC proof still occur before the connection object is created. The digest is a stable identity binding label, not a substitute for OS authentication or a secret.

Regression tests vary each identity field and confirm the digest changes. Hosted Windows run [50591946174](https://github.com/thupra0/JARVIS/actions/runs/50591946174) passed 12/12 jobs and 797 full-suite tests per job.

This does not close production deployment gates: installed SCM service identity provisioning, Session 0/logon-SID scoping, protected key provisioning/rotation, handle duplication/inheritance and owner Windows 11 acceptance remain open.


## Absolute authenticated session lifetime and expiry semantics — 2026-12-20

- `DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS` is one hour. The authenticated multiplexer enforces an absolute monotonic deadline that is not refreshed by successful traffic; it clamps read/write/request waits and closes the session on expiry.
- The Guardian service and Executor client use the same one-hour default. The service accepts sequential fresh sessions through `serve_forever()`; each connection repeats OS peer verification and the HMAC handshake. Protocol v1 has no in-session rekey.
- On disconnect/expiry, `GuardianActionGateway.drop_connection()` removes pending pre-STARTED requests and asks Guardian to revoke unused grants bound to the exact connection. Work already across RESERVED→STARTED remains in-flight for trusted reconciliation; no automatic retry or rollback claim is made.
- A new Executor session never inherits prior readiness. The service synchronizes the current state or forces a RUNNING Guardian back to FROZEN before new action admission.
- Hosted run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed 12/12 Windows jobs and 813 full-suite tests per job, including absolute expiry/non-refresh and sequential accept-loop coverage.
- Remaining: production HMAC key provisioning/rotation, client-process recreation orchestration, durable reconciliation of STARTED actions, SCM service hosting, interruptible native handshake waits, first-instance pipe availability window, owner Windows 11 acceptance and independent review.
