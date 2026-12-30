# Guardian human-control channel design

Status: design proposal; no control endpoint or interactive helper is implemented.

## 1. Boundary and roles

Guardian runs as a restricted Windows service in Session 0. The human interacts in an ordinary logged-on session. Session 0 must not try to show a desktop window or launch an interactive process directly.

Use a **separate Guardian-owned control endpoint** for human-control requests. Do not reuse the Guardian↔Executor action pipe or its message handlers. The interactive helper is an untrusted client: it may display status, collect a request, and relay opaque authentication material, but it is never an authorization authority and is not trusted to tell Guardian what the human approved.

The channel carries requests, not authority. Every field, including the requested control, outcome, phrase, identity, UI status, and claimed approval, is untrusted until independently verified by Guardian.

## 2. Recommended transport shape

Recommended candidate: a dedicated local Windows named pipe created by Guardian, with a separate protocol version and endpoint name from the Executor pipe.

- Guardian creates the first pipe instance and owns the server handle.
- Reject remote clients; use explicit least-privilege DACLs and scope access to the intended interactive logon/session.
- Verify the connecting token and session from the OS. Do not trust a PID, executable path, role string, or client-supplied SID.
- Treat the pipe ACL as admission control, not proof of a trusted UI. Same-user malware is in scope and may be able to connect as an untrusted requester.
- Bound frame size, outstanding challenges, request rate, connection count, wait time, and per-operation retry count. Reject malformed, duplicate, stale, or unknown messages.
- Use unpredictable request IDs and Guardian-generated nonces. Bind every response to a single pending challenge.
- The server is authoritative for state, policy, rate limiting, nonce generation, expiry, audit, and the final decision.
- The helper receives no service handle, action capability, shared signing secret, Guardian database/key, or generic command interface.

The transport is a design recommendation, not approval to create the endpoint, install a service, change a DACL, or run native acceptance tests.

## 3. Request and authority model

The helper can submit only typed requests:
- `FREEZE_REQUEST`
- `RESUME_REQUEST`
- `DISENGAGE_REQUEST`
- `DISENGAGED_RECOVERY_REQUEST`
- `INTERRUPTED_SHUTDOWN_RECOVERY_REQUEST`
- `ACTION_RECONCILIATION_REQUEST`
- read-only status/challenge polling

There is no `approved=true`, `human_authorized=true`, `disengage_confirmed=true`, `recovery_verified=true`, or equivalent accepted as proof. Client messages are proposals. Guardian verifies the exact challenge through its own injected authentication/recovery ports, checks current state and revision again, and commits the audit/state transition itself.

### FREEZE

FREEZE is the emergency, fail-safe path. A valid local request may set the signal-only emergency latch immediately; the coordinator then persists FROZEN and notifies peers. The request must not wait for a UI round trip, human confirmation, disk I/O, or peer response before the local action gate closes. Repeated FREEZE is idempotent and rate-limited. Allowing an untrusted local process to request FREEZE can cause denial of service, but must never grant it a way to resume or execute actions.

### RESUME

Guardian issues a fresh challenge bound to the current runtime ID, FROZEN state epoch, purpose, nonce, and expiry. The selected policy remains Windows Hello with a fresh nonce-bound assertion verified by Guardian; no fallback to the DISENGAGED master recovery password. Guardian verifies the assertion itself, rechecks the exact state/revision, records the authorization, and uses the existing two-phase peer FREEZE/RESUME handoff. The local action gate opens only after durable state/audit commit and current peer acknowledgement.

### DISENGAGE

Guardian issues a challenge bound to runtime ID, epoch, request ID, nonce, and a 60-second expiry. The selected policy remains the exact typed phrase `DISENGAGE JARVIS` plus a fresh Guardian-verifiable Windows Hello assertion. Guardian verifies both before entering irreversible DISENGAGING. The helper cannot submit a phrase or Boolean as proof. Cancellation is possible only before the state transition; after DISENGAGING begins, no helper command may reverse it.

### DISENGAGED recovery

This is distinct from normal RESUME and remains the only use of the dedicated master recovery password. The helper must not receive the stored verifier or any key. A protected credential-entry/verification path must produce a challenge-bound proof for Guardian; plaintext recovery credentials must not be written to logs or persisted. Guardian then requires the existing independent recovery evidence and commits only to FROZEN, never directly to RUNNING.

### Interrupted-shutdown recovery

Guardian preserves DISENGAGING and starts in recovery-only mode. The helper can request recovery and display the exact evidence checklist, but cannot supply evidence flags. Guardian performs its own human authentication and obtains worker/descendant, handle, launch-gate, action, storage-integrity, anti-rollback, identity and peer evidence through trusted Guardian-owned providers. A successful recovery creates a new FROZEN runtime only.

### Unresolved-action reconciliation

The helper may select one exact pending action and propose one disposition. The challenge binds runtime, action epoch, request ID, operation ID, canonical action digest, proposed outcome/reason, and journal revision. Guardian verifies human authorization and appends the denial/disposition to the authenticated audit history. The helper cannot mark an action complete, clear a pending record, edit history, or trigger a retry. `OUTCOME_UNKNOWN` remains explicitly unknown and is not proof of termination or rollback; separate recovery evidence and human authorization remain required.

## 4. Critical trusted-display and credential-entry gap

A generic interactive helper is not a trusted display. A malicious same-user process could replace/spoof the helper, alter the text shown, capture typed phrases/passwords, or submit a different request than the user thinks they are approving. A generic Windows Hello prompt may prove user presence for a nonce but may not display the full JARVIS action context.

Therefore, a nonce-bound assertion alone is not enough unless the user can see and verify the exact action/control being authorized through a separately trusted display path. The current design does not select or implement that path. The exact DISENGAGE phrase and the DISENGAGED master recovery password also need protected input handling; collecting them in an ordinary helper is not acceptable under the same-user attacker model.

Before implementation, select and review:
- a trusted user-presence mechanism whose assertion is verified by Guardian and bound to the complete challenge;
- a trusted display/confirmation surface that cannot be substituted by the ordinary helper;
- protected input for the DISENGAGE phrase and dedicated recovery credential;
- credential enrollment, key custody, revocation/recovery, rate limiting, lockout and account/session binding;
- behaviour when Windows Hello, the trusted display, or the interactive session is unavailable.

Do not silently treat an ordinary same-user helper as trusted, weaken the threat model, or fall back to a plain pipe message/password Boolean. If no suitable trusted path is available, RESUME, DISENGAGE, recovery and reconciliation remain unavailable; FREEZE continues to fail safe.

## 5. Audit and race requirements

- Audit request receipt, challenge creation, authorization denial/approval, stale challenge, expiry, persistence failure, and final state transition using secret-free identifiers.
- Never log phrase text, password, Windows Hello assertion, nonce secret, token, or private key.
- Authorization is one-time, short-lived, purpose-bound, state/revision-bound and replay-resistant.
- Recheck state, epoch, runtime ID, pending action identity and journal revision after authentication and immediately before commit.
- Serialize state changes through GuardianController. A FREEZE racing any other request wins by closing the emergency gate; stale RESUME acknowledgements cannot reopen it.
- A lost response must not cause the helper to replay a control or action. The helper queries status by request ID; Guardian returns the recorded outcome without repeating the side effect.
- Helper disconnect, crash, or compromise must not change Guardian's authority or leave a protected gate open.

## 6. Implementation sequence and gates

1. Owner/security review of this design, especially trusted display and credential entry.
2. Select the trusted human-presence/display mechanism and define a typed challenge/response contract.
3. Add a fake transport and deterministic tests for replay, stale revision, wrong purpose, expired nonce, helper forgery, disconnect, concurrent FREEZE, and audit failure.
4. Only after the trust mechanism is accepted, implement a non-privileged helper and separate control protocol.
5. Owner-approved native Windows tests for service identity, pipe DACL, same-user attacker access, secure display/input, session changes, and emergency FREEZE latency.
6. Only after separate approval, compose the channel into a non-installing SCM prototype. No service installation, elevation, DACL modification, or protected-action enablement is implied.

## 7. Current implementation boundary

The existing `GuardianExecutorPipeService` is an authenticated Guardian↔Executor action/control prototype. Its `GuardianIpcControlCoordinator` handles Guardian-originated FREEZE/RESUME/SHUTDOWN messages to the Executor peer. It is not a human-owner control channel. The repository has typed controller authorization/recovery ports, but production Windows Hello verification, a trusted interactive display/input path, the Session 0 human-control endpoint, and the user-session helper are not implemented.

This proposal does not claim that Windows Hello, a named pipe, or a same-user helper alone defeats same-user malware. Guardian remains NOT PRODUCTION-READY and protected actions remain disabled.
