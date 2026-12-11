# JARVIS — Windows IPC and Process Containment Research

- Date: 2026-12-11
- Branch: `chatgpt-work`
- Status: research and test plan; not a production transport approval
- Scope: local Windows Guardian/Core/Executor IPC, process supervision, and hostile failure testing

## Executive decision

For the current Windows-only prototype, continue testing **named pipes** rather than adding a second production TCP socket transport. The repository already has named-pipe creation, explicit DACL construction, first-instance protection, remote-client rejection, overlapped connect/read/write helpers, and peer-token inspection primitives. They are not yet integrated into a production Guardian server/client or proven against the owner-approved same-user attacker model.

Windows also supports AF_UNIX sockets, and TCP loopback can be used for IPC, but adding either now would create a second transport implementation without solving the outstanding identity, authorization, key-provisioning, or process-isolation problems. A socket is not a security boundary merely because it binds to localhost.

## Transport comparison

| Transport | Useful properties | Security/engineering costs | Current disposition |
|---|---|---|---|
| Windows named pipes | Native local IPC; kernel-enforced DACL; peer-token inspection/impersonation; message mode; remote-client rejection option; no TCP port | Correct ACLs, server authentication, role identity, impersonation cleanup, overlapped I/O lifetime and cancellation need hostile tests | **Prototype in use; continue** |
| Windows AF_UNIX | Local IPC; familiar stream-socket API; useful if cross-platform transport abstraction is later required | Filesystem endpoint ownership/ACLs and server authentication still need design; Windows support does not automatically give role identity | Research only |
| TCP loopback | Portable network protocol testing; easy client/server tooling | Port binding/hijack and address-reuse risks; network stack and firewall surface; localhost is not peer authentication; packaged-app loopback has capability restrictions | Do not add as production transport now |

### Source-backed notes

- Microsoft documents named pipes as local or network IPC and provides security descriptors controlling access to both ends. The default named-pipe DACL can grant broad read access, so JARVIS must continue using an explicit protected DACL rather than a null/default descriptor.
- `PIPE_REJECT_REMOTE_CLIENTS` is available on `CreateNamedPipeW`; JARVIS already requests it. Keep a negative test proving remote clients are rejected on supported Windows versions.
- Microsoft documents AF_UNIX support for Win32 processes beginning with Windows Insider Build 17063. This is an option for a future cross-platform transport layer, not a replacement for OS role authentication.
- Microsoft warns that `SO_REUSEADDR` can permit another process to bind an already-used port and hijack traffic; `SO_EXCLUSIVEADDRUSE` exists to address server-side port sharing. If a future TCP transport is approved, bind only to loopback, use exclusive address ownership, authenticate both peers, and never treat the loopback address as identity.
- Microsoft describes Job Objects as process-group containment: child processes normally inherit job membership unless breakaway settings allow escape. JARVIS must keep breakaway disabled, assign suspended children before resuming, and prove descendant membership and kill-on-close behavior on Windows.

## Required IPC test matrix

### Named-pipe security and lifecycle
- Pipe-name squatting and first-instance collision.
- Explicit DACL: intended Guardian service identity and one role only; deny interactive user, Everyone, Authenticated Users, anonymous, and network principals unless explicitly required.
- Remote-client rejection.
- Wrong user SID, wrong service SID, wrong restricted SID, wrong AppContainer SID, wrong integrity level, and disabled/deny-only group cases.
- Server authentication from the client side; client authentication from the server side; stale endpoint and replacement races.
- HELLO ordering before token inspection; malformed HELLO; duplicate/late HELLO; protocol downgrade.
- Message size boundary, oversized message tail, empty message, truncated message, malformed framing, and disconnect after ambiguous partial I/O.
- Concurrent read/write isolation with one distinct OVERLAPPED and event per operation.
- Cancellation races: CancelIoEx success, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, operation completing during cancellation, WAIT_FAILED, delayed completion, and completion that never arrives.
- RevertToSelf failure must be process-fatal; no request thread may be reused under an impersonated client token.

### Authenticated protocol
- Partial header and payload delivery; coalesced frames; EOF mid-frame; trailing bytes; duplicate JSON keys; invalid UTF-8; oversized declared length; nesting and node limits.
- HMAC mutation, wrong key, wrong peer, wrong session, replay, out-of-order sequence, concurrent encode/decode, and sequence exhaustion.
- Per-peer/session key provisioning and rotation; no shared Core/Executor secret that lets one role impersonate the other.
- Guardian server authentication and fresh session establishment are required before any authorization response is trusted.

### Job Object and process containment
- Create suspended -> assign to Job Object -> verify membership -> resume.
- Assignment failure, resume failure, process-exit race, PID reuse, handle-close failure, and pending-launch cleanup.
- Descendant process inheritance, nested parent Job Objects, breakaway attempts, and child process creation through alternate APIs.
- KILL_ON_JOB_CLOSE, TerminateJobObject, bounded waits, retained process handles, and unresolved process reporting.
- Environment allowlist, inherited-handle denial, executable/path replacement race, working-directory reparse points, and command-line quoting.
- Process/thread object DACL tests from a hostile same-user process. Job membership alone does not stop a same-user attacker from opening or injecting into a process if its process DACL permits it.

## Current gaps that tests must not disguise

1. The pipe primitives are not a production IPC service/client. There is no complete bidirectional Guardian/Core/Executor request dispatcher or authorization-lease transport.
2. The current fixed HELLO is not mutual server authentication. A client must authenticate Guardian before trusting a response.
3. The authenticated frame codec does not provision keys or establish OS identity. Those remain separate bootstrap responsibilities.
4. RT-38 remains open: cancellation completion still uses an unbounded drain wait. Pending OVERLAPPED/event/buffer state must never be freed early; a bounded design must retain ownership until completion or fail-stop the host.
5. Service installation, process/thread DACL enforcement, distinct role identities, and hostile same-user denial are not yet demonstrated.
6. Job Object adapter is a reference implementation and is not wired into GuardianController or a production service supervisor.
7. Hosted Windows CI is not the owner's Windows 11 laptop validation.

## Acceptance rule

Do not add TCP/AF_UNIX production transport merely to increase the number of test names. First complete and attack the selected named-pipe boundary. A second transport requires a documented threat-model reason, explicit endpoint ACL/authentication design, parity tests, and owner approval.

## References

- Microsoft, Named Pipes: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes
- Microsoft, Named Pipe Security and Access Rights: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- Microsoft, CreateNamedPipeW: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew
- Microsoft, Interprocess communications and AF_UNIX: https://learn.microsoft.com/en-us/windows/win32/ipc/interprocess-communications
- Microsoft, SO_REUSEADDR and SO_EXCLUSIVEADDRUSE: https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse
- Microsoft, Job Objects: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects
- Microsoft, CancelIoEx: https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
- Microsoft, GetOverlappedResultEx: https://learn.microsoft.com/en-us/windows/desktop/api/ioapiset/nf-ioapiset-getoverlappedresultex
