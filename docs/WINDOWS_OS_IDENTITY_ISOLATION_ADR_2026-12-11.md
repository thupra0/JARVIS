# JARVIS — Windows OS Identity Isolation Prototype ADR

- Date: 2026-12-11
- Branch: chatgpt-work
- Inspected baseline: 2a73777d48a87032baf5602b89e1e7f8489cc30171b336341423e919478bfa88
- Status: engineering direction for a disposable prototype; not production-approved or implemented
- Security objective: defend Guardian and role boundaries against malicious software running with the same ordinary standard-user account as the interactive owner.

## Decision direction

### Guardian: separate service identity

Prototype Guardian as a Windows service running under its dedicated virtual service account NT SERVICE\\JARVISGuardian, configured with a restricted service SID. Do not run the runtime as LocalSystem or an administrator. The service must own its process, state, authorization gate, audit store and IPC endpoint. The service's process and service-object DACLs must deny the interactive user's ordinary processes access to memory, thread creation, handle duplication, termination, service stop and service reconfiguration.

Service installation/configuration may require one-time administrator consent. This is a deployment requirement, not permission to run Guardian elevated continuously. The owner has not yet approved this operational model; see OWNER_REVIEW.md §F2.

### Core and Executor: distinct AppContainer principals

Prototype separate AppContainer profiles/SIDs for Core and Executor. Each receives only capabilities required for its role. Core must not receive Executor capabilities or secrets. AppContainer launch must use Windows' security-capabilities process attribute, not a role string or environment variable.

AppContainer is not automatically sufficient: inspect child process object DACLs, integrity levels and effective token groups. Test cross-container access and handle acquisition. Executor's desktop automation, browser, file dialogs, network and child-process requirements may not fit the sandbox. Do not grant broad capabilities as a shortcut.

### Interactive broker: untrusted and narrow

A per-user broker may present UI and relay a small set of typed requests. It is not a policy authority and must not accept arbitrary commands, scripts, caller-selected process handles, arbitrary paths, or a generic execute request. Guardian independently validates every operation and its exact target/parameters. The broker cannot mint authorization or change Guardian state.

## Required Windows implementation sequence

1. Build a disposable service installer/probe and verify the service token, restricted service SID, service-object DACL, process DACL and runtime privileges.
2. From a second process running as the same standard user, attempt OpenProcess with PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_TERMINATE, query and synchronize rights. Record exact granted/denied masks. Any unexpected sensitive access is a blocker.
3. Attempt service stop, configuration change, binary replacement and service restart as the ordinary user. All unauthorized operations must fail.
4. Create two AppContainer profiles and launch harmless probes. Record package SIDs, integrity levels, capabilities, process DACLs and child-process behavior.
5. Attempt cross-role process access, memory access, thread creation, handle duplication, endpoint access and capability reuse. Core must not obtain Executor authority.
6. Create Guardian's named pipe with an explicit security descriptor. Test default ACL avoidance, squatting, remote clients, wrong-token clients, duplicate instances and stale endpoints.
7. Fuzz the narrow broker protocol with arbitrary command strings, path traversal, UNC paths, handle values, oversized messages, replay and malformed schemas.
8. Test process/service restart, crash, power-loss recovery, PID reuse and concurrent FREEZE/action requests.
9. Test compatibility for browser control, desktop UI, file selection, network access and child processes. Any incompatible operation remains disabled until a broker boundary is reviewed.
10. Run the harness on the owner's actual Windows 11 build and in hosted Windows CI. Hosted CI does not replace local validation.

## Security references

- Microsoft, Launch an AppContainer: https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer
- Microsoft, SERVICE_SID_INFO: https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info
- Microsoft, Named Pipe Security and Access Rights: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- Microsoft, Process Security and Access Rights: https://learn.microsoft.com/en-us/windows/desktop/ProcThread/process-security-and-access-rights

## Explicit non-claims

This ADR does not implement the service, AppContainer launcher, IPC, ACLs, peer authentication, broker, or authorization bridge. It does not establish that AppContainer supports the required desktop automation. It does not protect against a local administrator, kernel compromise, or arbitrary code execution inside Guardian. No protected automation is enabled by this document. The same-user attacker requirement remains unsatisfied until the negative tests pass.
## Implementation progress — 2026-12-11

The first disposable AppContainer identity probe now exists at tools/windows_identity_harness/appcontainer_probe.py and is wired into the Windows safety workflow. It verifies two different package SIDs and Low integrity on harmless launched children. The initial hosted run is pending. This is not the service identity or same-user process-access proof required for acceptance.

## Hosted verification result — 2026-12-11

Workflow 48783930240 passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each. The AppContainer probe passed in all 12 jobs on tested code/workflow SHA 3f51e7a6909d0908fa2c891418855e1d9821e1bba09239bd68b3298c8b0e5a84. Later commits were documentation-only.

The result validates only AppContainer child token identity (distinct package SIDs and Low integrity) on hosted Windows. It does not validate process DACL denial, same-user malware resistance, the Guardian service identity, IPC, or the broker. Local Windows 11 verification remains required.

## Peer-token verification primitive — 2026-12-11

Added guardian/windows_identity.py. For a connected named-pipe client handle, it impersonates the peer, opens the current thread token, reads the user SID, AppContainer SID/flag and integrity level, reverts impersonation, and checks the identity against provisioned expected SIDs. This avoids PID-based identity inference and rejects a wrong user, wrong AppContainer role, or non-Low-integrity peer.

This primitive does not create/configure the named pipe, set its DACL, authenticate Guardian to the client, provision session keys, or protect the Guardian process/service object. It is not connected to GuardianController. Focused Windows CI is pending; local Windows 11 verification remains required.

## Explicit Guardian pipe endpoint primitive — 2026-12-11

The Windows adapter now builds a protected DACL and creates one local-only message-mode pipe instance with PIPE_REJECT_REMOTE_CLIENTS and FILE_FLAG_FIRST_PIPE_INSTANCE. The DACL grants SYSTEM and the provisioned Guardian service SID full access, and the exact role AppContainer SID read/write access; it does not grant the interactive user or broad Authenticated Users access. Endpoint namespace and buffer sizes are validated; handle inheritance is disabled.

A Windows-only test creates the pipe and verifies a second first-instance creation fails. This validates endpoint creation mechanics, not service identity, actual AppContainer client connection, token verification end-to-end, server authentication, protocol/session keys, or GuardianController integration.

## Bounded connection accept — 2026-12-11

The pipe creator now enables overlapped I/O. A bounded ConnectNamedPipe helper uses an event and cancellation, waits for pending I/O completion before releasing the event, and handles a client-connect race at timeout. The timeout is explicitly bounded. This closes the indefinite blocking accept issue for this prototype primitive only; it does not implement message reads/writes or a complete service loop.

## Red-team corrections — 2026-12-11

Two Windows API details changed the prototype:
1. Named-pipe FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. The client ACE now grants only SYNCHRONIZE, FILE_READ_DATA and FILE_WRITE_DATA (0x00100003), not generic write.
2. ImpersonateNamedPipeClient uses the security context of the last message read. The server must read the fixed bounded HELLO first, then inspect the peer token, before any other request is processed.

Both are covered by regression checks. Effective DACL access denial and end-to-end AppContainer-to-service IPC remain unverified.

## Architecture correction: service identities are primary — 2026-12-11

The earlier proposal to use distinct AppContainer package SIDs as the primary Core/Executor role identities is superseded. An AppContainer SID is an identity label, not a secret credential inaccessible to same-user software. A same-user attacker may be able to create or launch a process under the same AppContainer profile. Do not treat package SID equality as proof of an exclusive trusted role.

The revised prototype direction is three separate Windows services under distinct virtual service accounts:
- Guardian: NT SERVICE\JARVISGuardian
- Core: NT SERVICE\JARVISCore
- Executor: NT SERVICE\JARVISExecutor

Each service must be configured with SERVICE_SID_TYPE_RESTRICTED (value 3), run without broad administrator/LocalSystem rights, and receive only its own service/object/IPC permissions. AppContainer may additionally sandbox child workers, but it is not the primary role identity. Desktop/UI operations remain behind a narrow untrusted per-user broker; the broker does not become an authorization authority.

The named-pipe service-peer verifier now checks the connected client's impersonation token: TokenUser must equal the provisioned service SID, the SID must appear in TokenGroups, and it must appear in TokenRestrictedSids. This is a contract-level implementation only; native service installation, real service-token inspection, service/process DACL tests and same-user attack denial remain unimplemented.

This direction requires one-time administrator installation/configuration. OWNER_REVIEW.md §F2 is still OPEN; no service is installed and no privilege/deployment policy is approved by implication.

The identity adapter now resolves service SIDs using LookupAccountNameW for NT SERVICE\\<name>, validates the NT SERVICE domain and S-1-5-80 SID structure, and includes a Windows test against the built-in EventLog service. It does not install JARVIS services or prove their tokens are restricted.

A Windows service configuration helper now queries SERVICE_SID_INFO and can set SERVICE_SID_TYPE_RESTRICTED (3) only for the allowlisted JARVISGuardian, JARVISCore and JARVISExecutor services. It refuses to modify a running service and verifies the persisted setting. It does not install services, set their accounts or DACLs, launch service binaries, or start them.
