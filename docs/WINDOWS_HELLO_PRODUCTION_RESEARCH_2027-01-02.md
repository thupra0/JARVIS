# JARVIS Guardian — Windows Hello production authentication research

**Date:** 2027-01-02  
**Priority:** P0 — Guardian security-critical  
**Branch:** `chatgpt/windows-hello-production-2027-01-02`  
**Research base:** PR #42 head `60bef79faca6ea995b4d705d39f1a1c38565dead0b83c8eab86654fbeb87002c`, which is based on the Windows Hello verifier work and targets `work`.  
**Status:** Research update and implementation sequencing. No production broker, package, enrollment or service integration is claimed.

## Executive decision

Continue from the existing Guardian-side Windows Hello verifier, but **do not implement the broker over the currently proposed AppContainer named-pipe path without a supported cross-boundary proof**. Current Microsoft documentation says the AppContainer named-pipe restriction is for communication between UWP processes belonging to the same app. The current Guardian service is a separate Session 0 service, and the planned broker is a distinct interactive AppContainer process. A `\\.\pipe\LOCAL\...` name and a restrictive DACL do not, by themselves, prove that this cross-boundary topology is supported or secure.

This is a newly identified architecture blocker (F-03). It changes the implementation order: first settle and test a supported Session 0-to-interactive AppContainer IPC and launch topology; then build the broker against that exact transport. Do not paper over it with a full-trust helper, localhost port, shared secret, or caller-supplied PID.

## Existing verified implementation

At PR #42 head, `guardian/windows_hello.py` contains the Guardian-side challenge and assertion-verification core:

- 256-bit nonce and challenge ID.
- Domain-separated signed payload bound to purpose, runtime, state epoch, recovery flag, request, expiry and DISENGAGE phrase.
- Maximum 60-second challenge lifetime and bounded process-local one-use challenge ledger.
- Required attempt-guard and credential-store ports.
- Exact challenge/credential ID matching.
- Windows CNG RSA-2048 / exponent-65537 / PKCS#1 v1.5 / SHA-256 signature verification.
- Fail-closed handling for invalid state, expiry, replay, invalid signatures and adapter errors.

The provider is not wired into the default Guardian assembly. Credential store and attempt guard are interfaces, not production adapters. Existing hosted Python 3.15 validation is recorded in PR #42; it does not validate an installed broker or owner-machine Windows Hello flow.

## Microsoft platform findings

### 1. Windows Hello key lifecycle

Microsoft documents this flow:

1. Check support using `KeyCredentialManager.IsSupportedAsync()`.
2. Owner-present enrollment calls `KeyCredentialManager.RequestCreateAsync()`.
3. Export and register only the public key. The private key is retained by Windows and is not exposed to the app.
4. Authentication opens the existing credential using `KeyCredentialManager.OpenAsync()`.
5. Call `KeyCredential.RequestSignAsync(challengeBytes)`; Windows requests PIN/biometric user verification.
6. Guardian independently verifies the returned signature against its own enrolled public key.

Microsoft documents the signing contract as RSA PKCS#1 v1.5 with SHA-256, matching the current CNG verifier. Enrollment must be bound to this JARVIS application identity; do not use a user-wide key identifier as a substitute for package isolation. Key attestation is optional evidence and is not a substitute for process isolation or owner acceptance.

### 2. Package identity is not AppContainer

A packaged WinUI 3 desktop app normally runs at medium integrity/full trust. Package identity alone does not create AppContainer isolation. Microsoft documents explicit manifest configuration using `uap10:TrustLevel="appContainer"` and `uap10:RuntimeBehavior="packagedClassicApp"`, and removal of `runFullTrust` where it is not required. Runtime token inspection must verify the actual AppContainer flag and package SID; manifest inspection alone is insufficient.

### 3. Named-pipe compatibility is not established for this topology

Microsoft's Win32 `CreateNamedPipe` documentation states that, for AppContainer, named pipes are supported within an app container between UWP processes belonging to the same app, using the `\\.\pipe\LOCAL\` syntax. Microsoft's current IPC guidance explicitly warns not to generalize this restriction into a universal cross-AppContainer transport rule.

Therefore the current broker design's proposed Guardian-service ↔ separate-AppContainer named pipe is **not accepted as a supported design yet**. The repository already has sophisticated named-pipe identity primitives, but those primitives do not prove that this particular cross-boundary endpoint can be opened by the AppContainer broker.

### 4. Session 0 makes inherited-pipe designs non-trivial

Anonymous pipes with deliberately inherited child handles are a plausible narrow transport when the trusted parent creates the child. They avoid a globally discoverable endpoint and can be bounded by the parent and child process lifetimes. However, the approved Guardian runs as a restricted service in Session 0. Existing `docs/EXECUTOR_INTERACTIVE_SESSION_LAUNCHER_OPTIONS.md` explains that direct `WTSQueryUserToken` + `CreateProcessAsUser` generally requires LocalSystem/`SeTcbPrivilege`, which conflicts with the approved Guardian identity. A same-user Task Scheduler logon launcher is untrusted and has not demonstrated race-free process/handle containment.

So inherited anonymous pipes are a candidate, not a drop-in answer. The launch authority and handle ownership must be solved without elevating Guardian or trusting an ordinary same-user launcher.

### 5. Other IPC candidates

- **App Services:** Microsoft says both provider and consumer require package identity. This may be useful for a packaged interactive UI pair, but does not automatically connect an un-packaged Session 0 service.
- **Out-of-process COM / RPC:** possible Windows IPC families, but AppContainer caller restrictions, endpoint ACLs, activation and service identity must be demonstrated for this exact topology. Do not assume package identity makes them available.
- **Loopback sockets:** AppContainer loopback restrictions and endpoint authentication make this a poor shortcut. A localhost port is not a trusted identity boundary.
- **Full-trust companion:** rejected as an authorization authority. It may relay untrusted requests only if Guardian independently authenticates the actual OS peer and all security claims.

## Security findings and status

### F-01 — synchronous broker call can block indefinitely

The provider passes an absolute deadline to the broker and rejects late assertions, but a synchronous call can hold the process-wide authorization lock forever if the broker hangs. The broker transport must enforce a hard deadline, and Guardian must supervise/terminate an unresponsive broker without releasing native I/O memory prematurely.

### F-02 — typed phrase is not independently proven

A valid Windows Hello signature proves use of the enrolled key after Windows Hello user verification. It does not prove the person typed `DISENGAGE JARVIS` or saw the exact operation details. An ordinary same-user UI can be spoofed. Do not enable DISENGAGE until a trusted display/input mechanism is accepted, or the owner explicitly chooses a different confirmation design. The current owner-selected phrase policy remains in force; this report does not silently change it.

### F-03 — proposed cross-boundary AppContainer named-pipe path lacks platform support evidence

The existing broker design names a local AppContainer pipe but has not established that a Session 0 service and a separately packaged AppContainer process can use it under the documented Windows restrictions. This must be resolved before writing a production IPC adapter.

## Required design experiments (non-installing first)

1. Build a transport matrix for service-to-interactive communication with exact process identities and package states.
2. Verify official API constraints for each candidate: inherited anonymous handles, App Services, RPC/COM, and any broker activation route.
3. Prove how the restricted service obtains a broker in the logged-on interactive session without LocalSystem/`SeTcbPrivilege`.
4. Prove race-free process creation, Job Object containment, handle inheritance and cleanup before any broker code can run.
5. Prove broker token: exact user SID, interactive session, AppContainer flag, package SID and integrity level.
6. Prove the transport deadline and cancellation semantics; Guardian must terminate a hung broker and drain native I/O before releasing buffers/OVERLAPPED structures.
7. Only then implement the smallest broker, with no generic command surface and no optional capabilities unless justified.
8. Keep trusted display/input as a separate hard gate. AppContainer is not proof against same-user UI spoofing.

## Priority plan

| Priority | Work | Exit condition |
|---|---|---|
| P0.1 | IPC and launch-topology research | Supported, least-privilege Session 0 ↔ interactive design with explicit OS identity and process ownership |
| P0.2 | Broker protocol and process-supervision contract | Absolute deadline, bounded frames, cancellation, process kill/restart and I/O-drain semantics tested |
| P0.3 | Packaged AppContainer Windows Hello broker | Runtime token/package identity verified; create/open/sign works; only assertion returned |
| P0.4 | Protected enrollment and credential store | Owner-present enrollment; service-only ACL/integrity; rotation/revocation and restore semantics |
| P0.5 | Durable cross-process attempt limiter | Atomic, restart-persistent throttling and lockout |
| P0.6 | Trusted display/input and F-02 | Same-user spoofing/input attacks cannot forge owner approval, or owner approves a different policy |
| P0.7 | Guardian controller/service integration | Exact snapshot recheck; no AI authority; fail-closed service lifecycle |
| P0.8 | Acceptance | Owner Windows 11 PIN/biometric/cancel/unavailable/recovery tests, same-user attacker tests and independent human review |

## Explicit non-goals and safety gates

This work does not authorize service installation, elevation, package registration on the owner's machine, DACL changes, production credential enrollment, production key provisioning, TPM/registry changes, real ERP access, protected actions, or merging into `main`. The default operation registry remains empty. RESUME and DISENGAGE must remain unavailable until the corresponding end-to-end gates pass. No paid tools or services may be introduced.

## Sources

1. Microsoft, [Windows Hello](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello) — key enrollment and signing flow.
2. Microsoft, [KeyCredentialManager.OpenAsync](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager.openasync) — application credential retrieval.
3. Microsoft, [KeyCredentialManager.RequestCreateAsync](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager.requestcreateasync) — key creation.
4. Microsoft, [MSIX AppContainer apps](https://learn.microsoft.com/en-us/windows/msix/msix-container) — explicit trust-level configuration.
5. Microsoft, [App capability declarations](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) — package identity versus AppContainer.
6. Microsoft, [IPC for Windows apps](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication) — App Services, pipes, COM/RPC and trust distinctions.
7. Microsoft, [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew) — AppContainer named-pipe restriction.
8. Repository, `docs/GUARDIAN_HUMAN_CONTROL_CHANNEL_DESIGN.md` — untrusted interactive helper and trusted UI gap.
9. Repository, `docs/EXECUTOR_INTERACTIVE_SESSION_LAUNCHER_OPTIONS.md` — restricted service/session-launch constraints.


---

## Research addendum — 2027-01-02: RPC is the leading broker IPC candidate

The earlier F-03 wording was deliberately conservative. A second pass through Microsoft's UWP IPC documentation found an explicitly supported alternative:

- Microsoft states that a packaged application can connect to a Win32 RPC endpoint when its capabilities match the endpoint ACL.
- Microsoft further documents ACLing an RPC endpoint to a specific packaged application by deriving its AppContainer SID from its package family name with `DeriveAppContainerSidFromAppContainerName`.
- Microsoft's CustomCapability sample demonstrates an AppContainer client establishing an RPC connection to an NT service. That sample uses a custom capability SID, which has signing/provisioning overhead and is not automatically appropriate for JARVIS.
- The UWP IPC documentation separately states that named pipes can be shared across packages when the named-object sharing/ACL rules are followed. This qualifies the earlier statement that cross-package named pipes are categorically unavailable. The Win32 `CreateNamedPipeW` AppContainer caveat and the UWP cross-package sharing guidance need to be reconciled on the exact Windows 11 build; named pipes remain unproven for this exact service topology.

**Leading candidate for a non-installing prototype:** a single-purpose local RPC interface over `ncalrpc`, hosted by the restricted Guardian service and called by the interactive packaged AppContainer broker. The broker is the RPC client; it initiates typed requests to Guardian, receives a Guardian-generated challenge, calls Windows Hello locally, then submits the opaque assertion. Guardian never trusts a broker-supplied approval flag and independently verifies the assertion.

Required RPC security design:
1. Register only the dedicated JARVIS human-control interface; use a package-SID-specific interface security descriptor so the default RPC ACL does not accidentally deny the AppContainer or broaden access to all users.
2. Add an RPC security callback. Microsoft recommends callback-based interface security; do not rely on `RpcServerUseProtseqEp` endpoint security descriptors alone.
3. The callback must require the `ncalrpc` protocol sequence and inspect the impersonated caller token using OS APIs: exact AppContainer status, expected package SID, expected user SID and expected interactive session. Caller-provided identity fields are never authoritative.
4. Use secure-only interface registration and strict, bounded IDL types. The `ncalrpc` transport uses packet privacy, but this does not replace caller authorization.
5. Do not host unrelated RPC interfaces/protocol sequences in the same process. Microsoft warns that interfaces registered in a process can be reachable through other endpoints in that process; the callback must verify the actual transport.
6. RPC calls must be bounded at the manager-method level. Reject oversized/invalid requests, serialize state changes through GuardianController, enforce a request deadline, and do not let a blocked UI call hold Guardian's global authorization lock.
7. AppContainer package SID is a process identity boundary, not proof that the user saw the correct text. F-02 remains open.

**Launch implication:** the service does not need to create the interactive process. The packaged broker can be started by the user in the interactive session (or a later owner-approved package startup mechanism) and initiate RPC to the service. If it is absent, locked, disconnected or fails RPC, Guardian denies authentication and remains FROZEN. No Task Scheduler launcher or LocalSystem token acquisition is needed for this request/response direction. The package must be explicitly AppContainer, and the service must authenticate its actual RPC caller token.

**Status:** leading candidate only. No RPC server/client, package, service install or native acceptance has been implemented. A small Windows test must prove that a real packaged AppContainer client can call the restricted service RPC interface on Windows 11 and that same-user unpackaged and different-package callers are denied. Then test lock/logoff/session switch, flooding, spoofed endpoint, malformed RPC inputs, service restart and deadline/cancellation.

### Updated F-03

The proposed named-pipe cross-boundary path is not yet accepted because the documentation describes both same-package restrictions and cross-package sharing rules. This is an unresolved compatibility/security proof requirement, not a claim that all AppContainer-to-Win32 named-pipe communication is impossible. RPC over `ncalrpc` now has the clearest documented AppContainer-to-NT-service precedent and is the leading prototype candidate.

### Additional Microsoft sources

10. Microsoft, [UWP IPC — RPC and named-pipe sharing](https://learn.microsoft.com/en-us/windows/uwp/communication/interprocess-communication).
11. Microsoft, [Custom Capability sample — RPC to an NT service](https://learn.microsoft.com/en-us/samples/microsoft/windows-universal-samples/customcapability/).
12. Microsoft, [RpcServerRegisterIf3](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterif3) — interface security descriptor, callback and bounded RPC-size contract.
13. Microsoft, [Writing a Secure RPC Client or Server](https://learn.microsoft.com/en-us/windows/win32/rpc/writing-a-secure-rpc-client-or-server) — ncalrpc threat model and RPC security guidance.
14. Microsoft, [RpcServerUseProtseqEp](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserveruseprotseqep) — endpoint descriptor caveat.
15. Microsoft, [WTSQueryUserToken](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken) — LocalSystem and SeTcb requirement for direct session-token acquisition.


## Implementation update — F-04 package identity helper (2027-01-02)

- Implemented `_package_family_name_from_token()` in `guardian/windows_identity.py`, using the Windows `GetPackageFamilyNameFromToken` API. The helper distinguishes `APPMODEL_ERROR_NO_PACKAGE` from API errors, bounds the returned buffer, validates the package-family format and fails closed on unexpected results.
- Extended `WindowsPipePeerIdentity` and `WindowsPipePeerExpectation` with an optional exact package family name. The existing pipe-peer and AppContainer process verifiers now reject a missing or mismatched package family whenever the expectation supplies one. Existing callers that do not request package identity retain prior behavior.
- Added unit tests for valid/invalid family names, OS-token lookup, unpackaged tokens, API errors, and missing/wrong package family rejection.
- This is a reusable identity primitive, not the RPC callback or a complete broker. The RPC server must still inspect its actual impersonated token and enforce exact package identity.
- Tests have not yet been run for this new change. PR #45 was retargeted to `work` to trigger hosted Windows validation; await and inspect the safety-core workflow result. No owner-machine Windows Hello or package identity acceptance is claimed.
