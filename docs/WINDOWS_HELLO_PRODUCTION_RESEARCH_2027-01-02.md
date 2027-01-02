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
