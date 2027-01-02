# JARVIS Guardian — Windows Hello broker design constraints

**Status: research/design only. No broker implementation or owner deployment approval.**

## Purpose

Define the safe implementation boundary for the missing interactive Windows Hello broker. This document does not approve a package identity, installation, trusted UI design, IPC transport or production authentication.

## Verified Windows API contract

Microsoft's Windows Hello developer guide documents the following:

- The app checks support with `KeyCredentialManager.IsSupportedAsync()`.
- Enrollment uses `KeyCredentialManager.RequestCreateAsync()`; the app receives a public key, while the private key is not exposed to the app.
- Authentication uses `KeyCredentialManager.OpenAsync()` followed by `KeyCredential.RequestSignAsync()`. The user must complete Windows Hello PIN/biometric verification.
- `RetrievePublicKey()` returns an ASN.1-encoded `PublicKeyInfo`; Microsoft's sample converts it to a CNG key blob.
- `RequestSignAsync` signs the raw challenge bytes using RSA PKCS#1 v1.5 and SHA-256. The Guardian verifier must keep matching that exact contract.

Sources:
- Microsoft Windows Hello developer guide: https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello
- Microsoft AppContainer MSIX configuration: https://learn.microsoft.com/en-us/windows/msix/msix-container
- Microsoft app capability/package model: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations

## Package identity is not enough

A packaged WinUI 3 desktop app defaults to full trust / medium integrity unless explicitly configured otherwise. MSIX package identity alone does not create an AppContainer boundary. Microsoft's documentation shows the required AppContainer manifest configuration:

- `uap10:TrustLevel="appContainer"`
- `uap10:RuntimeBehavior="packagedClassicApp"`
- no `runFullTrust` restricted capability

UWP apps are AppContainer by default. Any WinUI 3/desktop package must be inspected at runtime; manifest text alone is not acceptance evidence.

A Microsoft External Staff response on the Windows Hello credential-scoping question states that full-trust packaged desktop apps fall back to user-level KeyCredential scoping, while a true AppContainer package is required for package-level credential isolation. The same thread records a contradictory same-user test which was later explained by the test app actually running at mediumIL rather than inside AppContainer. Because this is a support-thread explanation rather than a normative API contract, JARVIS must independently test the exact behavior on supported Windows builds.

Reference: https://learn.microsoft.com/en-us/answers/questions/5912130/what-is-the-security-boundary-of-windows-hello-key (responses dated 2026-06-09 and 2026-06-17).

## Required broker topology

1. Guardian remains the sole authorization authority and owns the challenge, nonce, purpose, runtime ID, epoch, expiry and request ID.
2. The interactive broker is a separately packaged process running with a verified AppContainer token and stable package identity. It must not request `runFullTrust` or optional capabilities without a reviewed, documented need.
3. Guardian verifies the broker's actual OS token identity, package SID, AppContainer flag, user SID and interactive session. Caller-supplied role strings, PIDs, executable paths or shared secrets are not identity proof.
4. The broker displays the operation and current context, requires exact typed `DISENGAGE JARVIS` for DISENGAGE, and only then invokes Windows Hello signing.
5. The broker returns only the signature and opaque credential identifier. Guardian loads the enrolled public key from its own protected store and verifies the signature independently.
6. Broker IPC must enforce the absolute deadline. Guardian must supervise the broker process and fail closed if it becomes unresponsive. The current synchronous provider cannot independently interrupt a hung broker call.
7. The default Guardian assembly remains unconfigured until enrollment, storage, rate limiting, IPC, UI/input and adversarial acceptance are complete.

## Same-user attacker and trusted UI constraints

AppContainer isolation may protect the KeyCredential namespace from other same-user processes, but it does not by itself prove that the interactive UI is trustworthy. The same-user malware threat model remains in scope.

Before any production use, test:
- a separate same-user unpackaged process cannot open or sign with the broker's KeyCredential;
- a separate AppContainer with a different package identity cannot open or sign with it;
- a same-package second process cannot trick the broker into signing an arbitrary challenge;
- endpoint squatting, stale broker instances, PID reuse, process restart, session switching and user logoff;
- overlay/spoofing, foreground-stealing, synthetic input, accessibility/UI automation and malicious launch arguments;
- cancellation, timeout, broker termination, lockout, Windows Hello unavailable, PIN reset and key revocation.

The current Guardian verifier does not independently prove that the person typed the phrase. The signed challenge includes the phrase constant and the broker receives it as an instruction, but a broker that ignores the instruction can still obtain a valid Windows Hello signature and the provider will approve it. This is a trust boundary, not a cryptographic proof of typed input. If the platform cannot provide a defensible trusted display and typed-phrase input path against same-user malware, do not claim the phrase is a security factor; replace it with a different owner-approved confirmation mechanism before enabling DISENGAGE. Windows Hello's own OS prompt remains necessary but does not prove that the operation text shown by the app was authentic.

## Enrollment and lifecycle

- Enrollment must be explicitly initiated by the owner in an interactive session.
- The app creates the credential and exports only its public key.
- Guardian stores the public key in a service-only, integrity-protected store; broker responses never supply or replace the trust anchor.
- Credential identifier is an identifier, not a secret.
- Define owner-authorized rotation, revocation, PIN-reset/lost-key recovery and failed-enrollment cleanup.
- TPM attestation is optional evidence, not a substitute for the same-user process boundary. Do not silently require TPM if the supported laptop lacks it; document the resulting assurance level.

## Acceptance gates

No service install, package registration, credential enrollment or machine configuration change is authorized by this research note. Before implementation can be called production-ready, the owner must accept the final package/deployment design and the following evidence must exist:

1. Reproducible AppContainer package build and manifest inspection.
2. Runtime proof of AppContainer token and expected package SID.
3. Windows Hello create/open/sign tests on the owner's Windows 11 machine.
4. Same-user cross-process credential-isolation tests, including the unpackaged and different-package attackers.
5. Trusted display/input review and adversarial UI tests.
6. Guardian ↔ broker IPC identity, deadline, cancellation and process-supervision tests.
7. Protected enrollment/store and durable attempt-limiter acceptance.
8. Independent human security review.

Until then, Windows Hello remains a tested Guardian-side signature-verification core, not production authentication. Protected actions remain disabled.


---

## 2027-01-02 research update — broker transport candidate

The original named-pipe proposal is not yet accepted for a Session 0 service ↔ separate AppContainer broker. Microsoft's UWP IPC guidance says named pipes may be shared across packages when the named-object ACL rules are followed, while the Win32 CreateNamedPipe documentation describes an AppContainer same-app restriction. This conflict must be tested on the exact supported Windows 11 build; do not claim either universal support or universal impossibility.

**Leading candidate:** a one-purpose `ncalrpc` RPC interface hosted by the restricted Guardian service. The interactive packaged AppContainer broker initiates calls to Guardian. Microsoft explicitly documents packaged AppContainer clients connecting to Win32 RPC endpoints when the package's capabilities/SID match the interface ACL, and its CustomCapability sample demonstrates RPC to an NT service.

For JARVIS, prefer a package-SID-specific interface ACL plus a strict RPC security callback over a custom capability that requires OEM/IHV signing. The callback must verify the actual RPC protocol sequence and impersonated caller token (AppContainer flag, package SID, user SID and session). Do not rely on endpoint ACL alone; Microsoft recommends callback-based interface security and warns that an interface can be reachable through other endpoints registered in the same process. Keep this RPC server isolated to the dedicated interface/process.

This is a candidate for a non-installing Windows 11 probe, not an approved production transport. It must pass positive packaged-AppContainer and negative same-user unpackaged/different-package tests, plus malformed-input, flood, restart, session-change and deadline tests. The AppContainer package and Guardian service must not be installed/registered on the owner's machine as part of this research.

See `docs/WINDOWS_HELLO_PRODUCTION_RESEARCH_2027-01-02.md` for source links and the complete security contract. F-01 and F-02 remain open.
