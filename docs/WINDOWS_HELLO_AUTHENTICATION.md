# JARVIS Guardian — Windows Hello Authentication

**Status: Guardian-side verifier implemented; production end-to-end authentication is NOT complete.**

This document records the Windows Hello implementation boundary. The owner-selected policy remains unchanged:

- Normal FROZEN → RUNNING requires a fresh, nonce-bound Windows Hello assertion verified by Guardian.
- If Windows Hello is unavailable, Guardian remains FROZEN. There is no fallback to the DISENGAGED master recovery password.
- DISENGAGE requires the exact typed phrase `DISENGAGE JARVIS` and a fresh Guardian-verifiable Windows Hello assertion bound to the current runtime, epoch and request. The confirmation window is at most 60 seconds.
- DISENGAGED recovery remains a separate master-recovery-password path.

## Implemented in this branch

`guardian/windows_hello.py` supplies the Guardian-side challenge and assertion-verification core:

1. Generates a fresh 256-bit nonce and unique challenge ID.
2. Domain-separates and deterministically encodes the signed challenge.
3. Binds the challenge to purpose, runtime ID, state epoch, recovery-required flag, request ID, issue/expiry times and (for DISENGAGE) the exact typed phrase.
4. Limits challenge lifetime to 60 seconds and keeps a bounded, process-local, one-use challenge ledger. Restart discards every outstanding challenge.
5. Requires a durable attempt guard to approve an attempt before reading the credential or prompting. Missing, non-boolean, throttled or failing guards deny authentication.
6. Requires the assertion's challenge ID and credential ID to match the exact pending challenge and enrolled credential.
7. Verifies the 2048-bit CNG RSA public-key blob and RSA PKCS#1 v1.5/SHA-256 signature using Windows CNG. Malformed keys, wrong signatures, expired assertions, broker failures and storage failures deny authentication.
8. Serializes Windows Hello prompts process-wide to bound concurrent authentication work.

The provider implements the existing `NormalHumanAuthorizationProvider` interface and can be composed with the separate `ScryptMasterRecoveryVerifier`. It is not wired into the default Guardian assembly.

## Required production topology

The Windows Hello prompt must not be shown by the Session 0 Guardian service. A separate interactive broker must run under a distinct, provisioned AppContainer identity and communicate with Guardian over an endpoint whose ACL and peer identity are verified by Guardian.

The intended flow is:

1. Guardian creates the challenge and sends it to the interactive broker over the restricted broker channel.
2. The broker displays the operation and current runtime context.
3. For DISENGAGE, the broker requires the exact phrase before asking Windows Hello to sign.
4. The broker uses `KeyCredentialManager.RequestSignAsync` to request a Windows Hello-protected signature. The private key is never returned to JARVIS.
5. Guardian loads the enrolled public key from its protected credential store and independently verifies the signature.
6. Guardian consumes the one-use challenge and records successful authentication through the durable rate limiter.
7. The existing controller still checks that the exact Guardian snapshot has not changed before applying the state transition.

The interactive broker must be a separate, OS-isolated process. A same-user full-trust helper, a caller-supplied `True`, a UI-only consent result, a password prompt, or a shared secret is not an acceptable substitute.

## Production blockers

The following components do not yet exist and are deliberately represented as required injected ports:

- **Interactive broker:** no packaged/AppContainer Guardian authentication UI, no `KeyCredentialManager` registration/signing client, and no broker IPC endpoint are implemented.
- **App identity:** the existing AppContainer work is prototype-only. A stable package identity, actual AppContainer execution, broker process-object protections and same-user attack acceptance are not yet established.
- **Credential enrollment/store:** no owner-present first-enrollment ceremony, public-key persistence adapter, service-only ACL, integrity protection, revocation/re-enrollment procedure or attestation policy exists.
- **Durable rate limiter:** no cross-process, restart-persistent attempt guard with atomic lockout semantics exists.
- **Service integration:** the production Guardian service does not yet instantiate this provider or bridge Session 0 to the interactive broker.
- **Hardware acceptance:** no Windows Hello PIN/biometric, cancellation, unavailable-device, TPM-attestation or recovery acceptance run has been performed on the owner's Windows 11 machine.

Until every item above is implemented and adversarially accepted, production authentication remains unavailable and the default Guardian must continue to fail closed. This branch does not enable protected actions, install a service, provision credentials, change machine security settings or claim production readiness.

## Cryptographic contract

The verifier accepts only the Windows Hello `BCRYPT_RSAPUBLIC_BLOB` shape for a 2048-bit RSA key with exponent 65537 and verifies RSA PKCS#1 v1.5 with SHA-256 using Windows CNG. The public-key blob is not secret, but its enrollment and storage integrity are security-critical. Microsoft documents that `KeyCredential.RetrievePublicKey()` returns an ASN.1-encoded `PublicKeyInfo` blob; the broker/enrollment adapter must convert that format to the exact CNG `BCRYPT_RSAPUBLIC_BLOB` accepted by Guardian before registration.

The signed message is prefixed with `JARVIS-WINDOWS-HELLO-AUTH\0v1\0` and contains the exact challenge fields. A fresh nonce prevents replay; the runtime/epoch binding prevents cross-runtime or stale-state reuse; purpose separation prevents a RESUME assertion from authorizing DISENGAGE.

No credential is accepted from the broker response. Guardian obtains the verification key only from its injected protected credential store.

Microsoft API references: [Windows Hello developer guide](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello) documents the challenge-signing flow and specifies RSA PKCS#1 v1.5 with SHA-256 for `KeyCredential.RequestSignAsync`; [RequestSignAsync API reference](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync) documents the user-prompted signing operation. The CNG verifier uses the matching [BCRYPT_PKCS1_PADDING_INFO](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_pkcs1_padding_info) and [BCRYPT_RSAKEY_BLOB](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob) formats.

## Verification status

- Unit tests cover challenge construction, purpose/runtime/epoch/recovery binding, exact DISENGAGE phrase binding, one-use consumption, expiry, broker/store/rate-limit failures, wrong credential IDs, wrong challenge IDs and invalid signatures.
- A Windows-only integration test generates a disposable RSA key using Windows CNG and verifies a real RSA PKCS#1 v1.5/SHA-256 signature, then checks message/signature tampering rejection.
- Corrected safety-core [53283733260](https://github.com/thupra0/JARVIS/actions/runs/53283733260) passed 13/13 Windows jobs (Python 3.11–3.14 × 3); inspected Python 3.11, 3.12, 3.13 and 3.14 logs each report 1,005 full-suite tests and passing CNG PKCS#1 v1.5 sign/verify/tamper tests.
- Full-history Gitleaks [53284008288](https://github.com/thupra0/JARVIS/actions/runs/53284008288) passed on the final PR head: 3,410 commits scanned, no leaks found.
- The earlier PSS implementation and its CI evidence are superseded. Hosted CNG tests do not replace Windows Hello hardware/UI acceptance on the owner's Windows 11 machine.
