# Guardian WebAuthn Human-Authorization Design

**Status:** selected design direction; no production implementation or credential enrollment exists.  
**Authority:** owner-delegated decisions in DECISIONS.md §12.3.  
**Target:** Windows 11 desktop client + restricted Guardian service in Session 0.  
**Budget:** Windows inbox APIs only; no paid service, cloud account or hosted authentication provider.

## 1. Security objective

Provide Guardian with cryptographic proof that a registered authenticator approved one fresh, narrowly defined emergency transition. The client UI, Core, voice pipeline and AI model are not authorities. A Boolean such as approved=true, a button click reported by an untrusted process, a voice phrase, a password typed into a broker, or a cached session approval is not proof.

Use the Windows native WebAuthn API with Windows Hello or an external FIDO2 authenticator. Microsoft documents WebAuthNAuthenticatorGetAssertion as producing an assertion signature representing user consent to a specific transaction. The API accepts a window handle for its UI, an RP ID, client data and assertion options. The options expose an effective user-verification requirement. The design therefore requires user verification, not merely a touch/presence signal.

## 2. Allowed transitions

- FROZEN -> RUNNING: requires a fresh WebAuthn assertion for the current Guardian runtime and state epoch.
- RUNNING/FROZEN -> DISENGAGING: requires a separate fresh assertion for DISENGAGE plus an explicit confirmation step before Guardian commits DISENGAGING.
- FREEZE: remains immediate, one-step and available without WebAuthn.
- No WebAuthn assertion can authorize a computer action, create an Executor capability, change an operation registry or override a Guardian denial.

If the authenticator, enrollment, UI, verifier, key store or IPC path is unavailable, the transition is denied and the current safe state remains unchanged.

## 3. Challenge protocol

Guardian, not the UI, creates a cryptographically random challenge. The canonical challenge payload binds:

- protocol version and purpose;
- exact transition identifier (RESUME or DISENGAGE);
- Guardian runtime ID and current state epoch;
- a fresh 256-bit nonce;
- issue time and a short expiry (60 seconds maximum);
- the digest of the exact confirmation text/transition context;
- the provisioned credential ID allow-list.

The challenge is single-use. Guardian marks it consumed before accepting the assertion. A cancelled, expired, malformed, replayed or mismatched assertion cannot be retried against the same challenge; the UI requests a new challenge. A stale challenge from a previous runtime or epoch is rejected.

The interactive control process forwards the complete assertion bytes to Guardian. It must not translate the assertion into a Boolean. Guardian independently verifies the assertion against the stored public credential and its own challenge record.

## 4. Assertion verification requirements

The Windows WebAuthn client must:

1. Call WebAuthNGetApiVersionNumber and reject unsupported API versions.
2. Call WebAuthNAuthenticatorGetAssertion using a fixed RP ID and a Guardian-created client-data challenge.
3. Set dwUserVerificationRequirement to WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED.
4. Restrict the allowed credential list to credentials provisioned for this Guardian installation.
5. Supply a valid interactive window handle for the Windows authenticator UI. The UI process has no Guardian authority and cannot decide whether an assertion is accepted.
6. Forward the returned credential ID, authenticator data, client-data JSON, signature and user handle without modification.
7. Release native assertion memory using WebAuthNFreeAssertion on every success and failure path.

Guardian must verify, independently:

- the exact challenge bytes, purpose, runtime ID, state epoch, expiry and one-use status;
- the expected RP ID hash in authenticator data;
- client-data type, challenge and the exact native-client origin policy selected during Windows 11 testing;
- the credential ID is enrolled and not revoked;
- the signature verifies with the enrolled public key and approved COSE algorithm;
- the authenticator data reports user presence and user verification;
- credential counter/backup-state semantics are handled according to the selected authenticator profile. Counter rollback or ambiguous credential state fails closed; do not assume all authenticators provide a strictly increasing counter.

Do not trust client-supplied user identity, credential display name, RP ID, origin, verification flag or success Boolean. Those values must be parsed and verified from the signed assertion and Guardian's protected enrollment record.

## 5. Enrollment and recovery

Enrollment is a separate owner-authorized maintenance ceremony:

- Guardian creates a fresh registration challenge.
- The owner completes WebAuthNAuthenticatorMakeCredential using the selected fixed RP ID and user-verification requirement.
- Maintenance validates the returned attestation/credential structure and stores only the credential ID, public key, algorithm, user handle, registration metadata and status.
- The private key remains in the authenticator. Guardian never receives or stores it.
- Support at least two separately enrolled authenticators where available to reduce lockout risk. Each credential is independently revocable.
- Credential replacement or recovery requires the owner-authorized maintenance process, an audit event and a new FROZEN runtime. There is no password, voice or AI recovery fallback.

The RP ID and native client-data origin policy must be validated on the actual Windows 11 target before enrolling a production credential. Do not guess a domain or assume browser-origin rules map unchanged to a native Win32 client.

## 6. Trusted display and same-user threat model

The WebAuthn prompt is Windows-owned UI, but the project must not assume it displays the complete transaction details or that an arbitrary application window is trustworthy. The interactive client must be a fixed, signed, least-privilege component installed in a protected location. Guardian independently supplies the challenge and verifies the assertion. A malicious same-user process may attempt to trigger nuisance prompts or spoof surrounding UI; it must not be able to forge the assertion or substitute a different Guardian challenge.

Before enabling resume or DISENGAGE, Windows 11 acceptance must establish:
- the authenticator prompt is Windows-owned and cannot be replaced by a same-user overlay in the relevant interaction;
- the displayed relying-party identity is stable and unambiguous;
- the trusted confirmation surface clearly identifies the exact transition and current Guardian state;
- a compromised or replaced UI process cannot forge an assertion, alter the challenge or bypass Guardian verification;
- lock screen, multiple sessions, fast-user-switching, remote desktop, disconnected sessions and UI timeout all fail closed.

If the trusted display requirement cannot be met, WebAuthn is not sufficient for production emergency authorization and resume/DISENGAGE remain disabled.

## 7. Rate limiting and audit

- At most one outstanding challenge per transition and Guardian runtime.
- Challenge expiry: 60 seconds maximum.
- At most five invalid assertion attempts per rolling minute, then a 60-second cooldown. Do not permanently lock out the installation from an attacker-triggered denial-of-service.
- Record challenge issued, cancelled, expired, rejected, accepted, credential revoked and cooldown events. Store no private key, raw authenticator secret or reusable assertion.
- An accepted assertion is consumed once and cannot authorize a second transition.

## 8. Required tests

### Pure/synthetic
- challenge canonicalization and digest binding;
- wrong purpose, runtime, epoch, nonce, RP ID, origin and credential rejection;
- missing UP/UV flags, invalid signature, malformed authenticator data and unsupported algorithm rejection;
- expired, duplicate, replayed and concurrent challenge consumption;
- cancellation, native API failure and memory cleanup paths;
- credential revocation and counter/backup-state anomalies;
- assertion accepted for RESUME cannot authorize DISENGAGE and vice versa.

### Windows 11 integration
- Windows Hello platform authenticator registration and assertion;
- external FIDO2 key registration/assertion where available;
- user-verification-required behaviour;
- locked/unlocked desktop, multiple sessions, fast user switching and RDP;
- trusted UI/window ownership and same-user overlay/spoof attempts;
- Guardian service receives and verifies assertion over the authenticated local pipe;
- Guardian restart invalidates all prior challenges and starts FROZEN.

## 9. Microsoft references

- Windows WebAuthn API overview: https://learn.microsoft.com/en-us/windows/win32/webauthn/-webauthn-portal
- WebAuthNAuthenticatorGetAssertion: https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion
- Assertion options and user-verification requirement: https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_get_assertion_options
- WebAuthN functions and cleanup APIs: https://learn.microsoft.com/en-us/windows/win32/webauthn/webauthn-functions
- WebAuthN constants: https://learn.microsoft.com/en-us/windows/win32/webauthn/webauthn-constants

## 10. Implementation status

A pure in-memory challenge lifecycle prototype now exists; see the 2026-12-14 checkpoint above. No native WebAuthn registration, assertion parser, signature verifier, protected credential store, trusted UI or GuardianController adapter has been implemented. This document remains a design contract. Keep the human authorization verifier unavailable and protected transitions disabled until the native and Windows 11 tests above pass.


## 2026-12-14 — Native WebAuthn UI boundary clarification

Microsoft's native WebAuthNAuthenticatorGetAssertion API takes an HWND described as the window handle used to display the UI. A Session 0 Guardian service cannot assume it owns a usable interactive window. The call therefore belongs in a fixed interactive user-session component, while Guardian remains the authority that creates the nonce-bound challenge and independently verifies the returned assertion.

The HWND parameter does **not** by itself prove that the owner saw the exact Guardian transition details. The Windows-owned authenticator UI proves the authenticator ceremony/user-verification path; the project must separately prove that the surrounding trusted confirmation surface displays the exact transition, state, epoch and consequences, and that same-user malware cannot spoof, replace or overlay that information. A challenge digest bound to the assertion prevents substitution after Guardian issues it, but it does not prove that the human was shown the corresponding digest contents.

Required design consequences:
- The interactive client must be a fixed, signed, least-privilege component; it cannot choose transition purpose, challenge, epoch, RP ID or credential policy.
- Guardian sends a typed, authenticated confirmation request. The client renders the exact canonical details supplied by Guardian, then invokes Windows WebAuthn with a valid HWND.
- Guardian verifies the assertion independently and consumes the challenge once. The UI process's Boolean result is never authority.
- Session 0/service restart, disconnected session, RDP, fast user switching, multiple concurrent authenticator requests, UI timeout, overlay/spoof risk or inability to prove the trusted display all fail closed.
- Before a new authenticator operation, abort any other in-progress operation in that authenticator session using WebAuthNCancelCurrentOperation as required by the API remarks.
- If the exact transaction display cannot be trusted against the same-user attacker, WebAuthn user verification alone is insufficient for RESUME or pre-DISENGAGE. Keep those transitions disabled.

Microsoft references:
- [WebAuthNAuthenticatorGetAssertion](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion) — HWND is the window used to display the UI; the API returns a signed assertion.
- [Windows WebAuthn API](https://learn.microsoft.com/en-us/windows/win32/api/_webauthn/) — native API surface and supporting structures.


## 2026-12-14 — Pure challenge lifecycle prototype added

A pure, in-memory challenge ledger now exists in guardian/webauthn_challenge.py, with 21 synthetic tests in tests/test_guardian_webauthn_challenge.py and inclusion in tools/guardian_smoke_test.py.

Implemented prototype properties:
- one-use 32-byte random challenge, encoded for the native WebAuthn client;
- binding to purpose (RESUME or DISENGAGE), runtime ID, epoch, revision, exact Guardian state, request ID and SHA-256 digest of the canonical confirmation summary;
- maximum 60-second lifetime and at most one outstanding challenge per transition purpose;
- current snapshot rechecked before and after assertion verification; final cooldown is rechecked at atomic consumption to prevent concurrent-verifier bypass;
- concurrent verification reservation, cancellation and full invalidation hooks; cooldown rechecked at final consumption so a concurrent successful assertion cannot clear a lockout;
- five invalid assertions in a rolling 60-second window trigger a 60-second cooldown;
- strict bounded assertion input and exact-True verifier result; exceptions, stale snapshots, expiry, replay and clock rollback fail closed.

The verifier is an injected protocol/test double only. The ledger does not call WebAuthNAuthenticatorGetAssertion, parse clientDataJSON/authenticator data, verify signatures, enroll/store credentials, establish a trusted display, persist cooldown state, or integrate with GuardianController. The RP ID/origin values used by tests are synthetic and are not production values. The native WebAuthn adapter and trusted display remain mandatory blockers; keep RESUME and DISENGAGE unavailable in production.


### Validation — hosted Windows run 49329994438

The WebAuthn challenge lifecycle prototype passed as part of the final code-head hosted Windows run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438), which completed **17/17 jobs**. The focused Guardian smoke passed **152 tests**, including all **20** challenge-ledger tests; the full JARVIS suite passed **797 tests** on Python 3.15 run 1/3. All 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.

This validates only the pure in-memory challenge lifecycle and existing hosted prototypes. It does not validate a native WebAuthn assertion, credential enrollment, trusted display, durable lockout, or Windows 11 user interaction. RESUME and DISENGAGE remain disabled in production.
