# DISENGAGED Recovery Architecture

**Owner-approved policy:** A — one permanent, dedicated master recovery password.

## Security semantics

DISENGAGED remains terminal for ordinary operations. Recovery is an explicit, separate path. The master password authorizes the attempt only; it is not an action authorization, a process-kill mechanism, a database repair tool, or a bypass for failed integrity checks.

The only permitted state transition after successful recovery is:

`DISENGAGED -> FROZEN`

The controller advances the security epoch. The action gate remains closed. Old capabilities are invalidated. A subsequent normal FROZEN resume requires fresh human authorization and the existing peer freeze/resume handshake.

## Required checks

The trusted recovery coordinator must establish, for the exact persisted DISENGAGED epoch:

1. Every previously owned Core/Executor worker and descendant is stopped, using retained process handles and complete process-creation coverage.
2. Launch gate remains closed and no accepted launch is unaccounted for.
3. Every previously started action has a durable terminal outcome. Ambiguous actions block recovery.
4. Persistent state and audit continuity pass integrity checks.
5. A monotonic anti-rollback anchor outside the rollbackable SQLite database agrees with the expected epoch.
6. All old capabilities, sessions and connection tokens are invalidated.
7. Fresh Core and Executor OS identities are established and independently verified.
8. Both peers reauthenticate with Guardian and acknowledge the new epoch.

Any missing, stale, contradictory, unavailable or exceptional evidence leaves DISENGAGED unchanged.

## Master credential requirements

- Dedicated to DISENGAGED recovery; never reused for normal FROZEN resume.
- Never store or log plaintext.
- Store a salted, memory-hard password hash in protected OS-backed storage. Argon2id is preferred when an approved dependency is available; otherwise select and document a reviewed platform KDF.
- Durable rate limiting and escalating lockout must survive process restart.
- Audit every attempt without including credential material.
- No password reset or database restore path may silently bypass the OS identity and integrity checks.
- Because policy A is permanent, credential rotation is not forced after successful recovery. A deliberate owner-controlled change procedure remains a separate design requirement.

## Current implementation boundary

`GuardianController.recover_disengaged()` and typed evidence/authentication ports are implemented. The method fails closed if no recovery coordinator is configured. The repository does not yet contain a production master-password enrollment/storage provider or a Windows recovery coordinator. The typed evidence record is a contract, not self-authenticating proof. No production claim is made until those providers and their hostile Windows tests exist.

## Tests and acceptance

Focused tests cover denied authentication, incomplete evidence, unresolved actions, provider exceptions, invalid state, malformed credential and success-to-FROZEN only. Hosted matrix evidence is tracked in the engineering log. Full acceptance additionally requires password-store restart/lockout tests, hostile same-user process and service attacks, process/PID-reuse races, crash/power-loss tests, anti-rollback tests, and local Windows 11 validation.


## Password hashing implementation update

A standard-library scrypt v1 record format and verifier adapter now exist in `guardian/recovery_password.py`. It uses a random 128-bit salt, fixed scrypt parameters (N=32768, r=8, p=1), a 256-bit derived key, strict record parsing and constant-time digest comparison. The adapter delegates credential storage and attempt throttling to injected contracts. It intentionally provides no insecure local-file or SQLite fallback.

**Still required:** a production Windows DPAPI/OS-backed protected credential store with restrictive service-identity ACLs, a durable atomic attempt guard with cooldown/lockout, owner-controlled enrollment, and an adapter wiring this verifier into the Guardian human-auth provider. Until those exist, no master password has been enrolled and recovery authentication is not deployable.


## Authorization composition

`CompositeHumanAuthorizationVerifier` now delegates normal FROZEN resume and DISENGAGE confirmation to the existing human-auth provider, while routing DISENGAGED recovery to the separate scrypt master verifier. This prevents accidental reuse of the master credential for ordinary resume or shutdown confirmation. The composite still depends on a real protected credential store and durable attempt guard; those adapters are not present.
