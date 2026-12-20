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

## Recovery KDF concurrency hardening — 2026-12-11

The scrypt verifier now uses a process-wide nonblocking lock so one Guardian process runs at most one memory-hard password derivation at a time. A concurrent recovery attempt is denied before it reserves a durable attempt or reads the credential store. The lock is released in a `finally` block even when the credential store, attempt guard, or KDF fails.

This limits memory/CPU exhaustion from concurrent recovery requests within one process. It is not a cross-process lockout mechanism: the injected durable attempt guard must still atomically enforce cooldown and lockout across service restarts and multiple processes. The concurrency test uses two verifier instances in the same process and verifies the second attempt is denied without consuming an attempt. A separate failure-path assertion verifies the process-wide gate is released after a credential-store exception.

Hosted verification: workflow [48857935682](https://github.com/thupra0/JARVIS/actions/runs/48857935682) passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each. The process-wide concurrency change and its regression test were included. This does not implement a protected Windows credential store, durable attempt guard, enrollment workflow, or audit provider.

Python does not guarantee secure zeroization of immutable password strings or temporary interpreter copies. The verifier does not persist or log plaintext, but production UI/IPC must minimize the lifetime and number of copies of the password. Operational readiness remains **NOT READY**.


## Interrupted DISENGAGING recovery — 2026-12-20

This is a separate recovery path from terminal DISENGAGED master-password recovery.

### State-machine implementation

`GuardianController.recover_interrupted_shutdown()` is available only when startup found a persisted DISENGAGING record and set the controller to recovery-only/action-disabled mode. It does not resume the old runtime and does not use the DISENGAGED master recovery password.

The method requires:
1. A separate Guardian-owned human authorization result for interrupted-shutdown recovery.
2. A configured recovery coordinator returning the exact `InterruptedShutdownRecoveryEvidence` type.
3. No queued, in-flight or unresolved actions; an unavailable or malformed action registry fails closed.
4. Evidence bound to the exact old runtime ID, epoch and persisted revision, and to the proposed new runtime ID.
5. Verified recovery-only mode, worker/descendant termination, released process handles, closed launch gate, reconciled action outcomes, no unresolved actions, storage integrity, anti-rollback, old capability/session invalidation, and fresh Core/Executor identities and peer authentication.

Only complete evidence permits an atomic transition to a **new FROZEN runtime** with a new runtime ID and incremented epoch. The controller retains `startup_recovery_required=True`, leaves the action gate closed, and requires a separate fresh RESUME authorization. It never automatically transitions to RUNNING.

### Fail-closed outcomes

- Missing authorizer/coordinator, denied authorization, evidence-provider exception, stale revision/runtime, incomplete process or storage evidence, active/unresolved actions, or persistence failure all leave Guardian DISENGAGING/action-disabled.
- The recovery attempt and outcome are audit-recorded.
- Old capabilities are invalidated by runtime rotation; old IPC sessions must be explicitly invalidated by the recovery coordinator.
- The DISENGAGED terminal recovery flow remains separate and continues to use its dedicated master recovery credential before reaching FROZEN.

### Implementation and evidence boundary

- Reference code: `guardian/contracts.py`, `guardian/controller.py`.
- Regression tests: `tests/test_interrupted_shutdown_recovery.py`.
- Hosted Windows run [50594175934](https://github.com/thupra0/JARVIS/actions/runs/50594175934): 12/12 jobs passed, Python 3.11–3.14 × 3, 813 full-suite tests per job.
- Production Windows Hello authorizer, process/descendant/handle evidence provider, TPM anti-rollback, DPAPI/key custody, service/Session 0 integration, owner Windows 11 acceptance and independent review are not implemented. The reference state machine does not make Guardian production-ready.
