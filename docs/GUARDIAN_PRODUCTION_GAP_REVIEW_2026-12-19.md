# JARVIS Guardian production-gap review — 2026-12-19

## Review identity and scope

- Repository: `thupra0/JARVIS`
- Branch: `chatgpt-work`
- Reviewed source snapshot: `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`
- Follow-up test commit: `d52e76162a15145a42409c1d5bfd8425bfb36e75877ce54bd8312306da68ca46`
- Review type: static source/configuration review plus verification of hosted GitHub Actions evidence. This is not an independent external security review and is not local Windows 11 acceptance.
- No merge, rebase, force-push, branch-protection change, service installation, administrator elevation, or protected-action enablement was performed.

### Files inspected

**Governance and project state**
- `PROJECT_RULES.md`
- `ARCHITECTURE.md`
- `DECISIONS.md`
- `OWNER_REVIEW.md`
- `NEXT_ACTIONS.md`
- `PROJECT_STATUS.md`
- `README.md`

**Guardian implementation**
- `guardian/controller.py`
- `guardian/contracts.py`
- `guardian/recovery_password.py`
- `guardian/capabilities.py`
- `guardian/runtime.py`
- `guardian/action_gateway.py`
- `guardian/windows_identity.py`
- `guardian/windows_ipc.py`
- `guardian/windows_ipc_service.py`
- `guardian/windows_job.py`
- `guardian/windows_path_policy.py`
- `guardian/sqlite_repository.py`
- `guardian/sqlite_backup.py`

**Tests and CI**
- `tests/test_guardian_controller.py`
- `tests/test_guardian_capability_controller.py`
- `tests/test_guardian_windows_identity.py`
- `tests/test_guardian_windows_ipc.py`
- `tests/test_guardian_windows_ipc_service.py`
- `tests/test_guardian_windows_job_reference.py`
- `tests/test_guardian_sqlite_backup_recovery.py`
- `tests/test_guardian_executor_end_to_end.py`
- `tests/test_windows_appcontainer_launch_contract.py`
- `.github/workflows/guardian-policy-tests.yml`

**Security and architecture records**
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`
- `docs/GUARDIAN_READINESS_MATRIX.md`
- `docs/GUARDIAN_RED_TEAM_2026-12-11.md`
- `docs/GUARDIAN_IPC_THREAT_MODEL.md`
- `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`
- `docs/GUARDIAN_STORAGE_DESIGN.md`
- `docs/REQUIREMENTS_TRACEABILITY.md`

## Work completed in this checkpoint

### 1. Added missing direct coverage for the master recovery-password adapter

The source contained `guardian/recovery_password.py`, including versioned salted scrypt records, constant-time digest comparison, a protected credential-store interface, a durable attempt-guard interface, and a single-flight verification lock. No dedicated test module for this adapter existed in the inspected tree.

Added `tests/test_guardian_recovery_password.py` with 11 tests covering:
- Salted versioned record creation and valid/invalid password verification.
- Invalid password types and length boundaries.
- Malformed and non-string credential records.
- Rejection unless the Guardian snapshot is exactly DISENGAGED.
- Attempt-guard denial before credential-store access.
- Wrong-password handling without resetting the attempt guard.
- Credential-store and attempt-guard failures.
- Fail-closed handling if successful-attempt reset cannot be persisted.
- Single-flight protection against concurrent memory-hard verification.
- Composite verifier delegation for normal authorization and DISENGAGED recovery.

This tests the verifier seam; it does not supply the protected Windows credential store or durable cross-process attempt guard.

### 2. Hosted verification

GitHub Actions run [50514893083](https://github.com/thupra0/JARVIS/actions/runs/50514893083) completed successfully:

- **12/12 jobs passed**
- Windows runners, Python 3.11, 3.12, 3.13 and 3.14
- Three repetitions per Python version
- **699 full-suite tests per job**
- Focused Guardian backup/recovery, smoke, authenticated IPC framing, static-boundary, Windows identity, AppContainer, IPC service, action gateway, Executor lifecycle and end-to-end tests passed.
- Repository-wide Python compile step passed.
- Windows Job Object adapter and failure-path harnesses passed.
- Disposable AppContainer identity and process-object access probes passed.
- Native AppContainer named-pipe peer probe built and ran successfully.
- AppContainer creation-time Job Object/DACL launch probe passed.

The run verifies the checked-in prototype paths on hosted Windows runners. It does not certify the owner's Windows 11 machine, an installed SCM service, production key custody, Session 0 service-to-interactive IPC, or complete resistance to same-user malware.

## Production blockers confirmed by source review

These are not cleared by the new tests.

| Priority | Remaining blocker | Why production remains blocked |
|---|---|---|
| Critical | Real Guardian service deployment | The restricted `NT SERVICE\\JARVISGuardian` identity is owner-approved, but no production SCM installer/service lifecycle, hardened service-object DACL, maintenance executable, or local service identity acceptance exists. |
| Critical | Session 0 to interactive-session trust boundary | Named-pipe, token and HMAC prototypes exist, but the service-host adapter is not deployed as an SCM service and the cross-session production channel has not been proven. |
| Critical | Authenticated emergency peer control | Production cross-process FREEZE/RESUME/DISENGAGE receivers and their restart/disconnect semantics remain absent. The in-process coordinator ports are not a live emergency channel. |
| Critical | Production key and identity provisioning | HMAC session keys are ephemeral. Protected role-SID provisioning, credential/key storage, rotation, revocation and recovery are not implemented. |
| Critical | Human authorization providers | The master recovery-password verifier is only an adapter. No protected credential store, durable attempt guard, enrollment path, production resume authentication UI or Guardian-controlled DISENGAGE confirmation flow exists. |
| High | Authoritative persistent state | SQLite provides transactions and corruption checks, not authenticated integrity, anti-rollback, hardened Windows ACLs or protected key custody. It remains a candidate, not production storage. |
| High | Disaster recovery | Local SQLite backup/restore is not encrypted, authenticated, anti-rollback protected, off-device/offline, or proven through power-loss and recovery drills. Path preflight still has replacement races. |
| High | Process supervision | The Job Object/AppContainer launcher is a standalone prototype, not wired into the production Guardian service. Creator-death windows, complete descendant accounting, handle theft/inheritance, and independently verified termination remain open. |
| High | In-flight action truth | Executor completion messages are authenticated attestations, not independent proof that arbitrary work stopped. FREEZE cancellation/containment is not defined for every operation. Keep real side-effecting operations disabled. |
| High | Interrupted shutdown | A persisted DISENGAGING runtime correctly remains blocked, but the human-led reconciliation procedure is not implemented. DISENGAGED recovery still lacks production evidence and protected credential providers. |
| Medium/High | Availability and audit growth | Repeated same-user unauthenticated pipe attempts are rejected before HELLO in the tested prototype. Sustained/concurrent connection-flood testing, service rate limiting, audit retention/archive and responsiveness under load remain open. |
| Critical acceptance gate | Full adversarial proof | The finite hosted probes and unit tests do not prove every unauthorized action is rejected with zero side effects across installed production components. An independent integrated red-team review and owner-laptop acceptance remain required. |

## Owner decisions preserved

- Same-user standard-user malware remains in scope.
- Guardian's restricted virtual service identity and service deployment model remain owner-approved.
- Distinct Core and Executor AppContainer identities are approved for offline prototyping, not production deployment.
- No three-service topology or broad interactive broker is approved.
- Default Guardian and Executor operation registries remain empty.
- No real desktop, browser, file mutation, terminal, or ERP action is enabled.
- No independent reviewer has been appointed.
- The future HUD Guardian scan feature remains deferred; no HUD implementation was started.

## Exact change and test record

- Created: `tests/test_guardian_recovery_password.py`
- Modified: none of the production Guardian modules.
- Documentation follow-up is recorded in `PROJECT_STATUS.md`, `NEXT_ACTIONS.md`, `docs/GUARDIAN_COMPLETION_WORKLIST.md` and `docs/GUARDIAN_READINESS_MATRIX.md`.
- Test evidence: GitHub Actions run [50514893083](https://github.com/thupra0/JARVIS/actions/runs/50514893083), 12/12 jobs successful, 699 tests/job.
- Not run here: local Windows 11 acceptance, real SCM service installation, administrator-only setup, real Core/Executor deployment, external ERP access, and independent third-party review.

## Verdict

**Guardian is not production-ready.** The state/controller and IPC/process prototypes are substantial, and the 699-test hosted suite is green, but the production OS trust boundary, installed service, key custody, authenticated storage, cross-process emergency controls, process containment, human-authentication providers and complete adversarial acceptance are still missing.

Do not enable protected actions or merge this branch into `main` on the strength of this checkpoint.


## External Windows contract cross-check

The following Microsoft platform documentation was checked against the prototype's stated assumptions:

- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) warns that `FILE_GENERIC_WRITE` includes `FILE_CREATE_PIPE_INSTANCE`; pipe ACLs should use individual rights where instance creation must be denied. The JARVIS pipe code uses an explicit narrow access mask and the existing RT-28 regression history should remain part of the acceptance suite.
- [Impersonating a Named Pipe Client](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client) and [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/desktop/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient) specify that the server impersonates the identity associated with the last message read. JARVIS therefore reads a bounded fixed HELLO before inspecting the client token and treats RevertToSelf failure as process-fatal. This ordering must be preserved in any future refactor.
- [AppContainer Isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) describes process, file, network and credential isolation as least-privilege controls. It supports the chosen prototype direction but does not replace JARVIS's same-user adversarial tests of process-object rights, handle duplication/inheritance, role confusion and deployment compatibility.
- [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) documents default child-process association and also notes that processes created through `Win32_Process.Create` are not automatically associated with the job; breakaway flags can also change inheritance. Therefore, a Job Object alone is not proof of complete descendant accounting. JARVIS's WMI/external creation-route, creator-death and descendant-inventory gates remain necessary.
- [Restricted service SID documentation](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info) confirms that `SERVICE_SID_TYPE_RESTRICTED` adds the service SID to the restricted SID list. Configuring and inspecting the SID is still not equivalent to installing the service with hardened service-object/process DACLs and proving same-user denial on the target Windows 11 machine.

These references validate platform constraints, not JARVIS implementation or local-machine acceptance.
