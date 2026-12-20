# JARVIS Guardian production-gap review — 2026-12-19

## Review identity and scope

- Repository: `thupra0/JARVIS`
- Branch: `chatgpt-work`
- Reviewed source snapshot: `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`
- Follow-up cleanup commit: `652ec39618d07cfe81e2d5e0e19c4af2ee6bc9b48b09816b76e692506f9f8855`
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
- `tests/test_recovery_password.py`
- `tests/test_disengaged_recovery.py`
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

### 1. Confirmed existing master recovery-password coverage; removed a duplicate

The first pass briefly added `tests/test_guardian_recovery_password.py` before the complete test-file inventory had been checked. A subsequent full-tree inspection found the existing `tests/test_recovery_password.py` (12 tests) and `tests/test_disengaged_recovery.py` (12 controller-recovery tests), which already cover the KDF/verifier and controller recovery paths.

The newly added duplicate test file was removed in cleanup commit `652ec39618d07cfe81e2d5e0e19c4af2ee6bc9b48b09816b76e692506f9f8855`. No new test file is retained and no production Guardian module was changed. The existing suite covers salted scrypt records, malformed records, invalid enrollment inputs, durable attempt-guard semantics, wrong-password handling, lockout refusal, storage/guard failures, composite authorization separation, exact-true guard decisions, reset failure, process-wide single-flight verification, and the controller's DISENGAGED-to-FROZEN evidence gate.

### 2. Hosted verification

The initial hosted run [50514893083](https://github.com/thupra0/JARVIS/actions/runs/50514893083) passed 12/12 jobs and 699 tests per job on the temporary tree containing the duplicate test module. That run is superseded for the final tree by post-cleanup run [50515330254](https://github.com/thupra0/JARVIS/actions/runs/50515330254), which completed **12/12 jobs successfully** with **688 full-suite tests per job**, Python 3.11–3.14 and three repetitions per version. Focused Guardian backup/recovery, smoke, authenticated IPC framing, static-boundary, Windows identity, AppContainer, IPC service, action gateway, Executor lifecycle and end-to-end tests passed. Repository-wide Python compile passed. Windows Job Object adapter/failure-path harnesses, AppContainer identity/process-object probes, native named-pipe peer probe and AppContainer launch probe passed. This remains hosted Windows evidence, not owner-laptop acceptance or production integration.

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
| High | Process supervision | The standalone reference supervisor now queries Job Object active-process accounting after reaping its direct process/thread handles, and hosted Windows descendant/failure-path harnesses pass. It is still not wired into the production Guardian service. Creator-death windows, external handle theft/inheritance, alternate creation routes, and owner-machine termination evidence remain open. |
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

- Created and removed: temporary duplicate `tests/test_guardian_recovery_password.py`; it is not present in the final tree.
- Final retained test coverage: existing `tests/test_recovery_password.py` and `tests/test_disengaged_recovery.py`.
- Modified: no production Guardian modules and no retained test modules. Documentation files record this review and the corrected evidence.
- Final-tree CI evidence: [run 50515330254](https://github.com/thupra0/JARVIS/actions/runs/50515330254), **12/12 jobs passed**, **688 tests per job**.
- Not run here: local Windows 11 acceptance, real SCM service installation, administrator-only setup, real Core/Executor deployment, external ERP access, and independent third-party review.

## Verdict

**Guardian is not production-ready.** The state/controller and IPC/process prototypes are substantial, and the 688-test cleaned hosted suite is green, but the production OS trust boundary, installed service, key custody, authenticated storage, cross-process emergency controls, process containment, human-authentication providers and complete adversarial acceptance are still missing.

Do not enable protected actions or merge this branch into `main` on the strength of this checkpoint.


## External Windows contract cross-check

The following Microsoft platform documentation was checked against the prototype's stated assumptions:

- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) warns that `FILE_GENERIC_WRITE` includes `FILE_CREATE_PIPE_INSTANCE`; pipe ACLs should use individual rights where instance creation must be denied. The JARVIS pipe code uses an explicit narrow access mask and the existing RT-28 regression history should remain part of the acceptance suite.
- [Impersonating a Named Pipe Client](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client) and [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/desktop/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient) specify that the server impersonates the identity associated with the last message read. JARVIS therefore reads a bounded fixed HELLO before inspecting the client token and treats RevertToSelf failure as process-fatal. This ordering must be preserved in any future refactor.
- [AppContainer Isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) describes process, file, network and credential isolation as least-privilege controls. It supports the chosen prototype direction but does not replace JARVIS's same-user adversarial tests of process-object rights, handle duplication/inheritance, role confusion and deployment compatibility.
- [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) documents default child-process association and also notes that processes created through `Win32_Process.Create` are not automatically associated with the job; breakaway flags can also change inheritance. Therefore, a Job Object alone is not proof of complete descendant accounting. JARVIS's WMI/external creation-route, creator-death and descendant-inventory gates remain necessary.
- [Restricted service SID documentation](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info) confirms that `SERVICE_SID_TYPE_RESTRICTED` adds the service SID to the restricted SID list. Configuring and inspecting the SID is still not equivalent to installing the service with hardened service-object/process DACLs and proving same-user denial on the target Windows 11 machine.

These references validate platform constraints, not JARVIS implementation or local-machine acceptance.


## Addendum — Job Object descendant accounting update (2026-12-20)

### Reference implementation

- `guardian/windows_job.py` now queries `QueryInformationJobObject(JobObjectBasicAccountingInformation)` and uses the kernel's `ActiveProcesses` count as the final Job Object emptiness check.
- Before interpreting that count, the supervisor waits for each tracked direct process handle to signal, reads its exit code, closes the handle and caches the exit code for later `wait()` calls. It also releases associated suspended/pending thread handles and separately waits for failed-launch processes that were never assigned to the job.
- A cooperative drain is bounded by one shared 15-second deadline through `wait_for_graceful_exit()`. The Guardian coordinator must send the cooperative stop request before calling it; this method does not terminate the job.
- After the grace period, `request_termination()` closes launch admission under the same lock used by both process-launch paths and requests Job Object termination. `terminate_all()` verifies exit within at most five seconds. `close()` shares the original termination deadline; repeated calls cannot extend the evidence window.
- Any nonzero active count, accounting-query failure, unresolved handle or timeout remains unresolved. The Job Object handle is retained for retry. The supervisor does not report success merely because a tracked parent process handle signalled.
- The failure-path harness explicitly closes its independent observer handles before expecting Job Object accounting to reach zero. Retained process handles are object references and can prevent the count from draining. A transient nonzero count above the configured process limit is treated as unresolved until it reaches zero, not as a permanent error.

### Hosted Windows evidence

- Safety-core run [50590961010](https://github.com/thupra0/JARVIS/actions/runs/50590961010), commit `51bc81b141112088ab353fb189748fc55cf0fd1cdc68e1775f5ea3fab9a341ab`: **12/12 Windows jobs passed**, Python 3.11–3.14, three repetitions each; **796 full-suite tests per job**.
- The real Windows Job Object supervisor adapter, Job Object failure-path harness and AppContainer creation-time Job Object/DACL launch probe passed.
- Full-history secret scan [50590961049](https://github.com/thupra0/JARVIS/actions/runs/50590961049) passed.
- Microsoft API contracts checked: [QueryInformationJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-queryinformationjobobject) and [JOBOBJECT_BASIC_ACCOUNTING_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information).

### Residual gaps

- This is a standalone reference supervisor, not production Guardian service integration. `guardian/controller.py` still receives shutdown coordination and typed evidence through injected ports; no Windows Job Object adapter is wired into the installed SCM service.
- The production coordinator must issue the cooperative stop, await the 15-second drain, escalate only for workers independently proven to belong to Guardian's containment job, and leave Guardian DISENGAGING if the five-second evidence phase does not prove emptiness.
- Creator-death races, process/handle inheritance and theft, breakaway/alternate creation routes (including WMI-created processes), service-object/process DACLs, Session 0 integration and owner Windows 11 acceptance remain open.
- Hosted CI is not owner-laptop acceptance and does not approve local harness stages 0–8, native IPC A0–A8, service installation/elevation or protected-action enablement.

**Updated verdict: Guardian remains NOT PRODUCTION-READY.** The reference supervisor has stronger hosted-tested descendant-exit accounting, but production wiring and the complete same-user attacker acceptance proof remain open.


## Addendum — interrupted-shutdown recovery state machine (2026-12-20)

The earlier gap was that a persisted DISENGAGING record stayed blocked with no human-led recovery path. A reference path now exists in `GuardianController.recover_interrupted_shutdown()`.

It requires a separate human authorizer and a Guardian-owned evidence coordinator. The controller refuses recovery while queued, in-flight or unresolved actions remain; binds evidence to the exact old runtime ID, epoch and persisted revision plus a proposed new runtime ID; and requires proof of recovery-only mode, worker/descendant termination, handle release, launch-gate closure, action reconciliation, storage integrity, anti-rollback, old session/capability invalidation and fresh Core/Executor identities and peer authentication.

Complete evidence is committed atomically to a **new FROZEN runtime** at the next epoch. The action gate remains closed and normal RESUME requires fresh authorization. DISENGAGED master-password recovery remains a separate path.

Hosted Windows run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed 12/12 jobs and 813 full-suite tests per job, including stale revision/runtime binding regressions.

This closes the controller reference-state-machine gap only. Production Windows Hello authorization, process/descendant/handle evidence, anti-rollback and key custody, installed service integration, owner Windows 11 acceptance and independent review remain open. Guardian remains **NOT PRODUCTION-READY**.


## Addendum — absolute authenticated IPC session lifetime (2026-12-20)

The one-hour absolute authenticated session lifetime is implemented in the reference multiplexer and wired through both the Guardian service and Executor client. It is monotonic and not refreshed by valid traffic. Expiry closes the session, fails pending requests and requires a fresh OS-authenticated/HMAC connection; protocol v1 has no in-session rekey.

On disconnect, pending pre-STARTED work is removed and unused grants for that exact connection are revoked. STARTED work remains in-flight for trusted reconciliation; no automatic retry is performed. The sequential service accept loop resets peer readiness and synchronizes or re-freezes Guardian before new action admission.

Hosted Windows run [50594521845](https://github.com/thupra0/JARVIS/actions/runs/50594521845) passed 12/12 jobs and 813 full-suite tests per job.

Production gaps remain: HMAC key provisioning/rotation, client-process recreation orchestration, durable reconciliation of STARTED actions, SCM hosting, interruptible native handshake waits, first-instance pipe availability, owner Windows 11 acceptance and independent review.
