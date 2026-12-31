## 2026-12-31 — Current verification baseline (supersedes older baselines below)

- Audited branch/commit: `work` at `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`.
- Safety-core run [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765) passed 12/12 Windows jobs, Python 3.11–3.14 × 3, **940 full-suite tests per job**.
- Full-history secret scan [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722) passed.
- The latest fake SCM model requires current durable closed-state evidence and fake cleanup confirmation before reporting STOPPED. It is not a native SCM host.
- Guardian remains **NOT PRODUCTION-READY**. Protected actions remain disabled.

---

# JARVIS GUARDIAN — Completion Worklist

**Engineering checklist • Scope, remaining work, and completion order**

Purpose: track the work required to turn Guardian's existing foundations and prototypes into a tested security supervisor for JARVIS. A checked foundation does not mean the feature is production-ready.

**Tracking rule:** update this worklist only when implementation and evidence justify a status change. A passing unit test, prototype, design decision, or hosted CI run alone is not proof of production security.

## Status legend

| Status | Meaning |
|---|---|
| **Foundation / decision exists** | Some groundwork or an owner decision exists; production completion is not implied. |
| **Remaining** | Implementation, integration, or proof is still required. |
| **Future feature** | Intentionally deferred until Core and Executor exist. |

## Current evidence baseline

- Repository: `thupra0/JARVIS`, working branch `work` (renamed from `chatgpt-work` on 2026-12-31).
- Latest verified Guardian source/test snapshot: `51bc81b141112088ab353fb189748fc55cf0fd1cdc68e1775f5ea3fab9a341ab`.
- GitHub Actions run [50531484011](https://github.com/thupra0/JARVIS/actions/runs/50531484011) validated that snapshot: **12/12 Windows/Python matrix jobs passed**, Python 3.11–3.14 with three repetitions each, **762 full-suite tests per job**, and **130 Guardian smoke tests per job**.
- Focused IPC tests passed: control contract 12, coordinator adapter 19, multiplexer 16, service host 21, Windows identity 81, Executor client 17, Executor runtime 17, and Guardian↔Executor end-to-end 46.
- Full-history secret scan [50531484008](https://github.com/thupra0/JARVIS/actions/runs/50531484008) scanned **2,253 commits** (about **3.96 MB**) and found no leaks.
- A later docstring-only contract clarification documents the tested PENDING semantics. No behavior change.
- Same-process pre-auth flood mitigation commit `aa631ca51eea065a7fa9915f035eaaf35fe03da0988e0bbe419fc43da1f56db4` passed safety-core run 1138: 12/12 jobs, 754 full-suite tests and 130 Guardian smoke tests per job. Full-history secret scan run 225 succeeded: 2,210 commits scanned (about 3.91 MB), no leaks.
- The aggregate process-churn budget, exact-Executor exemption, exited-peer accounting and first-instance collision fail-closed test passed in safety-core run 1160 (12/12 jobs, 762 full-suite tests and 130 Guardian smoke tests per job).
- Hosted CI is evidence for the tested prototype paths only. It is not owner-laptop acceptance, production service installation, real Session 0 integration, key provisioning, or proof of complete same-user malware resistance.
- Latest hosted Windows safety-core run [50590961010](https://github.com/thupra0/JARVIS/actions/runs/50590961010) passed 12/12 jobs (Python 3.11–3.14 × 3), **796 full-suite tests per job**, including the real Job Object supervisor adapter, failure-path harness and AppContainer creation-time Job Object/DACL probe. Full-history secret scan [50590961049](https://github.com/thupra0/JARVIS/actions/runs/50590961049) passed.
- Operational readiness: **NOT PRODUCTION-READY** for real desktop automation or ERP access.

---

# 1. Guardian's brain and security rules

**Foundation built • validation remains**

- [x] Basic security states and transitions.
- [x] Permission and capability foundations.
- [x] Approval and action-policy foundations.
- [x] Require explicit per-operation cancellation contracts in the Executor registry: named safe points, bounded latency, contained-only termination escalation, terminal evidence, outcome-unknown timeout and no rollback claim.
- [ ] Enforce named safe points and maximum cancellation latency in the runtime; connect terminal evidence to Guardian FREEZE.
- [ ] Validate all rules against real running components.
- [ ] Prove that no unauthorised action can bypass Guardian.

**Evidence / boundary:** Guardian's controller, policy, capability ledger, authenticated named-pipe/HMAC prototype, action gateway and phased Executor client/runtime exist. Hosted end-to-end tests exercise a synthetic read-only operation and verify that the local handler runs only after a valid Guardian `ACTION_STARTED` response. A lost STARTED acknowledgement does not run the handler and leaves authority unresolved. The FREEZE-versus-consumed-capability/STARTED race regression remains covered in the 749-test hosted suite (run 1124). The native pipe probe also verifies that a same-user full-trust client is rejected before HELLO and before any HMAC session bootstrap. As of 2026-12-20, `OperationRegistry` rejects missing/unsupported `CancellationContract` metadata and requires safe-point IDs, bounded interval, approved escalation mode, terminal evidence, outcome-unknown timeout and no rollback claim. Hosted Windows run 50593150456 passed 12/12 jobs and 803 full-suite tests per job. The registry contract is metadata/validation only; runtime enforcement and operation-specific terminal evidence remain open. These are prototypes and test fixtures, not a production deployment. No complete proof exists for every rule against installed, independently running production components or for zero-side-effect rejection across all attack paths.

# 2. Actual Windows service identity

**Partially implemented • production installation remains**

- [x] Choose dedicated identity: `NT SERVICE\\JARVISGuardian`.
- [x] Restrict service-configuration helpers to Guardian.
- [ ] Implement actual Guardian Windows service installation.
- [ ] Configure restricted service permissions.
- [ ] Verify the real service identity on the owner's Windows laptop.
- [ ] Test that other processes cannot impersonate Guardian.

**Evidence / boundary:** the owner approved the dedicated restricted virtual service identity and one-time administrator approval for initial installation. The service-side IPC host checks its current process service identity and is designed to run inside Guardian. It is not registered, installed or started through the Windows Service Control Manager. Service-object DACLs, SCM configuration restrictions, maintenance principal, installer and local identity validation remain incomplete.

# 3. Secure communication (IPC)

**Transport selected • authenticated Executor action-channel prototype implemented • production Guardian IPC remains OPEN**

- [x] Create a first-instance local named-pipe prototype with explicit DACLs, reserved LOCAL namespace and `PIPE_REJECT_REMOTE_CLIENTS`.
- [x] Verify the connected Guardian server token against the expected restricted service SID.
- [x] Preflight the Executor process token before HELLO; validate provisioned user/AppContainer SIDs, Low integrity, exact process creation instance and pipe session; perform a second message-bound identity check.
- [x] Establish a fresh per-connection HMAC session with strict framing, sequence, sender/recipient binding, replay and tamper rejection.
- [x] Bind one-use action grants to exact Executor connection, request, operation, canonical action digest, epoch, runtime and expiry.
- [x] Bind the Executor principal to the OS-verified role, user/AppContainer SIDs, integrity, process ID/creation time and session; the capability ledger also binds the random per-session connection ID.
- [x] Require authenticated Guardian ACTION_STARTED before the synthetic Executor handler may run; preserve ambiguous outcomes without automatic retry.
- [x] Owner decision: Windows named pipes selected as the production IPC transport (OWNER_REVIEW.md §F3; DECISIONS.md §12).
- [ ] Add and verify logon-SID endpoint scoping and installed-service endpoint ownership.
- [x] Define a strict transport-neutral FREEZE/RESUME/SHUTDOWN envelope and correlated acknowledgement contract in `guardian/ipc_control.py`; add focused tests for schema, epoch, correlation and fail-closed denial.
- [x] Implement a generic authenticated receive-pump/multiplexer with duplex request correlation, peer-initiated request dispatch, bounded pending requests and fail-closed timeout/protocol handling (`ipc/multiplexer.py`).
- [x] Integrate the multiplexer and control contract into the Guardian service loop, Executor client and Guardian FREEZE/RESUME/DISENGAGE coordinator ports; add state-gate, duplicate-delivery, peer-reconnect and service-stop tests.
- [ ] Prove sustained/concurrent same-user flood resistance, endpoint-squatting resistance and emergency responsiveness.
- [ ] Prove real Session 0 Guardian service ↔ interactive-session Executor communication on Windows 11.
- [ ] Complete production identity/key provisioning, rotation/revocation and independent review.

**Evidence / boundary:** the duplex prototype now wires `GuardianIpcControlCoordinator` into all three Guardian control ports, the Guardian service host, the Executor client and the Executor runtime. The service rejects a missing or miswired coordinator, resets peer readiness on each connection, forces a running Guardian back to FROZEN on a fresh Executor session, synchronizes an already-FROZEN/terminal Guardian, and denies action requests until the current peer has acknowledged RESUME. The Executor runtime starts FROZEN, validates runtime ID/epoch transitions, rejects reused control IDs with changed content, keeps DISENGAGED terminal, and closes its admission gate on FREEZE. Emergency FREEZE delivery is asynchronous: Guardian closes its local gate first and returns without waiting for the IPC peer; peer readiness remains false until the correlated acknowledgement completes. If notification is pending or fails, RESUME remains blocked until a later retry confirms the peer gate. Exhausting the Executor's bounded control-request deduplication budget now closes its admission gate; SHUTDOWN remains terminal. Already-entered handlers are not forcibly cancelled; Guardian must reconcile in-flight work before RESUME. Hosted Windows CI run 1124 on commit `9f522954cadf6e1e70dd65a7c21a468bf8736790d1cc9b0bd771bb593cc372fd` passed all 12 Python/Windows matrix jobs: 749 full-suite tests and 130 Guardian smoke tests per job; focused tests passed for the control contract (12), coordinator adapter (17), multiplexer (16), service host (17), Executor client (17), Executor runtime (17) and Guardian↔Executor end-to-end composition (46). Full-history secret scan run 202 on the same commit scanned 2,188 commits / about 3.89 MB and reported no leaks. The end-to-end IPC tests use fake/in-memory channel callbacks; they do not prove actual OS named-pipe cross-process operation. Same-user full-trust clients can still reach the user-SID pipe ACE and must be rejected before HELLO; a hosted-tested limiter allows 16 attempts per process instance and 64 aggregate untrusted attempts per 60 seconds, while exempting only the exact supervised Executor process. Peers that exit before process/session identity lookup are counted using bounded sentinel keys. First-instance pipe creation collisions fail closed before handshake, but a pre-created static endpoint can still deny service; native endpoint-squatting and sustained flood acceptance remain open. Sustained flood/endpoint-squatting resistance, logon-SID ACLs, installed service identity/DACLs, production key provisioning, Session 0 service operation and owner-laptop acceptance remain open. As of 2026-12-20, `guardian/windows_ipc.py` derives a versioned `executor:v1:<sha256>` principal digest from the verified Windows peer identity; the capability ledger binds that digest and the per-session connection ID. Hosted Windows run 50591946174 passed 12/12 jobs and 797 full-suite tests per job, including principal-digest mutation tests. This remains a reference binding: installed-service/Session 0 identity provisioning and handle-duplication/inheritance acceptance are open. See `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`.

# 4. Secure key provisioning

**Remaining**

- [ ] Implement protected first-time role/key generation and enrollment.
- [ ] Secure role/key delivery to authorised components.
- [ ] Implement OS-protected role/key storage.
- [ ] Implement key rotation.
- [ ] Implement revocation and recovery.
- [ ] Prevent unauthorised components from obtaining role keys.
- [ ] Independently review and adversarially test the complete provisioning and recovery path.

**Evidence / boundary:** handshake code currently creates fresh session keys in memory. That is per-session cryptographic groundwork, not a protected first-install provisioning, persistent key-custody, rotation, revocation or recovery system. No production key store is selected or approved.

# 5. Process isolation and containment

**Job Object groundwork exists • production isolation remains**

- [x] Windows Job Object groundwork and standalone reference supervisor.
- [x] Add Job Object `ActiveProcesses` accounting after reaping tracked process/thread handles; verify untracked descendants and retain the job handle on query/timeout failure.
- [x] Add a one-shared-deadline 15-second cooperative drain and 5-second post-termination evidence phase; close launch admission under the same lock as both launch paths.
- [x] Use `PROC_THREAD_ATTRIBUTE_JOB_LIST` during `CreateProcessW` for both generic and AppContainer worker launches; verify membership before resume and retain unresolved failed-launch handles.
- [x] Hosted Windows run [50626145334](https://github.com/thupra0/JARVIS/actions/runs/50626145334) passed 12/12 jobs (Python 3.11–3.14 × 3), 890 full-suite tests/job, the supervisor adapter/failure-path harness and AppContainer probes; full-history scan [50626145328](https://github.com/thupra0/JARVIS/actions/runs/50626145328) passed.
- [x] Hosted Windows adapter, failure-path and AppContainer creation-time Job Object/DACL probes pass run 50590961010.
- [x] Select distinct Core and Executor AppContainer identities as the owner-approved offline prototype direction (OWNER_REVIEW.md §F7).
- [ ] Wire the supervisor into the production Guardian shutdown coordinator and installed SCM service.
- [ ] Prove creator-death, external handle inheritance/theft, breakaway and alternate process-creation routes.
- [ ] Prove the selected identities against the same-user attacker and complete production deployment/compatibility decisions.
- [ ] Implement actual production process isolation and per-operation cancellation.
- [ ] Prove Guardian can terminate misbehaving workers through the installed production service on owner Windows 11.
- [ ] Test containment against the complete same-user malicious-behaviour matrix.

**Evidence / boundary:** the owner approved distinct Core and Executor AppContainer identities for offline prototyping only. The reference supervisor uses suspended creation, explicit process/thread DACLs, `PROC_THREAD_ATTRIBUTE_JOB_LIST` during `CreateProcessW` for both generic and AppContainer launches, and token checks before resume. The generic path no longer performs a later `AssignProcessToJobObject` call; it verifies membership before resume and retains unresolved handles for retry. The generic same-token path does not apply the AppContainer process/thread DACLs and is test/reference-only, not a same-user isolation boundary or a production launch path. It now verifies the kernel Job Object active-process count after releasing its own direct process/thread handles; caller-owned observer handles must also be released before a zero count can be expected. A nonzero count, failed query or unresolved handle is never treated as success. Hosted Windows run 50590961010 passed the adapter, failure-path and AppContainer creation-time Job Object/DACL probes. This is not a full same-user malware isolation proof or production Guardian integration. The creator-death window inside `CreateProcessW`/JOB_LIST, external handle duplication/inheritance/theft, breakaway/WMI/alternate creation routes, production coordinator wiring, hard cancellation and owner Windows 11 acceptance remain open. The post-return assignment window is closed only in the current reference launch paths. No three-service topology or broad broker architecture is approved.

# 6. Permanent security records

**Persistence groundwork exists • authoritative records remain**

- [x] Basic persistence groundwork.
- [x] SQLite repository foundations.
- [ ] Implement authoritative security receipts.
- [ ] Protect records against tampering.
- [ ] Prevent rollback to old security states.
- [ ] Verify recovery after crashes.
- [ ] Audit approvals, denials, freezes, and restarts.

**Evidence / boundary:** the SQLite candidate provides transactional state-plus-audit commits, revision compare-and-swap and schema checks; backup/recovery helpers and tests exist. It is not authenticated, anti-rollback protected or proven with production Windows ACLs and protected key custody. Executor completion receipts are authenticated Executor attestations, not independent proof that arbitrary work stopped. The repository is not selected as authoritative production storage.

# 7. Crash recovery and maintenance

**Policy decisions approved • implementation remains**

- [x] Recovery policy: restart into FROZEN.
- [x] Human authorisation required before automation resumes.
- [x] Separate owner-authorised maintenance concept.
- [x] Reference scrypt master-recovery-password verifier adapter and direct unit tests exist (`guardian/recovery_password.py`, `tests/test_recovery_password.py`).
- [ ] Implement the protected Windows credential store, enrollment and durable cross-process attempt guard.
- [x] Implement reference interrupted-DISENGAGING recovery state machine: separate human authorization/evidence ports, exact runtime/epoch/revision binding, unresolved/in-flight action rejection, and atomic transition to a new FROZEN runtime with action gate closed.
- [x] Harden DISENGAGED recovery to check the action registry for in-flight actions before authorization/evidence collection and again before the FROZEN commit; fail closed on registry errors or live entries (RT-62; hosted CI pending). Hosted Windows run [50611157485](https://github.com/thupra0/JARVIS/actions/runs/50611157485) passed 12/12 jobs with 877 full-suite tests per job; full-history scan [50611157544](https://github.com/thupra0/JARVIS/actions/runs/50611157544) passed.
- [ ] Implement production Windows Hello recovery authorizer and trusted evidence coordinator for process/descendant/handle state, anti-rollback, capability/session revocation and Core/Executor identity renewal.
- [ ] Integrate recovery with the installed Guardian service and verify owner Windows 11 restart/power-loss behaviour.
- [ ] Test corrupted state and interrupted updates.
- [ ] Implement authorised maintenance and uninstall procedures.
- [ ] Verify recovery never silently re-enables automation.

**Evidence / boundary:** controller logic forces ordinary RUNNING/FROZEN startup into FROZEN. Interrupted DISENGAGING now has a reference recovery method that requires separate human authorization, exact revision-bound evidence, no queued/in-flight/unresolved actions, all workers/descendants/handles accounted for, integrity/anti-rollback, old capability/session invalidation and fresh Core/Executor identities; it can commit only a new FROZEN runtime. Hosted run 50594175934 passed 12/12 Windows jobs and 813 full-suite tests per job. The production authorizer/evidence provider, protected authoritative state, complete consumed/started-action recovery, service installer/updater, maintenance executable and uninstall flow remain open. DISENGAGED recovery remains a separate master-credential path. Corrupt/missing/ambiguous state must remain fail-closed.

# 8. Full security testing and red-teaming

**Test and CI groundwork exists • full acceptance remains**

- [x] Unit-test and CI groundwork.
- [x] Multiple Python-version CI testing.
- [ ] Impersonation attacks.
- [ ] IPC message tampering.
- [ ] Replay attacks.
- [ ] Permission-bypass attempts.
- [ ] Malicious Core/Executor behaviour.
- [ ] Crash and forced-termination tests.
- [ ] Recovery and persistence attacks.
- [ ] Full Windows 11 laptop acceptance testing.

**Evidence / boundary:** existing tests include authenticated-frame tampering/replay/sequence checks, identity contract checks, AppContainer access probes, a same-user full-trust pipe connection attempt, pre-HELLO process-token rejection, gateway authorization/replay/connection-binding tests, the FREEZE/STARTED race, lost-acknowledgement handling, Job Object harnesses and recovery tests. The latest hosted Windows safety-core run 50594175934 passed 12/12 jobs (Python 3.11–3.14 × 3), with 813 full-suite tests per job; it includes the interrupted-shutdown recovery state-machine tests. The existing `tests/test_recovery_password.py` (12 tests) and `tests/test_disengaged_recovery.py` cover the master recovery verifier and controller recovery paths; a redundant duplicate test file was removed. The checklist remains open because the entire attack matrix is not complete and hosted CI is not local Windows 11 acceptance. Same-user attacker coverage is finite and must not be overstated. Connection-flood/rate-limit testing and a full integrated independent red-team review remain required.

# 9. Guardian security scanner in the HUD

**Future feature • defer until Core and Executor exist**

- [ ] Add a Guardian scan button to the HUD.
- [ ] Scan Core for malicious or suspicious code.
- [ ] Scan Executor for malicious or suspicious code.
- [ ] Detect unexpected file changes.
- [ ] Check component integrity.
- [ ] Check security configurations.
- [ ] Display findings and severity.
- [ ] Require human approval for remediation.

**Evidence / boundary:** intentionally deferred. Do not build a HUD scanner before Core and Executor exist as real components and the scanner's trust boundary, signing/integrity model and remediation authorization are designed.

# Recommended completion order

1. Validate Guardian's rules against real running components and prove that unauthorised actions cannot bypass Guardian. This is the first engineering task.
2. Secure IPC and component identity.
3. Secure key provisioning.
4. Implement and verify the real Windows Guardian service.
5. Implement Core and Executor process isolation and containment.
6. Complete permanent security records and crash recovery.
7. Run full red-team testing and Windows laptop acceptance.
8. Build the HUD security scanner after Core and Executor exist.

# Owner decisions and boundaries

- Guardian's runtime identity is the dedicated restricted service identity `NT SERVICE\\JARVISGuardian`.
- Initial installation requires one-time administrator approval; normal runtime should be restricted.
- After a crash/restart, Guardian returns to FROZEN and automation remains disabled until explicit human authorisation.
- Updates and uninstall require owner-authorised maintenance through a separate elevated maintenance process, with auditing and explicit uninstall approval.
- These decisions apply to Guardian only. Distinct AppContainer identities for Core and Executor are the owner-approved offline prototype direction (§F7); production deployment and same-user acceptance remain open.
- Do not treat AppContainer, a three-service topology, or a broker architecture as approved for production.

# Current readiness warning

**Guardian is NOT production-ready for real desktop automation or ERP access.** Existing components include foundations and prototypes, but there is not yet a proven production Guardian-to-Core/Executor trust boundary, trusted key provisioning, verified installed service identities, or complete process isolation and recovery.

See `docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md` for the latest source inventory and production-gap review. The retained recovery-password tests predate this checkpoint; no duplicate test module is retained. The owner must run local Windows 11 acceptance commands and approve separately gated machine-level actions. No production service installation, administrator elevation, protected-action enablement, real desktop automation or ERP access is authorised by this worklist.

- [x] Verify previous IPC reader/handler workers exit before accepting another Executor session; latch fatal shutdown if five-second drain fails (RT-64). Hosted run [50613696605](https://github.com/thupra0/JARVIS/actions/runs/50613696605) passed 12/12 jobs with 884 full-suite tests per job; full-history scan [50613696730](https://github.com/thupra0/JARVIS/actions/runs/50613696730) passed.

- [x] Revoke the old Executor connection before teardown; fail-stop the service on revocation/detach/close/worker-drain errors; require confirmed initial freeze before session readiness (RT-65; hosted CI pending).
