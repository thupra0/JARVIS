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

- Repository: `thupra0/JARVIS`, draft PR #11 on `chatgpt/guardian-production-hardening` (base `chatgpt-work`).
- Latest code-validated branch snapshot: `a5b343f1f47136cf945b6e1d79c15774a709ffa20598d16c80afa2c9782ab6bf` on `chatgpt/guardian-production-hardening`; subsequent commits are documentation/continuity updates.
- Latest hosted Windows CI run [49246407277](https://github.com/thupra0/JARVIS/actions/runs/49246407277): **14/14 jobs passed**, Python 3.11–3.14, three repetitions per version, **724 full-suite tests per job**, plus the standard-user AppContainer/process-object/pipe probe and bounded credential scanner with synthetic current/history redaction tests.
- Hosted run [48963742011](https://github.com/thupra0/JARVIS/actions/runs/48963742011) also passed 12/12 jobs with 686 tests per job after the FREEZE-versus-STARTED race regression.
- Hosted run [48963898578](https://github.com/thupra0/JARVIS/actions/runs/48963898578) confirmed that a same-user full-trust process can open the AppContainer-qualified pipe path but is rejected before authenticated session establishment. The pre-HELLO process-token preflight was subsequently validated in run [48964478504](https://github.com/thupra0/JARVIS/actions/runs/48964478504).
- Hosted CI is evidence for the tested prototype paths only. It is not owner-laptop acceptance, production service installation, real Session 0 integration, key provisioning, or proof of complete same-user malware resistance.
- Operational readiness: **NOT PRODUCTION-READY** for real desktop automation or ERP access.

---

# 1. Guardian's brain and security rules

**Foundation built • validation remains**

- [x] Basic security states and transitions.
- [x] Permission and capability foundations.
- [x] Approval and action-policy foundations.
- [ ] Validate all rules against real running components.
- [ ] Prove that no unauthorised action can bypass Guardian.

**Evidence / boundary:** Guardian's controller, policy, capability ledger, authenticated named-pipe/HMAC prototype, action gateway and phased Executor client/runtime exist. Hosted end-to-end tests exercise a synthetic read-only operation and verify that the local handler runs only after a valid Guardian `ACTION_STARTED` response. A lost STARTED acknowledgement does not run the handler and leaves authority unresolved. The FREEZE-versus-consumed-capability/STARTED race regression passed in the 724-test hosted suite (run 49246407277). The native pipe probe also verifies that a same-user full-trust client is rejected before HELLO and before any HMAC session bootstrap. These are prototypes and test fixtures, not a production deployment. No complete proof exists for every rule against installed, independently running production components or for zero-side-effect rejection across all attack paths.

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

**Prototype foundations exist • production IPC remains**

- [x] Initial named-pipe and token-inspection prototypes.
- [x] Strict server/client SID validation in the pipe ACL builder.
- [x] Authenticated message-protocol groundwork.
- [ ] Implement production Windows named-pipe communication.
- [ ] Verify the connecting process identity.
- [ ] Bind identities to actual Core and Executor roles.
- [ ] Prevent impersonation and unauthorised connections.
- [ ] Test race conditions, PID reuse, and handle cleanup.

**Evidence / boundary:** the prototype creates a protected local named pipe, validates service/AppContainer token identity, binds the peer to PID plus process-creation time, and establishes fresh per-connection HMAC framing with sequence/replay checks. The reference client handshake uses OS-token server verification before HELLO/bootstrap. A dedicated hosted Windows job now runs the integrated AppContainer/process-object/pipe probes under a newly created non-administrator standard-user account; the probe verifies that the account is not an administrator and exercises both standard-token and same-package process/thread access checks. Hosted run 48984011146 passed this job. The Guardian pipe service now uses a nonblocking per-instance token bucket (five initial attempts, then one token per second); authentication failures consume budget, and limiter failure returns a fail-closed result without retaining the service lock. Ten rate-limit tests pass in the 707-test suite. This is a bounded admission control, not a sustained/concurrent flood or availability proof. Production service-to-interactive-session binding remains unproved: a real service normally runs in Session 0 while Executor is interactive. The AppContainer launcher uses CreateProcessW, which inherits the creator's session; it now refuses Session 0 and verifies a nonzero same-session child before resume. This prevents accidental use as a desktop launcher from the service, but does not supply a replacement Session 0-to-user-session launch mechanism. Core/Executor production identities remain unselected. Endpoint squatting, handle theft/inheritance and full PID-reuse/race acceptance remain open.

# 4. Secure key provisioning

**Remaining**

- [ ] Secure first-time key generation.
- [ ] Secure key delivery to authorised components.
- [ ] Protected key storage.
- [ ] Key rotation.
- [ ] Revocation and recovery.
- [ ] Prevent unauthorised components from obtaining keys.

**Evidence / boundary:** handshake code currently creates fresh session keys in memory. That is per-session cryptographic groundwork, not a protected first-install provisioning, persistent key-custody, rotation, revocation or recovery system. No production key store is selected or approved.

# 5. Process isolation and containment

**Job Object groundwork exists • production isolation remains**

- [x] Windows Job Object groundwork.
- [ ] Decide Core and Executor Windows identities.
- [ ] Implement actual process isolation.
- [ ] Prevent unauthorised process access.
- [ ] Implement hard cancellation and timeouts.
- [ ] Contain child processes.
- [ ] Prove Guardian can terminate misbehaving processes.
- [ ] Test containment against malicious behaviour.

**Evidence / boundary:** the owner approved distinct Core and Executor AppContainer identities for offline prototyping only. A Windows launch prototype uses suspended creation, explicit process/thread DACLs, creation-time Job Object assignment and token checks before resume. Hosted probes deny the specific tested process/thread rights. This is not a full same-user malware isolation proof. Core/Executor production identity deployment, descendant accounting, creator-death windows, handle duplication/inheritance/theft, hard cancellation and production termination evidence remain open. No three-service topology or broad broker architecture is approved.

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
- [ ] Implement production crash recovery.
- [ ] Test corrupted state and interrupted updates.
- [ ] Implement authorised maintenance and uninstall procedures.
- [ ] Verify recovery never silently re-enables automation.

**Evidence / boundary:** controller logic forces ordinary RUNNING/FROZEN startup into FROZEN and keeps interrupted DISENGAGING blocked; DISENGAGED recovery requires a separate human-authorised recovery path and evidence. SQLite backup/recovery candidates exist. There is no approved production first-install/recovery workflow, complete consumed/started-action recovery across crashes, protected authoritative state, service installer/updater, maintenance executable or uninstall flow. Corrupt/missing/ambiguous state must remain fail-closed.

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

**Evidence / boundary:** existing tests include authenticated-frame tampering/replay/sequence checks, identity contract checks, AppContainer access probes, a same-user full-trust pipe connection attempt, pre-HELLO process-token rejection, gateway authorization/replay/connection-binding tests, the FREEZE/STARTED race, lost-acknowledgement handling, Job Object harnesses and recovery tests. The 688-test suite passed on all 12 hosted Windows/Python jobs. The checklist remains open because the entire attack matrix is not complete and hosted CI is not local Windows 11 acceptance. Same-user attacker coverage is finite and must not be overstated. Connection-flood/rate-limit testing and a full integrated independent red-team review remain required.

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
- These decisions apply to Guardian only. Core and Executor identity architecture is still undecided for production; distinct AppContainer identities are approved for offline prototyping only.
- Do not treat AppContainer, a three-service topology, or a broker architecture as approved for production.

# Current readiness warning

**Guardian is NOT production-ready for real desktop automation or ERP access.** Existing components include foundations and prototypes, but there is not yet a proven production Guardian-to-Core/Executor trust boundary, trusted key provisioning, verified installed service identities, or complete process isolation and recovery.

The owner must run local Windows 11 acceptance commands and approve separately gated machine-level actions. No production service installation, administrator elevation, protected-action enablement, real desktop automation or ERP access is authorised by this worklist.


## 2026-12-14 — Policy decisions selected under owner delegation

- The owner delegated security-policy choices to the assistant. Selected decisions are in DECISIONS.md §12.
- F3 transport: Windows local named pipes only for v1, with mutual OS authentication, first-instance/DACL protection, remote-client rejection and bounded authenticated framing.
- F4 authorization: exact-action, one-use, short-lived capability; no retry after ambiguous acknowledgements.
- F5 human auth: Windows WebAuthn with user verification; no password/voice/AI fallback. Enrollment, trusted display, credential recovery and assertion verification are still unimplemented.
- F6 FREEZE: every operation needs an explicit cancellation class; OUTCOME_UNKNOWN and unclassified operations remain disabled.
- F8 launch: offline Guardian-owned CreateProcessAsUserW prototype only with existing service-token privileges. No new privilege grant or fallback broker/service model.
- B1–B4: WebAuthn confirmation, five-second cooperative shutdown, ten-second initial termination verification, fail-closed interrupted recovery, authenticated SQLite records plus protected monotonic anchor.
- These decisions close policy selection only. Guardian is NOT PRODUCTION-READY; both primary acceptance goals remain open. No protected operations are enabled.


## 2026-12-14 — Human authorization and authenticated persistence designs

- [x] Research and specify Windows WebAuthn user-verification flow and nonce-bound Guardian transition challenges (design only).
- [x] Specify CNG ECDSA P-256/SHA-256 signed records, append-only audit chain, TPM-preferred KSP, Software KSP fallback constraints and HKLM monotonic anchor (design only).
- [ ] Implement credential enrollment, assertion verification, trusted display and recovery.
- [ ] Implement CNG signing, protected key-container ACL, authenticated SQLite schema and audit-chain verification.
- [ ] Implement HKLM anchor, crash-ordering and owner-authorized recovery.
- [ ] Complete Windows 11 local acceptance and integrated same-user red-team.


## 2026-12-14 — FREEZE policy implementation checkpoint

- [x] Require explicit FREEZE policy metadata in Guardian operation specs.
- [x] Default unclassified operations to OUTCOME_UNKNOWN and deny them.
- [x] Deny TERMINATE_AND_VERIFY and FINISH_TO_SAFE_POINT until the real supervisor/evidence implementations are present.
- [x] Restrict the current gateway to CANCEL_BEFORE_SIDE_EFFECT.
- [ ] Implement and prove operation-specific cancellation/termination/safe-point behavior and independent terminal evidence.


## 2026-12-14 — Latest CI checkpoint

- [x] 14/14 hosted jobs passed in run 49246407277.
- [x] 724 full-suite tests passed in each of 12 Python matrix jobs (8,688 full-suite executions total).
- [x] Standard-user AppContainer/process-object/pipe probe passed.
- [x] Bounded six-pattern credential scan passed under Windows PowerShell 5.1; isolated synthetic current-file/history detection and value-redaction tests passed under PowerShell 7.
- [ ] Owner Windows 11 production service and cross-session acceptance remains open.


## 2026-12-14 — Descendant drain and authorization bypass red-team expansion

### Completed implementation (hosted evidence available; latest public-API refactor CI pending)
- [x] Add a bounded Job Object drain verifier using `QueryInformationJobObject(JobObjectBasicAccountingInformation)`; require kernel `ActiveProcesses == 0` before reporting a drained job.
- [x] Release retained direct-process handles after capturing exit codes so they do not prevent the Job Object accounting count from reaching zero; retain exit-code results for later `wait()` queries.
- [x] Latch the supervisor into shutdown-only mode as soon as termination begins; reject subsequent process launches and resumes.
- [x] Add mocked tests for accounting drain, nonzero active-process timeout, handle release, cached exit-code reads and one-way shutdown.
- [x] Add a real Windows harness case with one harmless parent and four inherited child processes; verify child Job Object membership, terminate the job, and require `ActiveProcesses == 0`.
- [x] Expand authenticated action-gateway red-team tests for non-channel input, wrong channel direction, forged peer-identity construction, malformed envelopes, schema/type confusion, same connection ID with a different principal, and expired grants.
- [x] Run prior hosted evidence in Actions run [49300840050](https://github.com/thupra0/JARVIS/actions/runs/49300840050): **17/17 jobs passed**; Python 3.15 jobs passed repository-wide compilation and the full suite. The Windows job harness explicitly reported parent/descendant drain with `ActiveProcesses=0`.

### Still open; do not mark Guardian complete
- [ ] Verify the latest public `terminate_all()` entry point (now delegates to the verified-drain implementation) in a fresh complete CI run.
- [ ] Wire a trusted, complete process-creation ledger and verified Job Object drain into a production Guardian shutdown-evidence provider. Current supervisor adapter is not wired into GuardianController.
- [ ] Resolve the CreateProcessW/JOB_LIST creator-death window or keep that launch path disabled.
- [ ] Prove every accepted process is covered; Job Object accounting cannot prove processes created outside the Job Object or non-process resource release.
- [ ] Integrate actual restricted SCM Guardian service, service-object DACLs, cross-session named-pipe transport and production provisioning.
- [ ] Implement WebAuthn enrollment/assertion verification/trusted display and authenticated CNG/TPM + HKLM monotonic persistence.
- [ ] Complete cross-process FREEZE/RESUME/DISENGAGE, operation-specific cancellation evidence, same-user integrated red-team, independent review and owner Windows 11 acceptance.

The new bypass tests are unit-level Guardian gateway tests; they strengthen the authorization boundary evidence but do not prove the real SCM service/IPC/Executor integration. Hosted Windows Server results do not replace the owner's Windows 11 acceptance. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — Real process-boundary Guardian/Executor integration evidence

### Completed in hosted standard-user Windows harness
- [x] Launch the Executor as a separate AppContainer process, suspended and Job Object-assigned before resume.
- [x] Create and connect to a real local named pipe through `GuardianExecutorPipeService`.
- [x] Authenticate the actual AppContainer peer process instance (PID, creation FILETIME, user SID, session and package SID).
- [x] Complete the real authenticated session handshake and serve messages through `GuardianActionGateway`.
- [x] Invoke a synthetic bounded READ_ONLY Executor handler exactly once after Guardian STARTED.
- [x] Deny four authenticated attack attempts: unregistered operation, ACTION_EXECUTE without grant, replay of consumed capability, and forged ACTION_COMPLETE without an in-flight action.
- [x] Verify no extra handler invocation and no pending grants/in-flight actions after disconnect.
- [x] Verify latest run [49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895): 17/17 hosted jobs passed.

### Explicitly not proven by this harness
- [ ] Real Guardian service execution as `NT SERVICE\\JARVISGuardian` with restricted service SID and service-object DACL. The harness deliberately patches the service identity check and the client-side service-SID verification; it binds the server PID and same user SID only.
- [ ] Session 0 Guardian service to interactive-session Executor named-pipe transport and restart/reconnect lifecycle.
- [ ] Production durable repository, authenticated CNG/TPM key custody, anti-rollback anchor, WebAuthn enrollment/assertion and trusted display.
- [ ] Real filesystem or desktop side effects; the handler is an in-memory read-only fixture.
- [ ] Complete process creation coverage, creator-death window, out-of-job process prevention and non-process resource evidence.
- [ ] Owner Windows 11 acceptance and independent same-user integrated red-team.

The new E2E is meaningful evidence that the actual AppContainer peer, named pipe, authenticated channel, Guardian gateway and Executor runtime cooperate correctly for the tested operation and attack set. It is not a proof that every possible unauthorized action is impossible across the production service boundary. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — Extended same-user IPC red-team passed

The real AppContainer pipe E2E now also proves:
- [x] Same-user endpoint squatting: an attacker creates the exact pipe name first; Guardian's first-instance pipe creation fails closed before any authenticated session.
- [x] Same-package process impersonation: a second AppContainer process has the same user SID, package SID and session as the provisioned Executor but a different PID and creation FILETIME. Guardian rejects its HELLO before session bootstrap.
- [x] One-use capability replay while the original action is already in-flight is denied.
- [x] Replay after completion remains denied; execute without a grant and forged completion without a started action remain denied.
- [x] Only the single authorized read-only handler invocation occurs; pending grants and in-flight action state are empty after disconnect.

Latest PR-head run [49309691999](https://github.com/thupra0/JARVIS/actions/runs/49309691999) passed **17/17 jobs**. This remains a hosted standard-user harness with service-SID verification deliberately substituted; it is not SCM service or owner Windows 11 acceptance.


## 2026-12-14 — Canonical authenticated persistence codec/verifier prototype

- [x] Add `guardian/authenticated_records.py` with domain-separated canonical binary formats for audit events, state records and monotonic anchors.
- [x] Add strict bounded decoders that reject unsupported schema versions, unknown state/event values, invalid optional flags, non-ASCII identifiers, truncation, overlong fields and trailing bytes.
- [x] Add SHA-256 record digests and an ordered audit-chain verifier that checks sequence continuity, previous-digest links, event digests and per-record signatures.
- [x] Bind the signed state record to the exact audit sequence, previous audit digest and current audit head.
- [x] Add a monotonic-anchor verifier that requires exact revision, runtime ID, state digest, audit sequence/head and key ID equality. Missing or mismatched anchors fail closed; there is no repair or rollback path.
- [x] Add tests for key rotation across audit events, tampering, signature failure, sequence gaps/duplicates/reordering, broken digest links, anchor rollback/advance, unknown keys, malformed encodings and empty first-install audit state.
- [x] Latest code-head run [49312046112](https://github.com/thupra0/JARVIS/actions/runs/49312046112): **17/17 jobs passed**; Python 3.15 full suite **769 tests**, repository-wide compile passed, and the real standard-user AppContainer Guardian/Executor E2E red-team remained green.

### Explicit limits
The test signer is an HMAC test double only. No production CNG ECDSA-P256 key provider, key ACL/provisioning/rotation, protected HKLM monotonic-anchor DACL, SQLite transaction integration, crash-consistency recovery or Windows 11 acceptance is implemented by this codec. It is a pure canonical-format and verification foundation; it must not be used as authoritative production persistence until those adapters and acceptance tests exist.


## 2026-12-14 — Generic process launch containment hardening

- [x] Replace the generic supervisor launch path's post-CreateProcessW AssignProcessToJobObject sequence with PROC_THREAD_ATTRIBUTE_JOB_LIST, so the suspended process is associated with the supervisor Job Object as part of process creation.
- [x] Retain and register original process/thread handles before attempting resume.
- [x] Verify Job Object membership through the retained process handle before resume.
- [x] Preserve unresolved launch cleanup in the supervisor registry and surface timeout/handle-close failures rather than silently dropping ownership.
- [x] Add mocked regression coverage for JOB_LIST attribute binding, exact Job Object handle, extended startup info, membership verification and registry-before-resume ordering.
- [x] Update the Windows failure-path harness to exercise failed creation-time membership verification.
- [ ] Resolve the distinct creator-termination-while-inside-CreateProcessW/JOB_LIST API-contract case. Do not treat finite successful trials as proof.
- [ ] Wire a reviewed supervisor into the actual Guardian service/controller launch gate and produce complete process/resource shutdown evidence.
- [ ] Run the approved harness and full adversarial acceptance on the owner's Windows 11 machine; hosted Windows Server results are supplemental only.

The change closes the deterministic return-before-assignment window in the generic reference launch path. It does not close the in-call creator-death uncertainty, prove all process-creation routes are mediated, or authorize service installation/privilege changes/protected actions. Guardian remains NOT PRODUCTION-READY.


### Validation — creation-time Job Object launch hardening

- [x] Final PR-head hosted Windows run [49327878641](https://github.com/thupra0/JARVIS/actions/runs/49327878641) passed **17/17 jobs**.
- [x] All 15 Python matrix jobs (3.11–3.15, three repetitions each) passed the focused Guardian smoke, full suite, repository-wide compile, real Job Object supervisor adapter and supervisor failure-path harness.
- [x] Python 3.15 run 1/3 logs report **132 focused smoke tests** and **777 full-suite tests**.
- [x] Native supervisor harness reported Job Object ActiveProcesses=0; the creation-time membership failure-path harness passed.
- [x] AppContainer identity, process-object, pipe and launch/DACL probes passed; standard-user E2E and bounded credential sweep passed.
- [ ] Owner Windows 11 acceptance, production SCM/service integration, and the in-call CreateProcessW creator-death contract remain open.


## 2026-12-14 — F5 challenge lifecycle prototype

- [x] Add an in-memory one-use WebAuthn challenge ledger for RESUME and DISENGAGE.
- [x] Bind challenge to transition purpose, Guardian runtime ID, epoch, revision, exact state, request ID and canonical confirmation-summary digest.
- [x] Enforce 60-second expiry, one outstanding challenge per purpose, concurrent verification reservation and live snapshot rechecks before/after verification and final cooldown recheck against concurrent verifiers.
- [x] Enforce five invalid assertions per rolling minute followed by a 60-second cooldown; invalidate all pending challenges on runtime reset.
- [x] Add 21 synthetic tests and include the module in the focused Guardian smoke suite.
- [ ] Implement native Windows WebAuthn API calls and strict assertion parsing/signature/credential/RP-ID/origin/user-verification checks.
- [ ] Implement credential enrollment, protected public-key storage, revocation/recovery and durable attempt guard.
- [ ] Prove the trusted interactive confirmation display against same-user spoof/overlay attacks.
- [ ] Integrate with GuardianController only after the native verifier and trusted display pass Windows 11 acceptance.

This is a lifecycle prototype only. It does not close F5, does not authorize RESUME/DISENGAGE and is not production human authentication.


### F5 challenge ledger hosted validation

- [x] Previous code-head run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438) passed **17/17 jobs**.
- [x] Focused Guardian smoke passed **152 tests**, including 21 challenge-ledger tests.
- [x] Python 3.15 full suite passed **797 tests**; all 15 Python matrix jobs passed repository-wide compile and full suite (superseded by the latest validation below).
- [ ] Native Windows WebAuthn, credential enrollment/storage, trusted display, durable attempt guard and owner Windows 11 same-user acceptance remain open. No protected transition enabled.


### F5 concurrent cooldown race hardening — 2026-12-14

- [x] Recheck active cooldown while atomically consuming a verified challenge, preventing an assertion that began before lockout from clearing a cooldown triggered by concurrent invalid assertions.
- [x] Add a deterministic concurrency regression test for successful RESUME verification racing five invalid DISENGAGE assertions.
- [ ] Native verifier, persistent cross-process attempt guard and trusted display remain open.



### F5 concurrent cooldown race validation — 2026-12-14

- [x] Latest code-head hosted Windows run [49331947011](https://github.com/thupra0/JARVIS/actions/runs/49331947011) passed **17/17 jobs**.
- [x] All 15 Python matrix jobs (3.11–3.15, three repetitions each) passed focused Guardian smoke, full suite, repository-wide compile, Job Object supervisor adapter and supervisor failure-path harness.
- [x] Python 3.15 run 1/3 passed **153 focused smoke tests** and **798 full-suite tests**.
- [x] All 21 WebAuthn challenge-ledger tests passed, including a deterministic regression for concurrent successful verification racing a five-invalid-attempt cooldown.
- [x] Dedicated AppContainer isolation and bounded credential-sweep jobs passed.
- [ ] Native Windows WebAuthn verifier, credential lifecycle, trusted display, durable lockout, service/controller integration, owner Windows 11 acceptance and independent red-team review remain open.


## 2026-12-14 — CNG key ACL principal policy

- [x] Require explicit Guardian service SID and distinct owner-authorized maintenance SID for CNG protected-ACL checks.
- [x] Require protected DACL, exactly two simple allow principals and owner equal to one of those principals; SYSTEM is not implicitly accepted.
- [x] Rename the result to key_acl_principals_verified to avoid claiming full ACL verification.
- [x] Add 11 pure policy tests and include them in focused Guardian smoke.
- [ ] Verify ACE access masks and provider-specific CNG KSP permissions on Windows 11. The current descriptor inspector does not validate masks; do not infer a generic mapping.
- [ ] Provision the non-exportable key with exact DACL, integrate signed records with SQLite and the protected HKLM monotonic anchor, and test crash ordering/recovery.
- [ ] Keep authenticated persistence unavailable as an authoritative production repository until the complete integration and acceptance matrix passes.

### Hosted validation

Run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17 jobs after the CNG principal-policy changes. The focused Guardian smoke passed **164 tests**, including the 11 CNG principal-policy tests; Python 3.15 full suite passed **810 tests**. All 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed. This does not validate CNG provider access-mask semantics or owner Windows 11 key provisioning.


### CNG key ACL principal-policy validation — 2026-12-14

- [x] Require explicit distinct Guardian service and maintenance SIDs when ACL inspection is enabled.
- [x] Require protected DACL, exact two-principal allow-list, owner equal to one of the explicit principals, and reject implicit SYSTEM trust.
- [x] Rename the result to key_acl_principals_verified so it cannot be mistaken for full access-right verification.
- [x] Explicitly document that ACE access masks are not validated and provider-specific key rights are unknown.
- [x] Hosted Windows run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed **17/17 jobs**. Python 3.15 run 1/3 passed **164 focused Guardian smoke tests** and **810 full-suite tests**; all 15 Python matrix jobs passed.
- [ ] Establish provider-specific access-mask semantics and validate real service/maintenance token rights on Windows 11 before treating any CNG key as production custody.


## 2026-12-14 — Authenticated SQLite repository reference adapter

- [x] Add an authenticated SQLite GuardianRepository adapter using signed state/audit records and an injected monotonic-anchor CAS protocol.
- [x] Require explicit FROZEN first-install initialization; refuse adoption or repair of existing data.
- [x] Verify signed state, complete ordered audit chain and external anchor on every read.
- [x] Bound audit history and validate SQLite storage types/lengths before decoding.
- [x] Re-verify the complete snapshot after taking BEGIN IMMEDIATE to prevent concurrent writers from committing against stale snapshots.
- [x] Commit SQLite first, CAS the anchor second, poison on ambiguous failure, and re-read/verify before SQLite COMMIT and before advancing the external anchor.
- [x] Add trigger-tampering and concurrent-writer regression tests.
- [ ] Implement protected HKLM monotonic-anchor storage and DACL; no concrete production anchor exists.
- [ ] Integrate a provisioned CNG signer with authoritative provider-specific key ACL semantics.
- [ ] Add actual power-loss/process-crash ordering and backup/restore acceptance on Windows 11.
- [ ] Wire the adapter into GuardianController only after key custody, anchor and recovery acceptance; keep current repository non-authoritative.


### Authenticated SQLite prototype hosted validation

- [x] Validate the repository, tamper, trigger, concurrent-writer and crash-ordering reference tests in hosted Windows run [49335777937](https://github.com/thupra0/JARVIS/actions/runs/49335777937): **17/17 jobs passed**.
- [x] Focused Guardian smoke passed **187 tests**; Python 3.15 full suite passed **833 tests**.
- [x] All 15 Python matrix jobs, repository-wide compile, native Job Object adapter/failure harness, AppContainer probes, standard-user IPC E2E and bounded credential sweep passed.
- [ ] Implement a real protected HKLM anchor with atomic cross-process CAS and DACL.
- [ ] Provision CNG key with provider-specific access-mask verification; current code checks principals only.
- [ ] Add owner Windows 11 power-loss, process-crash, backup/restore and service-identity acceptance before controller integration.


## 2026-12-14 — Protected HKLM monotonic-anchor adapter prototype

- [x] Add WindowsRegistryAnchorStore for a pre-provisioned HKLM key and REG_BINARY monotonic anchor.
- [x] Use a random Global named mutex with service/maintenance service-SID DACL and cross-process CAS serialization.
- [x] Flush registry hive and read back anchor after writes; accept abandoned mutex only for repository reconciliation.
- [x] Fail closed on malformed values, invalid descriptors, mutex timeout/wait/release failure, flush/readback failure and close failure; retain failed handles for retry.
- [x] Require maintenance identity to be a distinct NT SERVICE SID, excluding the interactive user SID from same-user attacker access.
- [x] Add fake-API unit tests and authenticated SQLite repository integration test.
- [ ] Define and validate exact registry-key and mutex ACE access masks; current inspector validates principals only.
- [ ] Implement owner-approved installer/provisioning of HKLM key, protected DACL and random mutex name; do not perform machine changes in this branch.
- [ ] Validate actual restricted Guardian and maintenance service tokens, registry rights, mutex behavior, crash/power-loss and backup recovery on Windows 11.
- [ ] Integrate with GuardianController only after production key custody and recovery acceptance.
