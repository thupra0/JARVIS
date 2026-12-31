# JARVIS Guardian independent adversarial review and audit — 2027-01-01

## Executive verdict

**Guardian is NOT PRODUCTION-READY. Protected actions must remain disabled.**

This review found a substantial, well-tested reference implementation and did not establish a new source-level authorization bypass in the bounded paths inspected. It also confirmed several critical gaps between the reference implementation and a real security boundary: no installed Guardian service, no proven Session 0-to-interactive Executor channel, no production key/anti-rollback provider, no integrated process containment, no durable action reconciliation, and no production human-authentication/control path.

The most recent code/test snapshot passed hosted Windows CI and the full-history secret scan. Those results validate the tested repository paths on hosted runners; they do not prove the integrated production system secure.

## Review identity and exact snapshots

- Repository: `thupra0/JARVIS`
- Active branch: `work`
- Code/test snapshot reviewed: `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`
- Current documentation tip at review: `ebd86e3cbe44f87aa410c5af9d5315964cb1b84c6769d08c5f61d4529ee04e06`
- `main` at review: `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf` (unchanged by this review)
- Git tree at `work`: 183 entries; recursive tree response was not truncated.
- Review date: 2027-01-01.
- Review mode: separate adversarial pass by the coordinating assistant using GitHub source and CI evidence. **This is not an independent external human audit**, penetration test, owner-machine acceptance, or certification.
- No local checkout or Windows 11 runtime was available to this review. No service installation, elevation, DACL/key provisioning, native owner-machine test, protected action, ERP access, merge to `main`, history rewrite, branch deletion, or ruleset change was performed.

## Review method and scope

Read the current project rules and design authority documents first: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, and `AGENTS.md`. Reconciled current state with `NEXT_ACTIONS.md`, `OWNER_REVIEW.md`, `PROJECT_STATUS.md`, `SECURITY_REVIEW.md`, `README.md`, the completion worklist, readiness matrix, requirements traceability, prior red-team/static-review reports, IPC threat model, native IPC availability test plan, service lifecycle design, storage/key-custody design, and action-reconciliation design.

Security-critical source reviewed by function inventory and focused source-line inspection:

- Guardian state/authority: `guardian/controller.py`, `guardian/runtime.py`, `guardian/transitions.py`, `guardian/contracts.py`, `guardian/unavailable.py`.
- Authorization/action lifecycle: `guardian/capabilities.py`, `guardian/action_gateway.py`, `guardian/action_policy.py`, `guardian/action_canonical.py`, `guardian/action_reconciliation.py`.
- Persistence/recovery: `guardian/sqlite_repository.py`, `guardian/authenticated_sqlite.py`, `guardian/sqlite_backup.py`.
- Windows identity/transport/service: `guardian/windows_identity.py`, `guardian/windows_ipc.py`, `guardian/windows_ipc_service.py`, `guardian/windows_ipc_control.py`, `guardian/service_host_prototype.py`, `guardian/service_status_model.py`.
- Process boundary: `guardian/windows_job.py`, `guardian/windows_path_policy.py`.
- Executor/IPC boundary: `executor/registry.py`, `executor/dispatcher.py`, `executor/admission.py`, `executor/windows_client.py`, `executor/guardian_runtime.py`, `executor/guardian_lifecycle.py`, `ipc/authenticated_protocol.py`, `ipc/multiplexer.py`.
- Tests reviewed by name and selected source: Guardian controller, capability, action gateway, reconciliation, authenticated SQLite, SQLite backup/recovery, Windows identity, Windows IPC, Windows IPC service, Windows Job Object reference, AppContainer launch contract, Executor registry/dispatcher/runtime/client, IPC multiplexer, and end-to-end Guardian/Executor suites.
- CI/configuration reviewed: all three tracked workflows, `.gitignore`, current branch/ruleset metadata, open pull-request metadata, and the latest workflow job/log evidence.

**Line-by-line limitation:** function inventories and focused line-level source paths were inspected, but this was not an exhaustive line-by-line audit of every line in all 183 tree entries. The 982-test suite executes the complete discovered unit-test suite; it is not a line-coverage report. No coverage percentage was generated.

## Adversarial findings

### RT-2027-01-01-01 — No production Guardian enforcement boundary

**Severity: CRITICAL release blocker — known architecture gap, not a newly discovered code exploit.**

The current default assembly is explicitly disabled: FROZEN controller, unavailable persistence, deny-all human authorization, unavailable action runtime/evidence/coordinators, and a zero-size queue. The native SCM C program is an isolated service-host shell; it does not compose Guardian, persist state, authenticate IPC, supervise Executor, reconcile actions, or provide real shutdown evidence. The Python service adapter is not installed or registered with SCM.

**Adversarial consequence:** there is no deployed Guardian service enforcing the prototype's policy against a real desktop Executor. Hosted tests of components cannot close this gap.

**Required closure:** production service composition/installer, restricted service identity and service/process DACLs, narrow maintenance principal, restart/recovery semantics, service lifecycle integration, and owner Windows 11 acceptance. No installation or elevation was attempted.

### RT-2027-01-01-02 — Session 0 ↔ interactive-session IPC remains unproven

**Severity: CRITICAL release blocker; HIGH availability risk.**

The named-pipe implementation performs substantial peer checks: first-instance creation, local-only pipe flags, explicit DACL, service SID verification, pre-HELLO process identity inspection, process creation-time/session binding, AppContainer checks, HMAC session establishment, sequence/replay protection, and bounded multiplexer work. However, current hosted native evidence does not prove the installed Session 0 service can reach and authenticate the interactive-session Executor on the owner's Windows 11 machine.

The pipe DACL includes the user's SID, so a same-user full-trust process can attempt to open the endpoint. The prototype rejects such a peer before HELLO/session bootstrap, and per-process plus aggregate throttling bounds reference admission. The new regression ensures per-process-rejected attempts consume aggregate budget. Sustained/concurrent native flood, slow-client starvation, endpoint-squatting/recreate-gap, and FREEZE latency under pressure remain untested on the target machine.

**Adversarial consequence:** authentication rejection is not the same as endpoint availability. A same-user process may still consume pipe accept/connection resources and delay the legitimate Executor. Exact Session 0 namespace, DACL, logon-SID and service ownership behaviour remains unknown.

**Required closure:** approved native stages A0–A8, measured availability/latency and resource ceilings, endpoint ownership/logon-SID review, and actual installed-service-to-interactive-session acceptance. Keep the first-instance close/recreate gap fail-closed; do not claim flood resistance from the limiter unit tests.

### RT-2027-01-01-03 — Production key custody and anti-rollback are absent

**Severity: CRITICAL release blocker.**

The authenticated SQLite adapter uses provider interfaces for integrity keys and a monotonic anchor. The repository's HMAC chain and anchor mismatch handling are useful reference mechanisms, but no production OS-protected key provider, genuinely non-rollbackable anchor, service-scoped ACLs, key enrollment/rotation/revocation, power-loss recovery, or authenticated offline backup/restore deployment has been accepted and wired.

**Adversarial consequence:** a software-only or user-writable key/anchor can be copied, replaced, or rolled back with the database; HMAC integrity alone cannot establish freshness if both data and anchor can be rolled back.

**Required closure:** owner-approved read-only TPM/CNG capability inventory, provider design, separate approved disposable NV-counter experiment if appropriate, production key custody and anchor implementation, strict service ACLs, rotation/recovery and power-loss testing. Until then, SQLite remains a candidate/reference adapter.

### RT-2027-01-01-04 — Started action reconciliation is not durable or production-wired

**Severity: CRITICAL recovery-safety blocker.**

Action-start identity is recorded with runtime ID and canonical digest, but `guardian/action_reconciliation.py` is explicitly an in-memory reference journal. It is not integrated with the authenticated audit chain, atomic repository append, controller startup reconstruction, or a trusted human-control/display path. Existing unresolved STARTED work therefore cannot be safely resolved by a production process after crash/disconnect.

**Adversarial consequence:** after an ambiguous side effect, the system must not infer success, failure, rollback, or absence of work from a lost response or a fresh in-memory registry. Automatic retry could duplicate an external effect.

**Required closure:** typed durable reconciliation events, atomic authenticated append/CAS, reconstruction keyed by runtime + epoch + request + operation + digest, trusted human authorization, independent operation-specific terminal evidence, and crash/restart tests. No reconciliation was fabricated in this review.

### RT-2027-01-01-05 — Process containment is not integrated and creator-death/handle risks remain

**Severity: CRITICAL release blocker for any side-effecting operation.**

The Job Object/AppContainer supervisor is a substantial reference implementation with hosted failure-path tests and native probes. It is not wired into the production Guardian service lifecycle. Creator-death windows, complete descendant accounting, external handle inheritance/duplication/theft, alternate process-creation routes, and independent proof that every relevant descendant has stopped remain open.

**Adversarial consequence:** cooperative cancellation and a Job Object prototype are not proof that a blocked, malicious, escaped, or handle-owning worker cannot continue effects after FREEZE/DISENGAGE.

**Required closure:** finish the creator-death/handle/descendant threat analysis, complete approved isolated harness stages, integrate only after review, and obtain native evidence that the actual Guardian-owned containment boundary works. Keep non-cooperative operations disabled.

### RT-2027-01-01-06 — Production human authentication and trusted emergency UI are absent

**Severity: CRITICAL release blocker.**

The default verifier denies all. Windows Hello nonce-bound verification, trusted credential entry/display, durable rate limiting, typed DISENGAGE phrase/60-second confirmation, trusted recovery authorization, and a production maintenance principal are not implemented as a deployed Guardian-owned path. A master recovery-password adapter or an interface declaration is not proof of a protected Windows authentication ceremony.

**Adversarial consequence:** a future caller-supplied Boolean or Core/AI prompt must never be treated as proof of human consent. Current deny-all defaults are correct; do not replace them with permissive placeholders.

**Required closure:** implement a Guardian-controlled trusted input/display and Windows Hello assertion path, protect credential material, bind challenges to runtime/epoch/nonce, test replay/stale confirmations and lockout, and keep recovery distinct from ordinary RESUME.

### RT-2027-01-01-07 — Executor cancellation and completion evidence remain cooperative/attested

**Severity: HIGH.**

The Executor dispatcher safe points are cooperative: a handler must call them. A blocked or malicious handler can fail to reach a checkpoint. The Guardian gateway accepts an authenticated Executor completion receipt as a protocol attestation; that receipt does not independently prove that child processes or external side effects have ceased. Non-success and ambiguous completion remain unresolved, which is the correct fail-closed posture.

**Required closure:** operation-specific containment/cancellation contracts, trusted process/descendant evidence, and durable reconciliation. Never describe a completion receipt as independent termination evidence.

### RT-2027-01-01-08 — Branch governance is incomplete

**Severity: HIGH release-process risk.**

GitHub currently reports `work` as unprotected and `main` as protected. The active `main` ruleset metadata previously inspected allows pull requests but has zero required approvals and no required CI status checks. The safety workflow does run on pull requests targeting `main` or `work`, but the ruleset does not require that check. The human reviewer has not been appointed.

**Required closure:** owner selects reviewer policy and whether `work` needs protection; then verify effective ruleset enforcement and required CI checks. No ruleset changes were made.

### RT-2027-01-01-09 — Continuity documentation drift

**Severity: LOW.**

The active queue still said hosted verification was pending after the 12/12 safety matrix and full-history scan had completed. README and other older documents also carried earlier verification snapshots.

**Disposition:** corrected the active queue and README snapshot/CI summary in the documentation commit accompanying this report. Historical records are retained and should not be silently rewritten.

## Positive security properties observed

- Default assembly is deny-all/FROZEN and does not provide an operational action path.
- Guardian state changes are serialized; FREEZE closes the local gate before persistence/notification work. RESUME requires a current peer handoff and Guardian-side human authorization.
- Capability grants are short-lived, one-use, and bound to exact connection/request/action digest/epoch/runtime; stale or replayed grants are rejected.
- Guardian policy reconstructs canonical action semantics and rejects unregistered operations. The gateway currently accepts only READ_ONLY + IDEMPOTENT operation specs; the default registries are empty.
- Authenticated IPC has strict framing, sequence and peer binding, HMAC verification, bounded queues/message counts/lifetimes, one inbound action worker, and close/drain failure handling.
- Named-pipe peer identity is obtained from OS APIs before HELLO, with PID + creation FILETIME + session and AppContainer identity checks; message-bound identity verification follows.
- SQLite candidate rejects unexpected schema objects/triggers/views/virtual tables, uses transactional state/audit commits, and authenticated mode checks HMAC chain plus an external anchor interface. The provider/anchor deployment is not production-ready.
- Job Object/AppContainer prototypes use suspended launch and creation-time job assignment, retain handles, and have hosted failure-path tests. The unresolved races/integration remain release blockers.
- CI workflows use read-only `contents: read` permissions, checkout credentials are disabled, and action references are pinned to full commit SHAs. The secret scanner verifies the downloaded Gitleaks release checksum before running a full-history scan.

## Hosted test and scan evidence

Exact code/test commit: `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`.

- Safety-core run [53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182): completed successfully, **12/12 Windows jobs passed**, Python 3.11–3.14 × 3 repetitions.
- Inspected Python 3.13 run 1/3 log: **982 full-suite tests passed** in 13.435 seconds; the new per-process-rejection aggregate-budget regression passed. The same job completed compileall, Job Object supervisor adapter, six supervisor failure-path tests, AppContainer identity and process-object access probes, native named-pipe peer probe, native SCM callback self-tests, and integrated AppContainer launch probe.
- Full-history Gitleaks scan [53017922246](https://github.com/thupra0/JARVIS/actions/runs/53017922246): completed successfully on the same code/test commit.
- No test was executed locally in this review. No coverage percentage was measured. The documentation-only current tip `ebd86e3` was not rerun through the safety workflow because no source/test code changed in that documentation checkpoint.

## Files modified by this audit

- Created: `docs/GUARDIAN_INDEPENDENT_RED_TEAM_AUDIT_2027-01-01.md`.
- Updated: `NEXT_ACTIONS.md` (corrected the stale pending-CI note and recorded this audit), `README.md` (current source/test snapshot and latest CI evidence), `PROJECT_STATUS.md` (audit summary), `SESSION_LOG.md` (audit record), and `SECURITY_REVIEW.md` (pointer to this latest bounded review).
- No production source or test code was changed during this audit. No contributor branch was modified. No branch was deleted or merged. `main` and its ruleset were left untouched.

## Final disposition

**NO PRODUCTION RELEASE. NO PROTECTED ACTIONS. NO REAL ERP OR DESKTOP AUTOMATION.**

The reviewed prototype has a green hosted test baseline and meaningful fail-closed controls. The remaining blockers are real operating-system and recovery boundaries, not a lack of another unit-test badge. The next safe engineering focus is the typed durable reconciliation work already claimed by Claude, followed by a separately reviewed Session 0/service/identity acceptance plan. External human review and owner Windows 11 acceptance remain mandatory.
