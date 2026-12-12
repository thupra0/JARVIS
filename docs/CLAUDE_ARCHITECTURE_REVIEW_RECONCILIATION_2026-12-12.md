# JARVIS — Claude Architecture Review Reconciliation

**Date:** 2026-12-12  
**Branch:** `chatgpt/claude-architecture-reconciliation`  
**Purpose:** Reconcile the supplied Claude security review against the current JARVIS owner decisions and the current `chatgpt-work` implementation.  
**Status:** Engineering reconciliation and recommendations only. No owner decision is changed.

## 1. Executive disposition

Claude's review identifies a real production-blocking integration question: a restricted Guardian Windows service in Session 0 cannot simply be assumed to launch or interact with a desktop Executor in an interactive user session. The current prototype's target-session-aware named-pipe work is useful, but same-session hosted CI does not prove the real Session 0-to-interactive-session service boundary.

**Disposition: keep all protected operations disabled. Do not install a service, elevate, change system security settings, or enable desktop automation.** The next work is a narrow, disposable Windows 11 experiment plan and source-level corrections only where a concrete defect is established.

The review is not authority to replace the owner-approved F2 Guardian deployment model or the F7 AppContainer prototype direction.

## 2. Evidence baseline and limits

### 2.1 Claude's stated baseline

Claude states that its [CODE] review used:
- `chatgpt-work` at abbreviated commit `c25fa6b`;
- `chatgpt/guardian-session-budget` at `f798f18`;
- `chatgpt/ipc-doc-reconciliation` at `22e0a7e`;
- its own review branch at `f9ad388`.

Claude explicitly says its review branch did not contain the `chatgpt-work` implementation. Its findings therefore must not be treated as a review of the later IPC/session-binding work.

### 2.2 Current implementation baseline

**GitHub branch comparison verified that the actual `chatgpt-work` HEAD is `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`.** Claude's stated `c25fa6b` [CODE] baseline therefore matches the current `chatgpt-work` HEAD exactly; it is not stale. The `56f740a...` implementation snapshot recorded in some current tracking documents is inconsistent with the live branch ref and must be treated as historical/stale until reconciled. This means Claude's code findings apply to the current branch snapshot, subject to the specific files and functions it actually inspected. The current branch was re-fetched for this reconciliation.

Inspected current files:
- `PROJECT_RULES.md`
- `ARCHITECTURE.md`
- `DECISIONS.md`
- `OWNER_REVIEW.md`
- `NEXT_ACTIONS.md`
- `PROJECT_STATUS.md`
- `SESSION_LOG.md`
- `guardian/controller.py`
- `guardian/windows_identity.py`
- `guardian/windows_ipc.py`
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`
- `docs/GUARDIAN_IPC_THREAT_MODEL.md`
- `docs/GUARDIAN_STORAGE_DESIGN.md`
- `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`
- `docs/DISENGAGED_RECOVERY_ARCHITECTURE.md)

Static inspection only. No Python tests were run in this remote review session. Hosted CI claims below are copied from current project tracking documentation, not independently re-run here. The supplied Claude excerpt is incomplete: the body of P6 and several intervening sections are omitted, so no conclusions are made about omitted material.

## 3. Branch and decision reconciliation (K4)

The apparent disagreement is resolved by the current owner-authoritative branch documents:

1. `DECISIONS.md` §10 on current `chatgpt-work` explicitly marks the older multi-service/AppContainer proposal as superseded engineering material.
2. Current `DECISIONS.md` §11 records the owner-approved Guardian deployment model: dedicated `NT SERVICE\\JARVISGuardian`, restricted service SID, no broad administrator/LocalSystem runtime token, one-time installation approval, FROZEN after restart, and separate narrowly scoped owner-authorized maintenance.
3. Current `OWNER_REVIEW.md` §F2 repeats the same approval and explicitly says it does not approve Core/Executor identities, a three-service topology, AppContainer deployment, a broker, an installer, or protected operations.
4. Current `DECISIONS.md` §9 retains the owner-approved same-user standard-user attacker threat model.
5. Current `OWNER_REVIEW.md` §F7 records the owner's delegated approval for **offline prototyping only** of distinct AppContainer identities for Core and Executor, zero optional capabilities by default. It does not approve production deployment, installation, elevation, or real automation.

The Claude branch's `DECISIONS.md` §10 still contains the older engineering direction and says F2 is open. That branch document is stale relative to the current owner-approved §11 on `chatgpt-work`. Do not merge Claude's decision file or use its older §10 as the current decision record. Preserve the branch and its Git history; no history rewrite is needed.

**No owner decision needs to be invented or changed to resolve K4.** Current `chatgpt-work` `DECISIONS.md` and `OWNER_REVIEW.md` are the controlling records.

## 4. Finding-by-finding disposition

### K1 — Service launch versus interactive desktop Executor

**Claude claim:** the reviewed `launch_appcontainer` uses `CreateProcessW`; if called by the installed Guardian service, the child inherits the service's context and Session 0, so it is not the interactive desktop Executor.

**Disposition: confirmed code path; production-blocking if used by the installed Guardian service.** I located `WindowsJobSupervisor.launch_appcontainer()` in `guardian/windows_job.py`. It uses `CreateProcessW` with AppContainer security capabilities and creation-time Job Object assignment. Its own contract explicitly requires the child TokenUser SID to match the current process TokenUser SID. `appcontainer_peer_expectation()` also derives the expected user SID from the current process and verifies the child against it. Consequently, if this adapter is invoked by the proposed `NT SERVICE\\JARVISGuardian` process, the child inherits that service process's security context; it does not become the logged-on interactive user's desktop process merely because an AppContainer package SID is supplied. A service in Session 0 also does not thereby acquire the user's interactive desktop. The adapter is currently a standalone reference prototype, not wired into GuardianController, so this is a confirmed architectural incompatibility in reusing this launch path for the desktop Executor, not evidence that a production service is already launching workers.

**Required correction:** do not reuse `WindowsJobSupervisor.launch_appcontainer()` as the installed service's interactive desktop Executor launcher. Keep the desktop Executor launch disabled until a separately designed, least-privilege interactive-session launch/broker arrangement is proven. Do not solve this by silently switching Guardian to LocalSystem, adding a broad elevated launcher, or making the broker a general command proxy.

**Verification:** disposable, non-persistent Windows 11 tests must establish the actual token user SID, service SID/restricted SID, session ID, integrity level, AppContainer package SID, window-station/desktop access, and child-process launch behaviour for every proposed process role. Test logged-on, locked, logged-off, and multiple-session cases. These are experiments, not deployment.

### K2 — Executor authenticating Guardian through process/token access

**Claude claim:** the Executor opens the Guardian process and token to authenticate the pipe server; a Low-integrity AppContainer may be denied access to a Session 0 service process/token.

**Disposition: concrete compatibility risk; outcome remains OPEN.** Current `guardian/windows_identity.py` contains `inspect_named_pipe_service_server()`: it obtains the server PID from the connected pipe handle, opens the process with `PROCESS_QUERY_LIMITED_INFORMATION`, and opens its token with `TOKEN_QUERY`. The function fails closed if those operations fail. The source does not establish that a production restricted Guardian service grants those rights to the proposed AppContainer client. Existing mocks and same-session probes cannot prove that cross-session access succeeds.

**Required correction:** do not weaken Guardian process/token DACLs pre-emptively. First run a least-privilege negative/positive access experiment under the exact proposed service and AppContainer tokens. If access is denied, evaluate a safer OS-supported server-authentication mechanism or a narrowly scoped broker/attestation path. Do not accept a caller-supplied PID, role string, path, or unauthenticated HMAC bootstrap as a substitute for server identity.

### K3 — Cross-session named-pipe namespace and access

**Claude claim:** service creation/access in the user's AppContainer namespace is unproven.

**Disposition: still production-blocking.** Current project documentation records that the prototype derives the target Executor session from a retained process handle and constructs/checks the pipe namespace for that target session. It also explicitly says the real Session 0 Guardian service to interactive-session Executor boundary has not been validated. Current hosted CI is same-session prototype evidence only.

**Required correction:** retain target-session binding and all existing peer-token checks. Add a disposable true Session 0 service experiment only after the owner approves that specific local test stage. Verify pipe creation, first-instance ownership, DACL, remote-client rejection, target-session namespace, server/client token identities, locked/logged-off/multiple-session behaviour, duplicate instance and endpoint-squatting failure. No real JARVIS service installation is part of this experiment.

### K4 — Decision-record disagreement

**Disposition: documentation reconciliation complete in this report.** Current `chatgpt-work` §11 and F2/F7 govern. Claude's branch §10 is an older engineering proposal. Do not merge stale decision text. Keep the distinction between:
- approved Guardian service identity/deployment model;
- approved AppContainer prototype direction for Core/Executor;
- unapproved final Core/Executor production identity and interactive broker design.

### P5 — Human-presence authentication

**Claude recommendation:** consider `WTSSendMessage` for T1 approvals, conditional on proving dialog ownership/integrity and resistance to Medium-integrity input injection; keep password entry out of the HUD; use UAC only for maintenance.

**Disposition: useful experiment candidate, NOT selected.** The owner has not approved this mechanism. The current source set does not demonstrate that the message dialog is above the attacker integrity level, cannot be spoofed/overlaid, or remains available in locked/logged-off/multiple-session states. A button result is not automatically proof that the human saw the correct action details.

**Required correction:** keep F5 open. Test dialog owner, target session, integrity level, focus/foreground, spoof/overlay behaviour, timeout, locked/logged-off states, multiple sessions and standard-user input injection using a harmless disposable window. Do not implement T1 as an authorization path until evidence and owner approval. Do not relay a broker-generated `approved=true` assertion. Do not collect the recovery password in Core or HUD.

### F6 — In-flight FREEZE behaviour

**Disposition: current safe interim constraint remains correct.** Guardian closes its local authorization gate immediately, revokes unused grants, and classifies in-flight operations separately. No operation with undefined cancellation/termination/safe-point/outcome-unknown semantics may be enabled. No acknowledgement from Core/Executor may delay the Guardian gate closure. Do not claim rollback from a cancellation request.

### P6 — Desktop automation and isolation

The supplied excerpt omits the substantive P6 table/body. It cannot be audited or accepted from the partial paste. The current owner-approved F7 already limits AppContainer to prototype work and explicitly requires tests for desktop automation, browser control, file selection, child processes and networking. Any capability that cannot work within the isolated role remains disabled until separately designed and approved.

## 5. Architecture recommendation

Keep the approved Guardian service model and the distinct Core/Executor AppContainer prototype direction. Treat the interactive desktop actuator/broker as a separate, untrusted and narrowly typed component only if experiments prove it is necessary.

Do **not** currently adopt:
- LocalSystem Guardian or a LocalSystem launcher as a convenience fix;
- three Windows services;
- a generic elevated broker;
- broad desktop/filesystem/network AppContainer capabilities;
- a HUD- or Core-relayed approval result;
- a production service install or real action registry.

A broker, if later proposed, must expose only specific typed operations, authenticate each caller and request, bind to the current Guardian epoch and exact action, reject arbitrary commands/scripts/paths/handles, and have no authority to approve actions. Its own same-user attack surface must be included in the red team.

## 6. Corrected dependency order

1. Preserve current owner-approved F1/F2/F7 decisions; reconcile stale branch text without merging it.
2. Locate and statically review the exact current AppContainer launcher and its caller; prove whether K1 applies to the current code.
3. Build disposable token/session/process-object/desktop-access probes for the proposed role identities.
4. With separate per-stage owner approval, test true Session 0 service-to-interactive-session pipe creation and K2 server-token access.
5. Decide whether a narrow interactive broker/actuator is technically necessary; document alternatives and threat-model consequences before owner decision.
6. Test T1 human-presence UI candidates; keep F5 unresolved until evidence.
7. Implement only the transport/lifecycle changes supported by the verified boundary; retain fail-closed behaviour.
8. Add operation-specific F6 policies before enabling any operation.
9. Run bounded availability/endpoint-squatting/handle/process red-team tests, then independent review and Windows 11 acceptance.
10. Keep all real desktop/browser/ERP actions disabled until every relevant gate passes.

## 7. Explicit non-changes and gates

- No owner decision was changed.
- No production code was changed in this reconciliation.
- No service was installed; no elevation or system-wide security change occurred.
- No AppContainer profile was provisioned on the owner's laptop.
- No local process/Job Object experiment was run.
- No Python test or stress test was run in this remote session.
- No protected action was enabled.
- No merge to `main`, rebase, cherry-pick, force-push, or history rewrite was performed.

**Operational verdict remains: NOT PRODUCTION-READY.** The current branch's hosted test evidence does not close the actual Session 0 service, cross-session IPC, process/token access, protected key custody, persistence integrity, complete process containment, or owner-laptop acceptance gates.


## 8. Correction: live branch baseline verification

A GitHub compare of `chatgpt-work` against `chatgpt/claude-architecture-reconciliation` returned the base commit `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`, with the reconciliation branch four commits ahead and zero behind. This establishes that the live `chatgpt-work` HEAD is exactly Claude's stated `c25fa6b` code baseline. An earlier draft of this report incorrectly treated `56f740a...` as a later current implementation snapshot. That was corrected: the older status/worklist snapshot is stale relative to the live branch ref. The Claude code review must be evaluated against the current branch, not dismissed as stale.


### K1 source verification addendum

Inspected `guardian/windows_job.py` at current `chatgpt-work`: `WindowsJobSupervisor.launch_appcontainer()` calls `CreateProcessW`; its docstring and implementation require the child TokenUser SID to match the current process TokenUser SID. `appcontainer_peer_expectation()` derives the expected user SID from `inspect_current_process_user_sid()` and validates the child token against it. This confirms Claude's core K1 code trace. It does not establish that a production service is currently using the adapter: project architecture says the adapter is standalone and not wired into GuardianController. The production design must not assume this launch route creates an interactive desktop worker.
