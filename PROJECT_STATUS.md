# JARVIS Current Project Status

## 2026-12-12 — Guardian authenticated IPC preflight and same-user red-team update

- Latest verified branch snapshot: `56f740a33cd53d1496be6da111f703479e1cc49e35a6f48e4eae0e5ababb9ca2` on `chatgpt-work`. The Guardian implementation baseline is `f2ddcfa5482707772cbd48c612f056e3c43a3c6f286cd03c41d974308807f511`; the later harness-only change clarifies the production service boundary.
- Latest verified hosted Windows Actions run [48964900906](https://github.com/thupra0/JARVIS/actions/runs/48964900906) passed **12/12 jobs** across Python 3.11–3.14, three repetitions each. Every job passed the **688-test full suite**, focused Windows identity and pipe tests, Guardian/Executor lifecycle tests, Job Object harnesses, and native AppContainer launch/pipe probes.
- End-to-end action lifecycle remains deny-by-default: Guardian validates and authorizes, the Executor handler runs only after authenticated Guardian ACTION_STARTED, and ambiguous acknowledgements remain unresolved. The new FREEZE-versus-consumed-capability/STARTED race test proves the synthetic handler is not called when FREEZE wins before the serialized STARTED boundary.
- Guardian IPC prototype now derives the expected Executor Windows session from the supervisor's retained process handle, builds the AppContainer pipe namespace for that target session, checks the session reported by the connected pipe handle, and binds the client to PID plus process-creation FILETIME.
- The server now authenticates the connected process token through a query-limited process handle **before waiting for HELLO**, then performs message-bound impersonation as a second check. A native same-user full-trust process can open the pipe path due the user-SID ACE, but the server rejects it as non-AppContainer before HELLO and before issuing the HMAC session bootstrap. This is authentication rejection, not pipe-open ACL isolation. Repeated connection-flood/rate-limit behaviour remains open.
- The native AppContainer probe passed: the legitimate disposable worker connected, sent HELLO and matched the expected PID, creation FILETIME and session. The process-object DACL probe denied the individually tested sensitive rights to same-user standard-token and same-package AppContainer attackers.
- The FREEZE/STARTED race regression and pre-HELLO same-user rejection tests are prototype-level evidence. They do not prove all Guardian rules against production processes or prove zero side effects for every possible operation.
- Still not production: Guardian is not installed or started through SCM; actual restricted service identity and service-object DACLs are not verified; Session 0 to interactive-session pipe binding is not validated with a real service; production role/key provisioning and rotation are absent; authenticated cross-process FREEZE/RESUME is absent; SQLite is not authenticated or anti-rollback protected; full process creator-death/descendant accounting, independent terminal evidence, and production crash recovery remain open.
- Same-user attacker availability remains a concern because the user-SID ACE permits connection attempts. A bounded connection-flood/rate-limit design and service-responsiveness stress test remain required.
- Owner laptop Windows 11 acceptance has not been run in this session. No service was installed, no administrator elevation was performed, no protected operation was enabled, and no real desktop/browser/ERP action was executed.
- Operational verdict: **NOT PRODUCTION-READY**. Both primary Guardian acceptance goals remain open: validate rules against real running production components, and prove that no unauthorized action can bypass Guardian with zero side effects.

## Current priority queue

1. Complete same-user connection-flood, endpoint-squatting and service-availability tests.
2. Prove real Session 0 Guardian service to interactive-session Executor named-pipe communication on the owner's Windows 11 laptop.
3. Finalize production service identity, SCM/service-object DACLs and separately scoped owner-authorized maintenance.
4. Decide and implement protected production identity/key provisioning and rotation.
5. Implement authenticated cross-process FREEZE/RESUME and complete disconnect/restart recovery.
6. Complete authenticated persistence, anti-rollback, process creator-death/descendant accounting and independent operation-specific terminal evidence.
7. Complete integrated independent red-team review and owner-laptop acceptance before enabling any protected operation.

See `docs/GUARDIAN_COMPLETION_WORKLIST.md` for the detailed checklist and `NEXT_ACTIONS.md` for the engineering queue.


## 2026-12-12 — Claude architecture review reconciliation

- Created `docs/CLAUDE_ARCHITECTURE_REVIEW_RECONCILIATION_2026-12-12.md` on branch `chatgpt/claude-architecture-reconciliation`.
- Reconciled Claude's older stated code baseline (`c25fa6b`) against the later implementation snapshot tracked by current project docs (`56f740a33cd53d1496be6da111f703479e1cc49e35a6f48e4eae0e5ababb9ca2`).
- K4 is a stale-branch-document issue, not an unresolved owner decision: current `chatgpt-work` `DECISIONS.md` §§9–11 and `OWNER_REVIEW.md` §§F1–F2/F7 are controlling. Claude branch §10 predates the approved F2 Guardian service model and current F7 prototype delegation.
- K1 is credible and production-blocking, but the exact current AppContainer launcher/caller still needs locating and review. No claim that the target-session pipe changes solve desktop process launching.
- K2 remains an unproven cross-session process/token access dependency. Current `guardian/windows_identity.py` opens the server process with query-limited rights and opens its token; production restricted-service ACL compatibility is not demonstrated.
- K3 remains open: current target-session namespace binding and same-session hosted probes do not prove an actual Session 0 service to interactive-session pipe connection.
- P5 `WTSSendMessage` is an experiment candidate only, not an approved human-authentication mechanism. F5 remains open. F6 safe interim constraints remain in force.
- No application code, owner decision, service configuration, system security setting or operation registry was changed. No tests were run in this remote reconciliation. No service was installed or elevated; no local experiment was run; no protected action was enabled.
- Operational verdict remains **NOT PRODUCTION-READY**.


### Live branch baseline correction
- GitHub compare confirms live `chatgpt-work` HEAD is `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`, exactly Claude's stated [CODE] baseline `c25fa6b`.
- Previously tracked `56f740a...` snapshot references are stale relative to the live branch ref and should not be represented as newer current code without reconciliation.
- Claude's K1–K3 review must be assessed against the current branch. The exact K1 launcher definition still needs independent source-location review.


### K1 source-level confirmation
- Inspected `guardian/windows_job.py`: `WindowsJobSupervisor.launch_appcontainer()` uses `CreateProcessW` and requires the child TokenUser SID to equal the current process TokenUser SID. `appcontainer_peer_expectation()` derives the expected user SID from the current process and verifies the child against it.
- Therefore this standalone launch adapter cannot be reused unchanged by the Session 0 Guardian service to create the logged-on user's interactive desktop Executor. It creates under the caller's security context; AppContainer SID assignment does not switch the process to the interactive user's logon/session/desktop.
- The adapter is not wired into GuardianController, so this is a confirmed blocker for the proposed reuse, not a claim that production service launch is already implemented.
