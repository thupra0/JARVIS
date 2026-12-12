# JARVIS Current Project Status

## 2026-12-12 — Guardian IPC lifecycle/session-path hardening (feature branch; CI pending)

- Base: `chatgpt-work` at `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`; implementation is being prepared on `codex/guardian-hardening-2026-12-12`.
- The previously documented `56f740a...` hosted run is not the live branch tip; GitHub reports no `push` run for current head `c25fa6b...`. Treat run 48964900906 as historical evidence only, not as current-head verification.
- Static review found that the AppContainer pipe resolver did not replace a session prefix returned by Windows with the target Executor session. This matters when the service resolves in Session 0 and the Executor is interactive. The resolver now calls the existing session-binding helper; the regression supplies a Session 0-qualified namespace path and requests session 1.
- Static review also found that `GuardianExecutorChannel.close()` could close its shared native pipe handle while full-duplex overlapped read/write calls still owned operation state. Close now stops new I/O, waits for active operations to return, then closes the handle. A deterministic mocked simultaneous read/write teardown regression was added.
- Added and ran `tools/Scan-JARVIS-Secrets.ps1 -ScanReachableHistory`: six common credential formats produced no matches in tracked text files or reachable Git history. PowerShell 5.1/7 checks passed, including a synthetic positive fixture that printed only its file/line, suppressed the value and returned exit code 1. This limited regex sweep is not a complete secret/privacy audit. No Python dependency manifest or third-party runtime package was found; workflow actions are pinned to commit SHAs.
- Reviewed the detailed gated Windows 11 acceptance plan in open draft PR [#8](https://github.com/thupra0/JARVIS/pull/8); this branch avoids duplicating it. No local test, service installation or elevation was performed.
- Hosted tests have **not yet run for these edits**. The checkout has no accessible Python interpreter. A draft PR targeting `chatgpt-work` is planned to run the repository's hosted Windows matrix; exact results will be recorded only after they appear.
- The independent Windows Session 0-to-interactive-service acceptance remains open. No service installation, elevation, machine security changes, protected operations or real desktop actions were performed.
- This patch does not close flood/rate-limit, mutual server authentication, production key provisioning, crash recovery, authenticated persistence/anti-rollback, process creator-death/descendant accounting, independent shutdown evidence, reviewer or local Windows 11 gates. Operational status remains **NOT PRODUCTION-READY**.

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
