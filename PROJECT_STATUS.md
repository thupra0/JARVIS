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


## 2026-12-12 — Repository hygiene and full project survey

A remote GitHub survey inspected all 10 pre-existing branch refs and the current `chatgpt-work` source tree. The documentation-only survey branch was then created as the 11th ref and separately checked for duplicate blob paths. No same-content/different-path duplicate files or obvious random scratch files were found in the active tracked tree. The three closed Executor CI experiment branches contain a temporary `executor/CI_VALIDATION_TRIGGER.md` marker and are archive/prune candidates; two old minimal contributor refs and two older divergent review refs were preserved. No branch was deleted, force-pushed or merged. All eleven refs report unprotected.

The survey report is `docs/REPOSITORY_HYGIENE_AND_PROJECT_SURVEY_2026-12-12.md`. Estimated completion against the complete polished-product definition: Guardian 55%, Core 5%, Executor 25%, whole JARVIS 18%. These are engineering estimates, not test-coverage percentages. Guardian remains not production-ready; Core is only a task-graph validator; Executor remains a reference engine without real production action adapters. The report records the branch inventory, duplicate scan, evidence boundaries, remaining blockers and recommended sequence.
