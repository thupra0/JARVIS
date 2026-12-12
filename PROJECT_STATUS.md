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


## 2026-12-12 — Windows 11 acceptance preparation

- Added `docs/WINDOWS11_ACCEPTANCE_TEST_PLAN.md` covering current AppContainer prototype checks, Job Object stage gates, Session 0 K1–K3 blockers, synthetic persistence tests and human-presence UI candidate evaluation.
- Added `tools/windows_identity_harness/windows_environment_report.py`, a read-only inventory of Windows product/edition/build/UBR, Python runtime/bitness and process session ID. It classifies Windows 11 by explicit ProductName and Windows Server separately; it does not infer from build number alone.
- Added pure classification tests in `tests/test_windows_environment_report.py` and a one-run hosted inventory job to `.github/workflows/guardian-policy-tests.yml`.
- The existing workflow's `windows-latest` runner is not assumed to be Windows 11. The new job emits the actual product/build and runner image for evidence classification.
- The owner laptop is unavailable, so **no Windows 11 local test was run**. No AppContainer profile was provisioned on the owner's laptop, no local process/Job Object experiment was run, no service was installed, and no elevation or system security change occurred.
- Local scratch-copy validation only: 5 pure product-classification cases passed and Python syntax compilation passed. This is not a Windows test and not a run of the repository's actual GitHub CI workflow.
- Production service K1–K3 testing remains blocked pending a separate, narrowly scoped owner-approved service experiment. Protected actions remain disabled; readiness remains NOT PRODUCTION-READY.


### Hosted Windows CI evidence — 2026-12-12
- GitHub Actions run [48982255282](https://github.com/thupra0/JARVIS/actions/runs/48982255282): **13/13 jobs passed** (one host inventory job plus 12 matrix jobs).
- Matrix: Python 3.11/3.12/3.13/3.14, three repetitions each. Full suite: 693 tests per job, 8,316 full-suite executions total. Guardian smoke: 129 tests per job. Windows Job Object adapter passed; failure-path tests ran 6 tests; AppContainer identity, process/thread DACL and integrated pipe probes passed.
- Inventory exact result: Windows Server 2025 Datacenter, build 10.0.26100, UBR 33828, 24H2, GitHub image `windows-2025-vs2026` version `20261207.335.1`, Python 3.13.17 x64, process session ID 2.
- Classification is **HOSTED-WINDOWS-CI**, emphatically not WIN11-LOCAL. The AppContainer and pipe tests ran in the hosted server environment; they do not validate the owner's Windows 11 build or actual Session 0 Guardian service.
- Windows 11 local acceptance remains NOT RUN because the laptop is unavailable. K1–K3 actual service/cross-session boundary remains blocked. Protected actions remain disabled.
