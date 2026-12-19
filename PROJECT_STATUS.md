# JARVIS Current Project Status

## 2026-12-20 — Duplex authenticated Guardian IPC integration checkpoint

**Implemented on `chatgpt-work`; no merge to `main`.** The owner-approved Windows named-pipe transport now has an integrated duplex control/action prototype. The code source commit exercised by CI is `ee1c7055cca1a2249622d8937a2dc4ab0831d79e0b2af0acf668a328aec267e0`; subsequent changes in this checkpoint are documentation-only.

### Completed

- Added `guardian/windows_ipc_control.py`, implementing Guardian FREEZE, two-phase RESUME and DISENGAGE coordinator ports over the authenticated multiplexer, with runtime/epoch correlation, idempotent state synchronization and peer-readiness tracking.
- Integrated `guardian/windows_ipc_service.py` with the duplex multiplexer. The normal service constructor requires the exact same coordinator instance wired to all three Guardian controller ports; missing or miswired adapters are rejected. Each new Executor session resets readiness, forces a RUNNING Guardian to FROZEN or synchronizes its FROZEN/terminal state, and denies action messages until the current peer acknowledges RESUME. A service stop event interrupts the long-lived session.
- Integrated `executor/windows_client.py` with one receive pump and serialized writes. Action lifecycle phases share a logical request ID across distinct message types while duplicate same-phase requests are rejected.
- Integrated `executor/guardian_runtime.py` with a default-closed local gate, exact runtime/epoch validation for grants, request-ID content binding, FREEZE admission closure, exact-prior-epoch RESUME and terminal DISENGAGED handling. New/queued work is rejected after FREEZE; already-entered handlers are not forcibly cancelled and remain subject to Guardian in-flight reconciliation.
- Hardened `ipc/multiplexer.py` with response-type correlation, inbound request allowlisting, serialized writes, four bounded workers, bounded pending/dispatch queues, request/message budgets, receive deadlines and fail-closed disconnect/timeout behaviour.
- Added/updated tests in `tests/test_ipc_multiplexer.py`, `tests/test_guardian_windows_ipc_control.py`, `tests/test_guardian_windows_ipc_service.py`, `tests/test_executor_windows_client.py`, `tests/test_executor_guardian_runtime.py` and `tests/test_guardian_executor_end_to_end.py`.
- Updated `.github/workflows/guardian-policy-tests.yml` to run focused multiplexer, control-adapter, service-host, Executor-client, Executor-runtime and end-to-end tests before the full suite.

### Verified hosted evidence

- GitHub Actions run **1082** on source commit `ee1c7055cca1a2249622d8937a2dc4ab0831d79e0b2af0acf668a328aec267e0`: **12/12 Windows/Python matrix jobs passed** (Python 3.11–3.14). Each job passed the **733-test full suite** and **129-test Guardian smoke suite**.
- Focused tests passed in each matrix job: multiplexer **15**, coordinator adapter **6**, service host **13**, Executor client **17**, Executor runtime **15**, Guardian↔Executor end-to-end **46**.
- Full-history secret scan run **134** on the same source commit scanned **2,120 commits** (about **3.81 MB**) and reported **no leaks**.
- The end-to-end tests use fake/in-memory channel callbacks. They verify the protocol composition and state gates, not actual OS named-pipe communication between separately running processes.

### Remaining production gates

- Real SCM-installed Guardian service, service-object/process DACLs, installer/maintenance/recovery/uninstall and Session 0 ↔ interactive Executor acceptance on the owner's Windows 11 laptop.
- Logon-SID endpoint scoping, endpoint ownership/squatting resistance, sustained/concurrent same-user flood and starvation testing, emergency responsiveness under load.
- Production identity/key provisioning, protected custody, rotation/revocation, authenticated state/audit integrity, anti-rollback, backup/restore and crash recovery.
- Independent integrated security review and owner Windows 11 acceptance. No production service installation, elevation, protected-action activation or merge to `main` was performed. Default operation registries remain empty.

### Exact implementation/test files modified

- `ipc/multiplexer.py`; `guardian/windows_ipc_control.py` (new); `guardian/windows_ipc_service.py`; `guardian/action_gateway.py`; `guardian/controller.py`; `executor/windows_client.py`; `executor/guardian_runtime.py`.
- `tests/test_ipc_multiplexer.py`; `tests/test_guardian_windows_ipc_control.py` (new); `tests/test_guardian_windows_ipc_service.py`; `tests/test_executor_windows_client.py`; `tests/test_executor_guardian_runtime.py`; `tests/test_guardian_executor_end_to_end.py`.
- `.github/workflows/guardian-policy-tests.yml`; `ARCHITECTURE.md`; `docs/GUARDIAN_COMPLETION_WORKLIST.md`; `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`; `docs/REQUIREMENTS_TRACEABILITY.md`; `DECISIONS.md`; `PROJECT_STATUS.md`; `NEXT_ACTIONS.md`.
## 2026-12-19 — Authenticated Guardian IPC transport and control-contract checkpoint (historical; superseded by 2026-12-20)

- Reviewed the current named-pipe/HMAC prototype, Guardian action gateway, Executor client, service-host adapter, protocol framing, IPC tests, owner decisions and IPC threat model on `chatgpt-work`.
- Confirmed the existing implementation authenticates both OS endpoints for the exercised Executor action channel, pins the expected process instance/session, uses fresh per-connection HMAC framing and requires Guardian ACTION_STARTED before the synthetic handler runs.
- Compared Windows named pipes, Windows AF_UNIX and Windows RPC against Microsoft platform documentation. Added `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md` comparing named pipes, AF_UNIX and RPC and recording the selected transport, constraints, control-message semantics and acceptance matrix.
- The owner explicitly approved Windows named pipes as JARVIS's selected IPC transport on 2026-12-19. Recorded in `OWNER_REVIEW.md` §F3 and `DECISIONS.md` §12. This approves transport selection only, not production deployment.
- Added `guardian/ipc_control.py`, a transport-neutral strict envelope contract for FREEZE, RESUME and SHUTDOWN requests and correlated acknowledgements. Added `tests/test_guardian_ipc_control.py` with 12 focused cases and wired that test module into `.github/workflows/guardian-policy-tests.yml`.
- A local isolated test harness using a mirrored copy of the contract logic passed 12/12 focused cases. This was not a run of the repository's exact test suite. No hosted workflow run was returned for the code commits; do not claim hosted CI passed.
- Added `ipc/multiplexer.py` and `tests/test_ipc_multiplexer.py`: a hardened authenticated receive pump with serialized writes, explicit inbound message allowlisting, four bounded dispatch workers, a bounded inbound queue, request correlation, same-ID opposite-direction support, and connection retirement after a bounded request count, and terminal handling of pipe receive deadlines, a total inbound-message budget, and explicit sets of permitted response types for success/denial responses. Thirteen focused tests are present and wired into CI. Four peer-request workers prevent a slow handler from blocking the sole receive pump; handler ordering is not guaranteed and must be enforced by the stateful protocol adapter. An isolated local mirror of the revised module passed 10/10 tests; this is not yet an execution of the exact repository checkout. Hosted CI must be checked at the updated branch head.
- The hardened generic multiplexer and control contract are not yet wired to the controller coordinator ports, Guardian service loop or Executor client. The existing service/client still use the previous synchronous request/response implementation. Emergency-state gate integration, duplicate-delivery persistence and peer restart semantics remain open.
- No production service configuration, production key provisioning or protected-action registry was changed. No local Windows service, Session 0 or machine-level test was performed.
- Remaining hard gates: logon-SID DACL and availability tests; authenticated cross-process FREEZE/RESUME/DISENGAGE; protected identity/key provisioning; installed restricted SCM service; real Session 0 ↔ interactive-session validation; independent integrated review and owner-laptop acceptance.
- **Verdict: production authenticated Guardian IPC is NOT COMPLETE.** The existing authenticated Executor action-channel prototype and new transport-neutral control contract are engineering foundations, not a production boundary.

---

## 2026-12-19 — Governance and release-control checkpoint

- Current work branch: `chatgpt-work`. This checkpoint updates governance documentation and CI configuration only; no Guardian production implementation, service installation, elevation, protected action enablement, merge, rebase or history rewrite was performed.
- Re-read `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, and the current requirements traceability map. `PROJECT_RULES.md` and `ARCHITECTURE.md` §11 now explicitly record the owner-approved same-user standard-user malware threat model and its stated exclusions, matching `DECISIONS.md` §9 and `OWNER_REVIEW.md` §F1.
- Added `.github/workflows/secret-scan.yml`: free Gitleaks CLI v8.30.1 full-history scan, immutable checkout pin, full-depth/all-refs checkout, checksum verification, read-only repository permission and no secret-bearing report artifacts. Latest run [50517255474](https://github.com/thupra0/JARVIS/actions/runs/50517255474) passed: **2,012 commits scanned, no leaks found**. The first wrapper-based attempt scanned only one commit and was superseded.
- Updated `.github/workflows/guardian-policy-tests.yml` so pull requests do not use path filters; this avoids missing required-check results for documentation-only PRs. Push runs remain path-filtered.
- Updated `docs/REQUIREMENTS_TRACEABILITY.md` with GOV-01 through GOV-12 and explicit current evidence/status.
- GitHub metadata check: `main` and `chatgpt-work` report `protected: false`; repository rulesets list is empty. The branch-protection read endpoint returned HTTP 403 to the connected integration, so no protection settings were changed.
- Remaining owner gates: configure and verify `main` branch protection/rulesets; decide the reviewer/approval policy (no independent reviewer is appointed); manually review sensitive/private data and logs not detectable by secret-pattern scanning; create and restore-test release configuration backup/rollback before deployment.
- The repo is on a personal account and public; Gitleaks Action documents that personal-account use does not require a paid license. No billing or purchase was activated.
- **Guardian remains NOT PRODUCTION-READY.** Governance improvements do not clear the production security blockers in the Guardian production-gap review.

---

## 2026-12-19 — Guardian master recovery verifier coverage and red-team checkpoint

- Latest cleaned source/test commit: `652ec39618d07cfe81e2d5e0e19c4af2ee6bc9b48b09816b76e692506f9f8855`; documentation follow-ups are recorded on `chatgpt-work`.
- Verified the pre-existing `tests/test_recovery_password.py` (12 tests) and `tests/test_disengaged_recovery.py` (12 tests) cover the scrypt verifier and controller recovery paths. A temporary duplicate test module was removed; no new test file is retained.
- Hosted Windows Actions run [50515330254](https://github.com/thupra0/JARVIS/actions/runs/50515330254) completed **12/12 jobs successfully** on the cleaned tree, Python 3.11–3.14, three repetitions each, **688 full-suite tests per job**. Focused security tests, compileall, Windows Job Object harnesses, AppContainer identity/process-object probes, native named-pipe peer probe and AppContainer launch probe passed.
- Static review and the remaining production blockers are documented in [Guardian production-gap review](docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md).
- Production blockers remain: no installed SCM Guardian service or accepted service DACL; no proven Session 0-to-interactive production IPC; no authenticated cross-process FREEZE/RESUME; no production identity/key provisioning or protected credential store/durable attempt guard; no authenticated anti-rollback state store; no complete crash recovery; no integrated supervisor/complete descendant accounting; no independent proof of in-flight side-effect termination; and no complete same-user zero-side-effect acceptance proof.
- Owner-approved distinct AppContainer identities remain an offline prototype direction only. Same-user malware remains in scope. No independent reviewer has been appointed.
- No local Windows 11 acceptance, service installation, administrator elevation, real desktop/browser/ERP action, branch protection change, history rewrite, or merge to `main` was performed. Default Guardian/Executor operation registries remain empty.
- **Operational verdict: NOT PRODUCTION-READY.** Both primary acceptance goals remain open: validate rules against real running production components and prove unauthorized actions cannot bypass Guardian with zero side effects.

---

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
