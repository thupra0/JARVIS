## 2026-12-12 — Current Guardian enforcement prototype snapshot

- Latest code commit at the time of this record: `0df04f87ddc7385dc3a5769de27e1f5b6b65f696c91a03c3f30c635dcfb01c9a` on `chatgpt-work`.
- Hosted Windows run [48952171382](https://github.com/thupra0/JARVIS/actions/runs/48952171382) passed 12/12 jobs across Python 3.11–3.14, three repetitions each; full suite: 596 tests per job.
- Added an AppContainer worker launch path with explicit least-privilege process/thread DACLs, creation-time Job Object membership, suspended creation, token verification, and resume only after verification. The package SID is not granted termination, thread creation, VM access, handle duplication or DACL/owner modification rights.
- Attack harness now checks standard-user opens and same-package AppContainer token opens for sensitive process/thread rights. The same-package probe launches a peer worker, duplicates its actual token, impersonates it for object-manager access checks, and requires ACCESS_DENIED. This does not test every process-injection route or inherited/duplicated handle theft.
- Added protected LOCAL named-pipe transport, fixed HELLO, mutual Windows service/AppContainer identity checks, exact client PID + process-creation-time binding, fresh per-connection HMAC session keys, ordered sequences and replay/tamper rejection.
- Added Guardian-side action gateway: Guardian reconstructs the canonical action from its own allowlist, issues/consumes the one-use capability, crosses the Guardian STARTED boundary, and revokes unused grants on connection loss. Only READ_ONLY/IDEMPOTENT actions are admitted; the default allowlist is empty.
- Added bounded IPC service host that verifies its own restricted Guardian service identity and derives the exact Executor process expectation from the supervisor's retained handle.
- Still not production: the service is not installed/launched through SCM; no approved maintenance installer or service-control DACL exists; no actual Core/Executor runtime is connected; the current gateway runs its initial read-only handlers within Guardian rather than dispatching side effects to Executor; key custody/rotation, cross-process FREEZE/RESUME, operation completion proof, crash/creator-death reconciliation and local Windows 11 verification remain open.
- Neither primary Guardian checkbox is complete. A green hosted matrix proves only the tested code paths; it does not establish complete mediation for every possible side effect or prove zero side effects from every unauthorized path.
- Operational verdict remains **NOT READY** for desktop automation or ERP access.

---

## 2026-12-12 — Explicit AppContainer process/thread DACL probe passed hosted CI

- Hosted Windows Actions run [48946467523](https://github.com/thupra0/JARVIS/actions/runs/48946467523) passed 12/12 jobs across Python 3.11–3.14, three repetitions each.
- The new probe disables `SeDebugPrivilege`, creates suspended Core/Executor AppContainer children with explicit process/thread DACLs, assigns them to a kill-on-job-close Job Object, closes full-access creation handles, and verifies that a same-user standard-token process is denied every individually tested sensitive process and primary-thread right.
- This validates a narrow DACL prototype only. It does not validate handle theft from the real Guardian service, cross-role malicious code, IPC, Guardian capability enforcement or production side effects. The main Guardian bypass-proof task remains NOT COMPLETE.
- Next: rerun the probe locally on Windows 11; integrate the DACL policy into a Guardian-owned launcher with a narrowly scoped Guardian service-SID ACE; test handle inheritance/duplication and launch races; then build authenticated Guardian IPC and prove forged/expired/replayed requests produce zero side effects.

## 2026-12-12 — Same-user AppContainer access failure and DACL mitigation

- Hosted Windows run [48946114227](https://github.com/thupra0/JARVIS/actions/runs/48946114227) exposed a real failure: a same-user standard-token process could reopen an AppContainer child with sensitive process rights. Follow-up run [48946176548](https://github.com/thupra0/JARVIS/actions/runs/48946176548) reproduced access to `PROCESS_CREATE_THREAD`.
- AppContainer identity alone does not protect the process object when its default DACL is inherited from the creator's standard-user token.
- The access probe now experiments with explicit process/thread DACLs, package-SID and SYSTEM access, and an OWNER RIGHTS ACE limiting the creator's owner rights. It closes the creation handles before testing each sensitive process/thread right.
- This mitigation has not yet passed hosted CI or local Windows 11 testing. It is not wired into the production Guardian process launcher, does not include the Guardian service SID in the DACL, and does not test handle theft from the real Guardian service. The bypass-proof checkbox remains OPEN.

## 2026-12-12 — Same-user process-object attack probe added

- Added a Windows-only negative test that launches suspended Core/Executor AppContainer children and attempts a fresh `OpenProcess` from the separate standard-user harness process using sensitive process rights. The test requires explicit `ERROR_ACCESS_DENIED`; other errors are inconclusive and fail.
- Added the probe to the hosted Windows CI matrix. This tests process-object DACL enforcement against a same-user standard-token process; it is not full same-user malware resistance and does not cover cross-role attacker code, inherited/duplicated handles, Guardian IPC or production launch.
- The broader Guardian bypass-proof checkbox remains OPEN until this probe passes on the owner's Windows 11 machine and a real authenticated Guardian-to-Executor IPC/authorization boundary exists with adversarial zero-side-effect tests.

## 2026-12-12 — AppContainer prototype CI evidence

- Added `tools/windows_identity_harness/**` to the workflow push/PR path filters so changes to the AppContainer probe reliably trigger the Windows matrix.
- Hosted Windows Actions run [48945724410](https://github.com/thupra0/JARVIS/actions/runs/48945724410) passed all 12/12 jobs: Python 3.11, 3.12, 3.13 and 3.14, each repeated three times. Each job ran the disposable AppContainer identity probe.
- Probe evidence is deliberately narrow: distinct AppContainer package SIDs and Low integrity (RID 0x1000) were observed for harmless Core/Executor probe children. It does not prove cross-role process/handle denial, same-user malware resistance, Guardian service isolation, production IPC, key provisioning or desktop automation compatibility.
- Production readiness remains NOT READY. Local Windows 11 adversarial testing and the remaining trust-boundary work are still required.

## 2026-12-12 — Core/Executor identity prototype selected

- The owner delegated the engineering choice; selected distinct AppContainer identities for Core and Executor as the safest first prototype, retaining Guardian's separately approved restricted Windows service identity. Recorded the bounded approval in OWNER_REVIEW.md §F7 and docs/IPC_ROLE_IDENTITY_OPTIONS.md.
- This is prototype authorization only. It does not approve production deployment, service installation, elevation, three-service topology, a broad broker, real desktop automation or ERP access.
- Existing appcontainer_probe.py is a harmless identity probe: it checks that two launched children have distinct AppContainer SIDs and Low integrity. It does not prove cross-role process/handle denial, same-user malware resistance, Guardian service isolation, authenticated IPC or desktop automation compatibility.
- Next validation gate: add OS-level negative tests for cross-role process/handle access and verify process DACL/handle inheritance/launch races on Windows 11. Then implement mutually authenticated Guardian IPC and exact one-use authorization consumption. Keep all production operation registries empty and protected actions disabled until the evidence passes.
- Current readiness remains NOT READY for real desktop automation or ERP access.

# JARVIS — Current Project Status

## Current Executor update — 2026-12-12

- Added `executor/adapters.py`, a static binding registry requiring exactly one explicit handler for every operation ID/schema version in its immutable `OperationRegistry`. Missing, duplicate, unregistered and schema-mismatched bindings fail closed. Handler maps are copied out and bound to the exact registry instance.
- Added `OperationRegistry.get_spec()` as a read-only exact-ID lookup. Added focused adapter-registry tests for default-deny, binding integrity, schema mismatch, hostile input types and dispatcher wiring.
- Authenticated session framing is version 2 and MAC-binds intended recipient identity in addition to sender, session, sequence and payload. v1 and v2 are wire-incompatible. A fresh per-connection key/session still requires a separate trusted bootstrap.
- Output capture now uses one bounded bytearray to avoid per-fragment Python-object overhead. Authenticated-frame decoding rejects frames exceeding its calculated maximum size before deeper parsing.
- Commit `d2e7e7d005280598bb2a02cc72df7f79e51e342a233ff65d474401b12cc3c744` passed all 12 hosted Windows CI jobs across Python 3.11-3.14, each repeated three times. This verifies the recipient-binding and buffer/frame-size changes, not the newer adapter-registry commit below.
- Adapter-registry commit `7fa33c1e2453071e102b510a765224fd810b4c3e6ec42d6890511ba102aaee3b` passed all 12 hosted Windows jobs across Python 3.11-3.14, with three repetitions per version: [run 48940577203](https://github.com/thupra0/JARVIS/actions/runs/48940577203).
- The adapter registry is static wiring validation, not a sandbox or OS trust boundary. The dispatcher remains in-process and cooperative. Default operation and adapter registries remain empty.
- Operational verdict remains **NOT READY** for real desktop automation or ERP access. Production worker isolation, real IPC, Windows peer identity, key custody, hard cancellation/supervision, durable receipts/recovery, OS-backed target validation, owner-approved operation specs and local Windows 11 adversarial tests remain open.

Last updated: 2026-12-12
Maintained on: chatgpt-work

## Owner-approved Guardian deployment decision — 2026-12-12

- The owner approved Guardian running as `NT SERVICE\\JARVISGuardian` with a restricted service SID; one-time administrator approval is permitted for initial installation/configuration, while normal runtime remains non-elevated/restricted.
- A crash or machine restart must return Guardian in `FROZEN`; automation remains disabled until explicit owner authorization.
- Updates and uninstall require owner-authorized maintenance through a separate, narrowly scoped elevated process with an audit trail; uninstall needs explicit owner approval.
- This approval is Guardian-only. Core/Executor identity, three-service topology, AppContainer use, broker topology and full production implementation remain open. No JARVIS service is installed or validated. Same-user attacker acceptance tests remain outstanding; status remains NOT READY.
- The Windows identity module provides named-pipe peer-token inspection primitives only; these are not yet wired into a production Guardian/Core/Executor transport or key-bootstrap flow. The named-pipe SDDL builder now requires an NT SERVICE SID for the Guardian server and an AppContainer SID for the client role; this validates SID classes, not trusted provisioning or a specific Core/Executor identity.
- Code-level scope guard: the Windows service-SID configuration helper accepts only `JARVISGuardian`; `JARVISCore` and `JARVISExecutor` are rejected. The service-control DACL mutation helper is deliberately disabled with `MAINTENANCE_PRINCIPAL_NOT_CONFIGURED` until a narrow maintenance-process identity and rights are selected.
- Before setting Guardian's restricted service SID, the helper now requires `SERVICE_WIN32_OWN_PROCESS` and start account `NT SERVICE\JARVISGuardian`; shared-process, interactive and other-account configurations fail closed.
- Fixed a service-handle access-mask defect: Guardian SID configuration now requests `SERVICE_QUERY_STATUS` as well as query-config/change-config rights before querying service state. A non-Windows regression test asserts the exact requested mask without touching the host SCM.

## Executor update — 2026-12-10 (historical)

- Core task-graph validation, Executor operation metadata, bounded output capture, and a cooperative in-process reference dispatcher are implemented on `chatgpt-work`.
- `executor/canonical.py` creates a deterministic, versioned, typed action digest bound to request ID, Guardian runtime ID, state epoch, operation/schema, timeout/output budget, risk/retry metadata and sorted typed parameters. `guardian/action_canonical.py` independently reconstructs the same format without importing Executor code; cross-component tests verify byte-for-byte/digest equality. The in-process capability ledger now independently recomputes and checks the digest on both issue and consume; authenticated IPC, owner-approved operation specs and a real human-approval adapter remain open.
- `guardian/action_policy.py` adds an independent Guardian-owned, empty-by-default operation allowlist. It validates schema/risk/retry/approval metadata, parameter types and bounds, current state/runtime/epoch, and an explicit Executor-principal allowlist; mutating operations require a Guardian approval verifier callback. No production allowlist or human-approval adapter is configured.
- Registry hardening includes aggregate UTF-8 parameter-byte limits, a 64-parameter schema cap, strict UTF-8 checks, rejection of Unicode format/bidi controls, and exact-type checks for proposal/spec/rule inputs.
- `executor/dispatcher.py` revalidates proposals, requires a fail-closed authorizer callback, validates cancellation before authorization, includes authorization latency in its cooperative deadline, serializes trusted handlers, bounds queue wait, and returns structured outcomes.
- `executor/protocol.py` adds a transport-neutral, bounded frame codec: strict UTF-8 JSON, duplicate-key rejection, exact envelope schema, bounded depth/items/strings/integers, no floats, and exact header/length checks. It opens no pipe/socket and authenticates no peer.
- `executor/admission.py` adds a thread-safe token bucket charged before validation/authorization (default 5 requests/second, burst 10), with fail-closed clock handling. It is scoped to one dispatcher instance, not process-wide.
- `executor/receipts.py` adds an immutable metadata-only execution receipt and generic status envelope. It includes action correlation, status, monotonic timestamps, output length/hash and safe reason codes, never raw output. It is unsigned, unauthenticated and not authoritative audit evidence.
- Added a synthetic end-to-end Guardian→Executor reference-flow test covering digest issue/consume, Guardian reservation/start, dispatcher execution, verified completion, freeze denial and expired-capability denial. No external side effect is performed.
- Added static AST boundary tests that prevent current Executor modules from importing process/network/dynamic-code primitives or exposing a generic shell/script operation. This is a regression tripwire, not a sandbox.
- Added `docs/EXECUTOR_RED_TEAM_2026-12-10.md`, mapping current controls and open attack paths to OWASP Agentic Top 10 2026, OWASP Excessive Agency, NIST agent identity guidance, Australian Cyber Security Centre testing-environment guidance, and MITRE ATLAS.
- The in-process dispatcher remains a trusted-handler test seam. Its callback is not authenticated Guardian approval; synchronous callbacks and handlers cannot be forcibly preempted. The default registry remains empty and no real operation adapter is registered.
- Final Executor/Guardian red-team run [48559492069](https://github.com/thupra0/JARVIS/actions/runs/48559492069) passed all nine hosted Windows jobs: 339 tests per job, 3,051 successful executions total. Python 3.11, 3.12 and 3.13 were each repeated three times. This includes bounded protocol parsing, deterministic randomized round trips, independent Guardian digest recomputation, and flood/admission tests.
- Hosted CI is not local laptop or production integration evidence. Authenticated IPC, OS role separation, hard process cancellation/containment, Windows path/handle canonicalization, Guardian digest recomputation, and real adapter verification remain open.
- Operational verdict remains **NOT READY** for real desktop automation or ERP access.


Last updated: 2026-12-10
Maintained on: chatgpt-work

## Purpose
JARVIS is a broad personal AI assistant project. Browser/ERP document workflows are one possible capability, not the product's entire purpose.

## Collaboration rules
- ChatGPT development changes go on chatgpt-work.
- Fetch the latest branch head before every write.
- main remains untouched unless the owner explicitly approves a merge.
- Claude/Gemini work only on explicitly assigned branches or read-only review tasks.
- Record major changes, approvals, reviews, tests and blockers in this continuity set.
- Never present a design as implemented, a plan as executed, or owner-reported evidence as independently verified.

## Current snapshot
- Branch baseline inspected for the 2026-12-08 remediation: `2cf2ff4c36a4c9fed1371117e38dd772623076aa4015511908142996aabd8c49`. Use the live GitHub branch ref for the current tip; avoid duplicating a commit hash here because this file itself changes the tip.
- Reviewed source baseline before audit: 275b28af4d330a25023ffd3914e3a330ae128f197914aec3b11f19b1a7f9fa9e.
- Preliminary ChatGPT-coordinated security review and its second-pass reconciliation: `docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md`.
- This is not an independent external audit or runtime penetration test. It makes no claim of a successful exploit; runtime Windows and process-containment behaviour remain unverified.

## Workstream status

### Guardian state model and controller core
- Pure transition policy remains in `guardian/state.py` and `guardian/transitions.py`.
- An in-process serialized GuardianController now exists in `guardian/controller.py`, with typed interfaces in `guardian/contracts.py`.
- Implemented logic: monotonic state epochs; fail-closed restart handling; immediate/idempotent FREEZE; verifier-gated resume and DISENGAGE; bounded metadata-only request intake; queue cancellation; strict typed shutdown evidence checks and final revalidation.
- `guardian/unavailable.py` provides a disabled-by-default assembly. Missing persistence/authentication/process adapters leave it FROZEN and unable to accept actions.
- Hosted run 48123111382 passed 59 tests per Python 3.11, 3.12 and 3.13 (177 executions) on Windows Server 2025, including the disabled-default assembly. This is not a local Windows 11 or production integration result.
- No production repository, authentication UI, IPC transport/role identity, one-use Executor capability, action dispatcher, Windows process launcher/Job Object supervisor or real shutdown evidence provider exists.
- JARVIS remains not ready for operational desktop automation. The Guardian controller core is implemented and tested, but only against fake adapters.

### Windows process supervision
- Research: docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md.
- Design draft: docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md.
- Staged harness plan: claude-work branch, docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md.
- Owner approved planning defaults only: spikes/windows_job_object/, runtime results outside Git under %LOCALAPPDATA%\JarvisJobHarness\<run-id>\, base Python default, Windows 11 initial target.
- The harness implementation exists under `tools/windows_job_harness/`. The owner previously reported local Windows 11 passes for `python -m tools.windows_job_harness.test_supervisor_adapter` and `python -m tools.windows_job_harness.test_supervisor_failure_paths`; those runs predate the latest branch snapshot and must be repeated after pulling current code. Creator-death windows, complete descendant accounting, OS role identity and production shutdown evidence remain blockers.

### Browser and school ERP
- Design contract: docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md.
- Design-only. No browser adapter, ERP login, credential handling, real school-data processing or live pilot is implemented or authorized.
- Synthetic/offline-only boundary remains in force.

### Gemini red-team handoff
- The original all-in-one Gemini package was only partially inspected (Gemini reported reading 4 of 13 source files); that result is not a complete review.
- The split three-batch builder exists at `tools/Create-JARVIS-Gemini-Review-Batches.ps1`; its pinned snapshots are documented in `docs/GEMINI_REVIEW_BATCHES.md`.
- Hosted Windows PowerShell 5.1 run 48043681363 created and verified all three archives (9/7/6 source files), and the 17-test Guardian policy suite passed on Python 3.11, 3.12 and 3.13.
- The hosted run's archives are temporary CI outputs, not local Desktop files. The owner may run the script locally to create upload-ready archives.

### Public repository audit
- Repository visibility was confirmed public.
- Earlier selected-file scans found no credential-pattern matches in selected files, but did not cover every file, historical object or deleted blob.
- Existing commit metadata exposes the owner's personal email.
- Branch protection was reported disabled on all four branches at the time of the earlier audit; recheck before relying on that status.
- No history rewrite, branch protection change or visibility change was performed.

## Open gates
- Guardian confirmation, shutdown timeout/escalation, interrupted-startup, persistence and resume-authentication decisions.
- Explicit approval for every Windows harness execution stage and optional/race test.
- Browser technology selection, synthetic adapter approval and any real ERP pilot approval.
- Any merge to main.

## Continuity index
- PROJECT_STATUS.md: current snapshot.
- SESSION_LOG.md: major chronological events.
- NEXT_ACTIONS.md: prioritized queue and gates.
- DECISIONS.md: authoritative owner decisions.
- TASK_BOARD.md: milestone tracking.

Update these records after every major project change, review result, approval, blocker or verification result.

## Supplemental audit update — Windows supervision documents
- Full static read completed for the 147-line Windows process-supervision spike and 785-line Claude Job Object harness plan on claude-work.
- Added supplemental finding JARVIS-AUD-008 to docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md: §11 of the harness plan contains two conflicting T07-5 test definitions (lines 572–573).
- The handle-ownership wording is consistent: retain the original process handle through verification; do not close it early.
- The plan correctly treats incomplete process/descendant evidence as INCONCLUSIVE and preserves owner gates.
- No edits were made to claude-work; no Windows experiment was run. The T07-5 correction must be made on the plan-owning branch only with the owner's existing branch-scope constraints respected.


## Repository quality baseline — 2026-12-08
- Added Windows GitHub Actions workflow `.github/workflows/guardian-policy-tests.yml` for Python 3.11, 3.12 and 3.13.
- Added `docs/REQUIREMENTS_TRACEABILITY.md` to map requirements to implementation and test evidence.
- README now documents the test command and explicitly states that the current Guardian module is a pure policy model, not production enforcement.
- The latest hosted CI run was pending/in progress when last checked; no green result claimed yet.
- GitHub reports all four branches unprotected. No settings changed; owner approval required before changing protection.
- Public commit metadata contains a personal author email. Future local commits should use the verified GitHub noreply address; no history rewrite performed.
- No third-party dependency manifest was added because the current suite uses Python standard library only.


## CI validation and current-tree scan — 2026-12-08
- GitHub Actions run 48040597030 succeeded on commit 9e57c34a9bbff08b6e4fbe9212c30336f2cb4dee1396b620062a985cd98b7b4d.
- Windows Server 2025: Python 3.11, 3.12 and 3.13 each passed all 17 Guardian transition-policy tests (51 executions total).
- Fixed two observed CI issues: fetch branch refs rather than the event SHA; add tests/__init__.py for unittest discovery.
- Actions are pinned to immutable commits for checkout v7.0.1 and setup-python v7.1.0.
- A bounded regex scan of 24 current tracked text files found no selected common key/token/credential patterns. This is not a complete secret or history scan.
- Current CI does not test the owner's Windows 11 machine, GuardianController, authentication, IPC, persistence, concurrency, process containment or ERP/browser integration.
- Synced the owner-approved current PROJECT_INSCRIPTION.md content from main into chatgpt-work. No main changes, merge, rebase or broad branch sync occurred.


## Guardian IPC design baseline — 2026-12-08
- Added `docs/GUARDIAN_IPC_THREAT_MODEL.md` as a transport-neutral design draft.
- It defines Guardian-only authorization, Core/Executor roles, exact-action one-use authorization, freshness/replay protection, state-epoch invalidation, emergency race ordering, Windows endpoint identity/ACL requirements, bounded parsing and adversarial test cases.
- Clarified `ARCHITECTURE.md`: Executor performs user-requested computer actions; Guardian's separate authority is limited to launching/supervising JARVIS components and registered workers through its controlled launch path.
- The in-process GuardianController and reference capability/in-flight lifecycle exist, but no IPC transport, OS-backed role identity, production token transport, action dispatcher or process launcher is implemented. Same-user process isolation limits remain explicit.


## Latest CI workflow configuration
- CI now runs only for changes under `guardian/`, `tests/`, or the workflow itself, for PRs to main with those paths, and by manual dispatch.
- This prevents documentation-only commits from starting/cancelling unnecessary test runs.
- The path-filter change is awaiting hosted validation; the prior three-version matrix succeeded (17 tests each on Python 3.11, 3.12 and 3.13).


## Contribution review guardrail
- Added `.github/pull_request_template.md` requiring exact source/branch scope, actual test evidence, security impact, residual risks, owner gates and rollback notes.
- This is a process aid only; it does not replace independent review or owner approval.


## Final CI workflow verification
- Path-filtered workflow run 48041670986 passed on workflow commit ec4acd62e9ca1e3a23c7892a5274a3a96cf698b4fdb19142736f27fa8ce59543.
- All three Windows Server 2025 jobs passed: Python 3.11, 3.12 and 3.13, with 17 tests each.
- Immutable action pins, branch-ref checkout and path filters verified together.
- Subsequent commits were documentation-only and excluded by the path filters; Guardian source/tests did not change.


## IPC threat-model refinement
- IPC draft now requires clients to authenticate the Guardian server as well as Guardian authenticating clients.
- One-use authorization must be consumed atomically before the protected side effect; duplicate requests cannot re-execute, and uncertain crash/disconnect outcomes remain unresolved rather than retried blindly.
- Added `OWNER_REVIEW.md` §F covering same-user threat scope, least-privilege Guardian model, transport identity, authorization capability semantics and human authentication UI.


## Branch integration status
At parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`, chatgpt-work was 172 commits ahead and 5 commits behind main. The branch is intentionally not synchronized automatically because main-only history includes earlier governance and inscription changes, while chatgpt-work contains newer project rules and the current audit/design work. The inscription content has been synchronized; the gitignore content is identical. No merge/rebase/force-push was performed.


## Gemini review handoff
- Added `tools/Create-JARVIS-Gemini-Review-Batches.ps1` to create three small archives from pinned public GitHub commits with SHA-256 manifests and inventory verification.
- Source pins: chatgpt-work `27e015b0624664badffa0177005280c54ad8d96e3b0e36898aae4c334fe6df19`; claude-work `482874f9c61972f0fc76303fa09b6f5419cdc8c0c7f3fe2576d9c51d35316e47`.
- Instructions: `docs/GEMINI_REVIEW_BATCHES.md`. The script creates a new timestamped Desktop folder and does not delete the original ZIP or modify the local repository.
- The script has not been run locally; hosted PowerShell syntax validation is pending in the current CI run. ZIP download/checksum/inventory behaviour remains unexecuted until the owner runs it on Windows.


## Gemini batch builder verification
- The PowerShell parser step passed in run 48043203542 (Windows Server 2025 / PowerShell 7).
- The three Python matrix jobs also passed 17 tests each.
- The script itself has not been executed on the owner's Windows PowerShell 5.1 environment. Local archive creation and ZIP inventory verification remain pending.

## Gemini handoff script verification
- GitHub Actions run 48043681363 executed the script using Windows PowerShell 5.1 on a hosted Windows Server 2025 runner.
- It downloaded the pinned source files, created three ZIPs, checked SHA-256 manifests and verified archive inventories (9, 7 and 6 source files).
- The same run passed 17 policy tests on Python 3.11, 3.12 and 3.13.
- The smoke-test ZIPs lived only in the ephemeral runner. The owner still runs the script locally to create Desktop copies for Gemini upload.


## Security-audit remediation snapshot — 2026-12-08

- Deterministic Guardian policy tests are separated from network-dependent review-batch tooling validation.
- Review-batch tooling encodes URL path segments, permits only explicitly allowlisted intentional empty files (the empty `tests/__init__.py` marker), rejects other empty downloads, and checks ZIP entry inventory, lengths and SHA-256 read-back against downloaded source bytes. Hosted run 48117016999 passed on Windows PowerShell 5.1 and verified all three archives (9/7/6 source files); follow-up run 48117410771 also passed after restricting downloads to TLS 1.2. This verifies archive fidelity, not an independently pinned upstream content digest.
- Added design documents for Executor path/process-input normalization and Core/Executor role-identity alternatives. Neither document is implementation evidence or an owner decision.
- FREEZE remains immediate at the authorization gate. Operation-specific cancellation/containment for already-started actions is explicitly open in OWNER_REVIEW.md §F6.
- Same-user attacker scope, role identity, authenticated persistence/recovery and human authentication/confirmation remain owner/design gates. The Guardian controller core and reference action lifecycle are implemented; real IPC, process supervisor and browser adapter are not.
- GitHub branch metadata reported all four inspected branches (main, chatgpt-work, claude-work, gemini-work) unprotected during this check. No repository settings were changed.
- No changes were made to main, claude-work or gemini-work; no merge, rebase, force-push or history rewrite was performed.


## Guardian controller core update — 2026-12-08

- Added `docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md` documenting implemented controller logic and the missing production adapters.
- Controller transitions route through the pure policy graph. Authorization results are obtained from injected Guardian-owned verifier interfaces; caller booleans are not accepted.
- The disabled assembly is the only built-in composition and cannot authorize action. No first-install state initialization is provided; absent state fails closed.
- Shutdown completion requires a typed current-epoch evidence record and a second in-flight action-registry check immediately before finalization.
- The queue only stores bounded metadata-only requests. There is no dequeue/dispatch interface and no action execution path.
- Hosted CI run 48123111382 passed the 59-test suite across Python 3.11/3.12/3.13 (177 test executions), including the disabled fail-closed assembly.
- No local Windows 11, real IPC, DPAPI, Windows Job Object, child-process containment, voice UI or ERP integration test was performed.

## Guardian storage and graceful shutdown candidate — 2026-12-08

- Added `guardian/sqlite_repository.py` as a standard-library candidate adapter. It performs SQLite transactional state-plus-audit commits, revision compare-and-swap, explicit FROZEN first-install initialization, schema/application identity checks and integrity quick-check.
- Added `docs/GUARDIAN_STORAGE_DESIGN.md`; the adapter is not selected for production because authenticated data integrity, anti-rollback, Windows ACLs, DPAPI/key custody and backup/recovery design remain unresolved.
- Added a `ShutdownCoordinator` interface. After verified human DISENGAGE confirmation, Guardian enters DISENGAGING and sends an idempotent graceful-stop request. It does not force-terminate or choose timeouts/escalation; evidence verification is blocked until the coordinator accepts.
- Coordinator failure leaves DISENGAGING; an idempotent retry is available. Acceptance is not proof of process termination.
- Hosted run 48126744008 passed 92 tests on Python 3.11, 3.12 and 3.13 (276 total executions), including SQLite/controller integration and FREEZE notification tests.
- Freeze and shutdown notification contracts exist, but no authenticated IPC-based Core/Executor receiver or real component coordinator exists. No production authentication UI, Job Object supervisor, DPAPI/HMAC storage integrity or local Windows 11 process tests exist.

## FREEZE component notification update — 2026-12-08

- The controller now sends an idempotent `FreezeCoordinator` notification after the local action gate is closed and the local queue is cleared.
- A delivered notification tells Core/Executor adapters to close their own action-acceptance gates and discard queued work. It must preserve the conversational Core/microphone path.
- Notification failure keeps Guardian FROZEN and can be retried with the same runtime/epoch. Delivery is not proof that an in-flight action was cancelled or rolled back.
- The default disabled assembly has no authenticated IPC receiver and does not report a successful component notification.
- Hosted run 48126744008 passed 92 tests on each supported CI Python version (276 total executions) on Windows Server 2025.


## Guardian action lifecycle and resume handoff — 2026-12-08

- Added an in-memory one-use capability ledger with short monotonic expiry, token-hash-only storage, per-runtime replay protection and bindings to the exact Executor connection assertion, request ID, operation, canonical action digest, state epoch and Guardian runtime ID.
- Added a bounded in-flight action registry. Capability consumption and reservation run inside the same Guardian state-lock boundary before CONSUMED is returned. FREEZE/DISENGAGE either win first and reject the request, or observe the reservation before shutdown verification.
- Added a controller-owned completion method. It requires the original Executor connection, request/action digest, original epoch and original Guardian runtime ID. Stale or mismatched completion cannot clear a reservation. DISENGAGED finalization is blocked while reservations remain.
- Added two-phase resume peer handoff. Guardian confirms peers acknowledged the closed FREEZE gate before human resume verification; after committing RUNNING, it keeps the local action gate closed until a current ResumeCoordinator acknowledgement and audit persistence succeed. Failed handoff is retryable but leaves action intake closed.
- Added a hard cap of 4,096 queued metadata requests; booleans and over-limit values are rejected.
- Hosted Windows Server 2025 run 48133375570 passed 136 tests on Python 3.11, 3.12 and 3.13 (408 executions total).
- These are in-process reference components, not a production action path. No authenticated Windows IPC, OS-backed role separation, canonicalizer, Executor dispatcher, authenticated durable replay ledger, real component notifier or Windows process supervisor exists.
- The disabled default assembly remains fail-closed and non-operational. No changes were made to main, claude-work or gemini-work; no merge, force-push, rebase, history rewrite, Job Object experiment or ERP access occurred.


## Current implementation reconciliation — 2026-12-09

This section supersedes earlier historical statements above that say the action-capability lifecycle, Windows supervisor or harnesses do not exist. Those statements describe earlier snapshots and must not be read as the current tree.

- Current Guardian source includes the controller, contracts, disabled assembly, in-memory capability ledger, in-flight runtime registry and SQLite reference repository.
- Current source also includes `guardian/windows_job.py`, a standalone Windows Job Object supervisor reference adapter. It is not integrated into GuardianController and does not prove complete descendant containment, creator-death recovery, OS-backed role identity or production shutdown evidence.
- Standalone harnesses now exist under `tools/windows_job_harness/`: `test_supervisor_adapter.py` and `test_supervisor_failure_paths.py`. They remain outside normal unittest discovery and outside the automatic Guardian policy workflow. The owner reported both passing locally; no local machine execution was performed by this documentation update.
- Hosted Windows run 48135607442 passed all three Python matrix jobs after the capability-race test correction. Hosted Windows run 48139619345 passed all three matrix jobs after the Windows supervisor adapter source change. See [Guardian Readiness Matrix](docs/GUARDIAN_READINESS_MATRIX.md).
- The latest known `chatgpt-work` tip before this status update was `9e6dd13a3b81c22fed216c2d28a84579b4f2f966ab613883eef9b9461782fa87`; use the live branch ref for the current tip because this document itself changes it.
- Operational verdict remains **NOT READY**. Authenticated IPC, OS-enforced Core/Executor roles, human auth/confirmation, authenticated anti-rollback persistence, canonical action dispatch, trusted Executor integration and complete process-creation/descendant evidence remain unimplemented or unresolved.
- Owner decisions in `OWNER_REVIEW.md` and `DECISIONS.md` remain authoritative. No previously unapproved local harness stage, optional race test, branch setting, history rewrite, merge or ERP pilot is authorized by this status correction.


## Windows supervisor ownership hardening — 2026-12-09

- Static review found that the standalone Windows supervisor registry used reusable PIDs as keys and that `close()` discarded process handles after a wait timeout or handle-close failure.
- Corrected the registry to key by retained process HANDLE and changed `close()` to preserve unresolved handles for retry.
- Added three mocked Win32 API regression tests covering PID reuse, wait timeout/retry and process-handle close failure. The tests create no OS processes.
- Hosted Windows Actions run 48341681856 passed all three matrix jobs (Python 3.11, 3.12 and 3.13); the Python 3.11 log reports 147 tests passed.
- Supplemental review `docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md` records the fixes and residual blockers WJA-03 through WJA-07. The adapter remains standalone and non-production.


## Failed-launch cleanup hardening — 2026-12-09

- The Windows supervisor now retains process handles for failed launches whenever termination or the wait result is inconclusive. A later `close()` retries termination and verification instead of losing the evidence handle.
- Added a mocked regression test for failed assignment, failed initial termination/wait, retained pending-cleanup state and successful retry.
- Hosted Windows Actions run 48342178739 passed Python 3.11, 3.12 and 3.13 with 148 tests per version.
- Residual adapter blockers are documented in `docs/WINDOWS_SUPERVISOR_ADAPTER_REVIEW_2026-12-09.md`: handle-pinned executable/cwd validation, controlled environment, bounded process/argument policy, creator-death and complete descendant accounting.


## Core and Executor reference layers — 2026-12-10

- Added `core/task_graph.py`: bounded task graph structure, explicit operation membership, dependency validation, cycle detection, resource limits and deterministic topological ordering. It has no execution capability.
- Added `executor/registry.py`: typed operation metadata, bounded primitive parameter rules and empty-by-default registry. Non-read-only specs require human approval and cannot use automatic idempotent retry. It has no dispatcher or side effects.
- Added the Core/Executor target architecture and staged build plan in `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md`.
- Added static review and residual findings in `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`.
- Hosted Windows CI run [48526524651](https://github.com/thupra0/JARVIS/actions/runs/48526524651) passed 202 tests on Python 3.11, 3.12 and 3.13.
- Current limitations remain: no authenticated IPC, OS role separation, human authentication UI, production storage integrity/anti-rollback, operation-specific target canonicalization, Executor dispatcher, process integration or browser/ERP adapter.
- The default Guardian assembly remains disabled and the default Executor registry remains empty. No laptop-dependent tests were run in this work session.


## Branch divergence and integration gate — 2026-12-10

GitHub's compare API reports `chatgpt-work` is 480 commits ahead and 6 commits behind `main`. The branch histories have diverged. The current `main` head remains `0ef58f615ca95222ffbeda598be96e4ec9a561df40e9967e9078520a507aac94`; the current `chatgpt-work` head at this check was `99e6fb57420cab6c2788c80f09e4d92f18a8f849de8c5510c9ba6d83c8412940`. Both branches report unprotected. No repository settings were changed. Do not merge, rebase, force-push or rewrite history until the owner requests a selective integration review. The current Core/Executor implementation and hosted test evidence are on `chatgpt-work` only.

The main-side test `tests/test_guardian_runtime_phases.py` imports `guardian.runtime`, but the main branch tree does not contain that module. The current `chatgpt-work` branch has the module and its own matching lifecycle tests. Treat the six main-side commits as a manual reconciliation task, not a merge candidate; see `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`.
