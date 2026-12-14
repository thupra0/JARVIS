# JARVIS — Next Actions

Last updated: 2026-12-14
Working branch: chatgpt/guardian-production-hardening

This is the execution queue, not approval to perform gated actions. Continue safe documentation, static analysis and non-invasive tests proactively. Pause at genuine owner, external-reviewer or local-machine approval gates.

## P0 — Complete static security review and reconciliation
- [x] Inspect Guardian state model, transitions and unit tests.
- [x] Inspect project rules and owner decisions.
- [x] Inspect Guardian process-supervision contract.
- [x] Inspect browser/ERP workflow contract.
- [x] Record preliminary findings in docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md.
- [x] Inspect complete docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md.
- [x] Inspect complete claude-work:docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md (read-only; no Claude-branch edits).
- [x] Inspect the relevant governance/security files and repository CI/dependency configuration for the second-pass audit.
- [x] Build a requirements-to-tests/evidence traceability matrix.
- [x] Compare the available adversarial review findings against source and record accepted, qualified and unresolved findings.
Gate: static review only; no Windows process experiments or real ERP access.

## P1 — Gemini handoff repair
- [x] Create the pinned three-batch source archive builder and document exact source revisions and provenance.
- [ ] Run the updated batch builder on the owner's local Windows PowerShell 5.1 to create upload-ready Desktop archives; hosted CI already verified the script and archive contents.
- [ ] Upload in numerical order and require Gemini to confirm actual file access.
- [ ] Obtain complete read-only findings across all 13 source files and supplemental brief.
- [ ] Independently validate every finding before changing implementation.
Gate: do not represent the prior partial Gemini review as complete.

## P2 — Guardian controller core and production adapters
- [x] Implement serialized in-process GuardianController with monotonic state epoch.
- [x] Implement fail-closed startup handling for missing/unreadable state, persisted RUNNING/FROZEN, interrupted DISENGAGING and terminal DISENGAGED.
- [x] Implement immediate/idempotent FREEZE, verifier-gated resume/DISENGAGE and bounded metadata-only action intake.
- [x] Implement typed shutdown evidence requirements and final state recheck.
- [x] Add graceful-shutdown coordinator contract; block evidence finalization until accepted notification.
- [x] Add immediate FREEZE coordinator with an epoch-bound notification and retry path; local gate closes before persistence/notifier I/O.
- [x] Add a retryable/idempotent shutdown-notification handoff.
- [x] Add SQLite candidate repository with transactional state-and-audit commit and CAS.
- [x] Add a disabled-by-default assembly whose missing adapters deny all work.
- [x] Add lifecycle, concurrency, evidence, persistence-failure and queue tests.
- [x] Update the requirements-to-evidence traceability matrix and controller implementation record.
- [x] Verify the expanded disabled-assembly test suite: run 48123111382 passed 59 tests on Python 3.11, 3.12 and 3.13.
- [ ] Resolve owner decisions for human authentication, confirmation, interrupted-shutdown recovery and in-flight FREEZE cancellation.
- [ ] Review and approve the SQLite candidate's path, Windows ACL, authenticated integrity/anti-rollback, key custody, backup and first-install/recovery semantics.
- [ ] Compare/choose IPC transport and an OS-backed Core/Executor role identity boundary.
- [x] Implement bounded in-memory one-use action grants and in-flight reservations as non-production reference primitives; no execution path is exposed.
- [x] Require trusted completion to match original Executor connection, action digest, state epoch and Guardian runtime ID.
- [x] Add two-phase resume peer handoff and keep the action gate closed until current peer acknowledgement.
- [x] Hard-cap metadata queue capacity at 4,096.
- [ ] Implement Windows process launch/supervision only after each separately approved harness stage and creator-death blockers are addressed.
Gate: no protected desktop action, production IPC or process-control implementation is enabled by the controller core.

## P3 — Browser and ERP
- [ ] Keep all work synthetic/offline.
- [ ] Review browser contract threat scenarios and acceptance criteria.
- [ ] Define synthetic fixtures and passive extraction tests.
- [ ] Defer any real ERP pilot pending explicit owner approval and policy/privacy gates.

## P4 — Repository privacy/security
- [ ] Perform reproducible secret and sensitive-data scanning across tracked files and reachable history.
- [x] Recheck main, chatgpt-work, claude-work and gemini-work branch metadata; all four were unprotected at the time of the check.
- [ ] Decide future commit author email policy (GitHub noreply is an option).
- [ ] If history cleanup is desired, prepare coordinated plan for all branches, tags, clones and active reviewers.
Gate: no history rewrite, force-push, branch-protection change, visibility change or deletion without explicit owner approval.

## P5 — Product foundation
- [ ] Define Core conversation/provider interface.
- [ ] Define Guardian-to-Executor authorization protocol and threat model.
- [ ] Design permission-scoped application launch, file operations and terminal execution.
- [ ] Plan voice I/O and local privacy boundaries.
- [ ] Preserve the broad personal-assistant vision; ERP is one workflow, not the product.

## Operating loop
1. Fetch latest chatgpt-work head before every write.
2. Read relevant rules, architecture and decisions.
3. Implement safe, sufficiently specified work.
4. Add/update tests and run checks when available; record exact evidence.
5. Red-team changes and fix confirmed findings.
6. Update continuity files after each major change.
7. Never merge to main without explicit owner approval.

## Supplemental audit actions
- [x] Read full Windows process-supervision spike.
- [x] Read full Claude Job Object harness plan.
- [x] Identify duplicate/conflicting T07-5 definitions in harness §11.
- [ ] Resolve T07-5 identity on the plan-owning branch with all references and approvals reconciled; do not modify another contributor's branch without authorization.
- [ ] Review repository workflows, dependency manifests, test configuration and complete source inventory.
- [ ] Run non-invasive static checks where supported and record exact outputs.


## Repository quality and governance
- [x] Enumerate current tracked tree and identify missing CI/config baseline.
- [x] Add Windows CI for pure Guardian transition policy on Python 3.11–3.13.
- [x] Add requirement-to-evidence traceability matrix.
- [x] Document test command and safety scope in README.
- [x] Record unprotected branches and public commit-email exposure in security review.
- [x] Verify the Guardian policy matrix: run 48116070541 succeeded. The separate Gemini batch-tooling workflow also passed run 48117016999 on hosted Windows PowerShell 5.1.
- [ ] Owner decision: enable branch protection for main and appropriate protections for contributor branches.
- [ ] Owner config: verify GitHub noreply address and use it for future local commits.
- [ ] Owner decision: whether to coordinate a public-history rewrite; do not rewrite history without explicit approval.
- [ ] Complete full secret/privacy scan across all reachable history and branches using a suitable scanner; current-tree inventory is not enough.


## Follow-up after successful CI
- [x] Fix checkout SHA fetch failure by fetching branch refs and pinning current actions.
- [x] Fix unittest discovery with tests/__init__.py.
- [x] Verify 136 tests pass on Python 3.11, 3.12 and 3.13 on hosted Windows Server 2025 (run 48133375570).
- [x] Update audit, security review and traceability matrix with run evidence and limitations.
- [x] Run bounded current-tree common-secret-pattern scan; no matches (not a complete history scan).
- [x] Sync owner-approved current inscription text to chatgpt-work without modifying main.
- [ ] Run the same command on the owner's Windows 11 laptop when locally convenient; this remains separate from hosted CI.
- [ ] Complete a dedicated full-history secret scan and review any results before remediation.
- [ ] Resolve branch divergence and branch protection only through the project-approved review/owner gates.


## Guardian IPC next actions
- [x] Draft transport-neutral Guardian IPC threat model and abuse-case matrix.
- [x] Clarify Guardian internal process-supervision authority versus Executor user-action authority.
- [ ] Compare Windows named pipes, local sockets and supported RPC options against the documented threat model.
- [ ] Decide the same-user attacker scope and Windows privilege model.
- [ ] Define a concrete authenticated channel and one-use action-capability format.
- [ ] Independently review the concrete protocol before implementing Guardian IPC.
- [ ] Implement authenticated Windows IPC only after the owner selects the threat model, transport and OS-backed Core/Executor role identity; add replay, role-confusion, epoch, race, flood and disconnect tests.


## CI workflow follow-up
- [x] Restrict automatic CI to Guardian source, tests and workflow changes; preserve manual dispatch.
- [ ] Verify the path-filtered workflow definition in its hosted run.


## Review process
- [x] Add safety-focused PR template with test evidence, owner gates and rollback checklist.
- [ ] Use the template on future implementation PRs; require independent review for security-boundary changes.


## CI completion
- [x] Verify final path-filtered workflow run 48041670986: all three Windows/Python matrix jobs passed (17 tests each).
- [x] Record workflow evidence in audit, security review and traceability matrix.


## IPC design review refinements
- [x] Require clients to authenticate the Guardian server endpoint, not merely trust an endpoint name.
- [x] Require atomic one-use authorization consumption before side effects and prevent duplicate-request re-execution.
- [x] Add owner review questions for same-user attacker scope and Guardian privilege model.
- [ ] Compare transport options and validate the selected design against those gates.


## Branch integration gate
- [x] Recheck branch divergence at parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`: 172 ahead / 5 behind main.
- [x] Confirm gitignore content identical and owner-approved inscription text synchronized.
- [ ] Prepare a selective integration plan only when the owner requests a PR/merge; do not blindly merge/rebase or rewrite history.


## Gemini red-team handoff
- [x] Create pinned three-batch PowerShell archive builder and review instructions.
- [x] Add CI syntax validation for PowerShell scripts under tools/.
- [ ] Verify the hosted PowerShell parser step succeeds.
- [ ] Run the script on the owner's Windows machine and verify all three ZIP inventories/checksums.
- [ ] Upload batches 01–03 to Gemini one at a time; require full file-coverage declarations.
- [ ] Validate Gemini findings independently against the pinned source before accepting changes.


## Gemini handoff tooling
- [x] Verify PowerShell script syntax in hosted Windows CI (PowerShell 7), run 48043203542.
- [x] Verify Guardian tests still pass on Python 3.11–3.13 in the same run.
- [ ] Run script locally in Windows PowerShell 5.1 and verify the three archive inventories and SHA-256 manifests.

## Gemini handoff completion
- [x] Validate PowerShell syntax and execute the batch builder in hosted Windows PowerShell 5.1 (run 48043681363).
- [x] Verify three ZIPs and SHA-256/inventory checks: 9, 7 and 6 source files.
- [ ] Owner runs the validated script locally to create Desktop archives and uploads them to Gemini.
- [ ] Receive and independently validate Gemini's full three-batch report.


## Antigravity second-pass remediation — 2026-12-08

- [x] Split Guardian's deterministic policy-test workflow from the network-dependent Gemini archive builder.
- [x] Add a separate Windows PowerShell 5.1 workflow for the pinned archive builder.
- [x] Fix URL path-segment encoding, intentional empty-file handling and ZIP read-back verification; CI exposed and helped correct archive-entry separator handling.
- [x] Add IPC role-identity options and a deny-by-default Executor input/path security specification.
- [x] Clarify immediate FREEZE gate closure versus unresolved cancellation of already-started operations; add OWNER_REVIEW.md §F6.
- [x] Reconcile the security audit with Antigravity's second pass and correct stale test evidence and independence wording.
- [x] Obtain a green run of the updated Gemini batch-tooling workflow after the latest archive-entry fix: run 48117016999 verified all three archives.
- [ ] Owner decides same-user attacker scope, Guardian privilege model and Core/Executor role boundary.
- [ ] Owner decides operation-specific in-flight FREEZE cancellation/containment policy.
- [ ] Define typed shutdown evidence, persistence and interrupted-shutdown recovery without pre-empting owner decisions.
- [ ] Coordinate the duplicate T07-5 correction with the owner of claude-work; do not edit that branch here.
- [ ] Do not operationalize the reference Guardian core until real authentication, authenticated IPC/role identity, authenticated persistent storage, live process evidence and a separately reviewed Executor dispatcher exist. Process experiments and real ERP integration remain separately gated.

## Guardian controller implementation status — 2026-12-08

- [x] Implement `guardian/contracts.py`, `guardian/controller.py` and `guardian/unavailable.py`.
- [x] Export the controller, state enum and fail-closed disabled assembly from the Guardian package.
- [x] Add `tests/test_guardian_controller.py` and `tests/test_guardian_unavailable.py`.
- [x] Hosted run 48123111382 passed 59 tests on each Python 3.11, 3.12 and 3.13 (177 executions).
- [x] Confirm green CI for the expanded suite including the disabled-default assembly: run 48123111382.
- [ ] Keep the controller non-operational until real authentication, durable repository, IPC/action capability and Windows supervisor adapters have been separately implemented and reviewed.

## Guardian storage candidate and graceful-stop handoff — 2026-12-08

- [x] Add SQLite reference adapter, explicit FROZEN initialization, revision CAS, transactional audit append and schema/corruption checks.
- [x] Add SQLite-backed controller integration tests.
- [x] Add graceful-shutdown coordinator contract, retry semantics and evidence-finalization gate.
- [x] Verify 92 tests on Python 3.11, 3.12 and 3.13 in hosted Windows run 48126744008.
- [ ] Do not wire SQLite into the default assembly until authenticated integrity, anti-rollback, Windows ACL, backup and first-install/recovery decisions are approved.
- [ ] Implement the actual process coordinator only after authenticated IPC and Core/Executor role identity are selected.

## FREEZE notification handoff — 2026-12-08

- [x] Implement the FREEZE coordinator interface and idempotent notification semantics.
- [x] Keep in-flight side-effect cancellation outside the notifier contract; no false rollback/termination claims.
- [x] Add disabled default notifier and retry behaviour.
- [x] Verify 92 tests on all three Python versions in run 48126744008.
- [ ] Implement authenticated Core/Executor notification receivers after owner-approved IPC and role identity decisions.


## Guardian action lifecycle and peer resume handoff — 2026-12-08

- [x] Add bounded one-use reference capability ledger and action reservation registry.
- [x] Atomically reserve an authorized action before returning CONSUMED to the adapter.
- [x] Require completion to match the original Executor connection, request/action digest, state epoch and Guardian runtime ID.
- [x] Keep in-flight work visible through FREEZE/DISENGAGING and block DISENGAGED while reservations remain.
- [x] Add peer-FREEZE acknowledgement before human resume and peer-RESUME acknowledgement before opening the local action gate.
- [x] Add idempotent resume notification retry; stale acknowledgement cannot reopen after FREEZE.
- [x] Add hard queue-capacity ceiling and tests for invalid configuration.
- [x] Verify run 48133375570: 136 tests per Python 3.11/3.12/3.13 (408 hosted executions).
- [ ] Owner resolves same-user attacker scope, Guardian privilege, IPC transport and Core/Executor OS role identity.
- [ ] Owner resolves per-operation in-flight FREEZE cancellation/containment policy.
- [ ] Select and implement authenticated storage integrity/anti-rollback and Windows ACL strategy before wiring SQLite candidate into default assembly.
- [ ] Build an Executor canonicalizer and action dispatcher only after path/input boundary review and authenticated IPC selection.
- [ ] Implement real authenticated Core/Executor FREEZE/RESUME/DISENGAGE notification receivers after transport/role decisions.
- [ ] Implement Windows process launcher, Job Object containment and live shutdown evidence only after each separate owner-approved harness stage and creator-death blocker review.


## Current execution queue — 2026-12-09

This section supersedes stale checklist statements above where later commits have since completed the work. It does not override owner decisions.

### Completed in the current tree
- [x] Add the serialized Guardian controller and fail-closed disabled assembly.
- [x] Add in-memory one-use capability issuance/consumption and bounded in-flight action lifecycle.
- [x] Add SQLite transactional reference repository and controller integration coverage.
- [x] Add FREEZE/RESUME/DISENGAGE typed peer-handoff ports and tests.
- [x] Add standalone Windows Job Object supervisor reference adapter.
- [x] Add standalone Windows supervisor adapter and failure-path harnesses.
- [x] Correct the capability/FREEZE race test fixture; hosted Windows run 48135607442 passed all three Python versions.
- [x] Verify hosted Windows run 48139619345 passed all three Python versions after the supervisor adapter source change.
- [x] Add a consolidated Guardian readiness matrix and reconcile README/status claims.

### Safe work that can continue without the owner's laptop
- [ ] Continue static security review of current controller, SQLite repository, capability ledger and Windows adapter; record concrete findings without claiming runtime proof.
- [ ] Add deterministic, platform-independent tests only where the contract is fully specified.
- [ ] Reconcile all continuity docs and requirement evidence against the current source tree.
- [ ] Prepare an independent red-team review bundle for the current commit, clearly separating source review from runtime testing.
- [ ] Review GitHub workflow path filters and action pins without expanding automatic execution into gated process experiments.

### Hard gates — do not bypass
- [ ] Owner selects same-user attacker scope, Guardian privilege model, Core/Executor role binding and IPC transport.
- [ ] Owner selects human authentication, resume, DISENGAGE confirmation and recovery UX.
- [ ] Owner selects persistence integrity/anti-rollback, Windows ACL, key custody and backup semantics before SQLite can become production storage.
- [ ] Owner approves per-operation in-flight FREEZE cancellation/containment policy.
- [ ] Resolve creator-death and complete descendant-accounting blockers before production process supervision.
- [ ] Obtain independent security review of concrete IPC, canonical action model and process-supervision integration.
- [ ] Obtain separate owner approval for each local Windows harness stage and optional/race test.
- [ ] No production Executor dispatcher, browser automation, real ERP access, merge to main, branch protection change or history rewrite without the required owner approval.


### Windows supervisor follow-up — 2026-12-09
- [x] Preserve failed-launch process handles when termination or wait is inconclusive.
- [x] Retry failed-launch cleanup through supervisor close.
- [x] Verify hosted Windows run 48342178739: 148 tests passed on Python 3.11, 3.12 and 3.13.
- [ ] Resolve handle-pinned executable/working-directory validation, environment allowlisting and bounded launch policy.
- [ ] Resolve creator-death and complete descendant-accounting guarantees before any Guardian integration.


## Core and Executor architecture work — 2026-12-10

- [x] Define the complete target Core/Guardian/Executor topology, unequal authority model, planner responsibilities and constrained adapter contract.
- [x] Document the exact action authorization lifecycle, emergency ordering, canonical envelope requirements, Windows boundary, persistence requirements and staged release gates in `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md`.
- [x] Add a pure Core task-graph model and bounded DAG validator in `core/task_graph.py`; it cannot execute actions or contact Guardian.
- [x] Add adversarial structural tests for operation registry membership, graph cycles, duplicate/unknown dependencies, identifiers, budgets, exact integer bounds and deterministic topological ordering.
- [x] Verify the Core task-graph validator in hosted Windows CI run 48525222272: 174 tests passed on Python 3.11, 3.12 and 3.13.\n- [x] Verify the final Core/Executor workflow configuration in hosted Windows CI run 48526524651: 202 tests passed on Python 3.11, 3.12 and 3.13 (606 hosted test executions).
- [x] Add an empty-by-default Executor operation registry with typed metadata and strict primitive parameter validation; no dispatcher or execution capability exists.\n- [ ] Add operation-specific schemas for approved operations. Guardian must independently validate all inputs.
- [ ] Add deterministic OS-aware canonicalization tests after operation schemas and target identity rules are fixed; do not invent a wire format or capability secret.
- [ ] Add a bounded protocol parser/framing layer with no real IPC, OS privileges or execution path until the owner selects the threat model and transport.
- [ ] Build the Core provider/conversation interface as a separate layer that degrades cleanly without paid APIs or local model hosting.
- [ ] Keep all real file, process, browser, UI and ERP operations disabled pending the corresponding owner and Windows validation gates.


### Core/Executor follow-up — 2026-12-10
- [x] Add pure bounded Core task-graph validation with cycle, dependency, operation-registry and resource-budget checks.
- [x] Add deny-by-default Executor operation metadata registry with strict primitive parameter validation.
- [x] Enforce human approval for all non-read-only operation specs and prohibit automatic idempotent retry for mutations.
- [x] Snapshot proposal parameters before validation to avoid repeated reads from a caller-owned mutable dictionary.
- [x] Add static review documenting fixed issues and remaining boundaries in `docs/CORE_EXECUTOR_STATIC_REVIEW_2026-12-10.md`.
- [x] Expand CI path filters to include `core/**`, `executor/**` and future `protocol/**`; rename the workflow to JARVIS safety-core tests.
- [x] Verify run 48525858066: 202 tests passed on all three hosted Windows/Python versions.
- [ ] Design operation-specific synthetic-fixture schemas and tests. Do not register real filesystem/process/browser operations yet.
- [ ] Define the protocol contract and strict parser after owner threat-model/role-identity decisions; no real IPC yet.
- [ ] Add a Core provider/conversation interface with optional providers and no paid API dependency.
- [ ] Keep all side effects disabled until Guardian integration, Windows boundary validation and independent review are complete.


## Branch integration status — 2026-12-10

- Current `chatgpt-work` head: `99e6fb57420cab6c2788c80f09e4d92f18a8f849de8c5510c9ba6d83c8412940`.
- Current `main` head: `0ef58f615ca95222ffbeda598be96e4ec9a561df40e9967e9078520a507aac94`.
- GitHub compare reports `chatgpt-work` is 480 commits ahead and 6 commits behind `main`; the histories are diverged.
- Both branches currently report unprotected. No branch protection or repository settings were changed.
- [ ] Prepare a reviewed, selective integration plan for the six main-side commits and 61 chatgpt-work-side changed files only when the owner requests integration.
- [ ] Resolve duplicate/parallel file histories and test differences before any PR or merge.
- No merge, rebase, force-push, cherry-pick or history rewrite was performed. `main` remains untouched.

- Main-side `tests/test_guardian_runtime_phases.py` imports `guardian.runtime`, but the main tree currently has no `guardian/runtime.py`. The current `chatgpt-work` branch has that module and its own lifecycle test suite. Reconcile this stale/incompatible test before any integration; do not merge the six main-side commits blindly.


---

## 2026-12-12 — Live repository reconciliation (supersedes stale queue snapshots above)

Verified against GitHub branch `chatgpt-work`; code/test baseline at the start of this reconciliation was `c40a91ef183301edd5709bc06b0bc87a5b67006489e174e1f51d05111299b0bc`. Subsequent commits from this reconciliation are documentation-only; no implementation files were changed. The current `PROJECT_STATUS.md` and `SESSION_LOG.md` supersede historical checklist sections above where they conflict.

### Verified hosted evidence
- [x] Re-fetched the current branch's `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `OWNER_REVIEW.md`, `PROJECT_STATUS.md` and `SESSION_LOG.md`.
- [x] Verified GitHub Actions push run [48960599218](https://github.com/thupra0/JARVIS/actions/runs/48960599218): completed successfully, 12/12 Windows jobs across Python 3.11, 3.12, 3.13 and 3.14 with three repetitions each. All listed stages passed, including the 662-test full suite, Guardian/IPC/Executor lifecycle tests, Windows Job Object tests, native AppContainer process/pipe probes and AppContainer launch probe.
- [x] Verified the run's job records and successful step conclusions through GitHub. This is hosted Windows evidence, not a local Windows 11 rerun or production deployment.
- [x] Reconciled the current implementation boundary: Guardian named-pipe/identity and action-gateway prototypes exist; Executor has a phased Guardian-authorized read-only reference runtime. Default Guardian/Executor operation registries remain empty. No production service or real desktop action is enabled.
- [x] Rechecked branch comparison: `chatgpt-work` and `main` have diverged histories; the latest comparison on 2026-12-12 reported 1,374 commits ahead and 11 behind. Current `main` head is `af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b`. Do not merge, rebase, cherry-pick or rewrite history without explicit owner direction. The main-side history includes a revert of unintended recovery-password files; reconcile this deliberately rather than blindly integrating.

### P0 — Close production-critical Guardian gates (design/review first)
- [ ] Resolve the Session 0 Guardian service versus interactive-session Executor named-pipe namespace/binding design. Current native pipe evidence is same-session only.
- [ ] Complete the Guardian service deployment design: installer, protected service/process DACLs, narrowly scoped maintenance principal, service-control denial tests and rollback/uninstall procedure. Do not install or modify a service without the required owner consent.
- [ ] Define protected production provisioning and rotation for service/role SIDs and per-connection keys. Do not treat test keys or in-memory bootstrap as production key custody.
- [ ] Implement authenticated cross-process FREEZE/RESUME/DISENGAGE delivery and recovery semantics; test disconnect, restart, stale epoch and peer loss.
- [ ] Design authenticated state/audit integrity and anti-rollback protection, Windows ACLs, backup authenticity and recovery. SQLite remains a candidate only.
- [ ] Resolve recovery for consumed/started actions with lost acknowledgements or ambiguous side effects. Executor completion receipts are attestations, not independent proof that arbitrary work stopped.
- [ ] Resolve creator-death windows, complete descendant accounting, process/thread handle inheritance/theft, and operation-specific terminal evidence before integrating production process supervision.
- [ ] Obtain independent security review of the integrated service, IPC, process isolation and action lifecycle before any protected operation is enabled.

### P1 — Complete the constrained Core/Executor product foundation
- [ ] Build actual Core and Executor product process loops only after the approved OS identity prototype and session-boundary tests are complete.
- [ ] Keep AppContainer Core/Executor identities as an offline prototype direction only; test same-user process-object access, handle duplication/inheritance, injection, session separation and compatibility without broadening capabilities.
- [ ] Add operation-specific synthetic schemas and Guardian-side validation. Keep the default operation registry empty; do not register real filesystem, process, browser or UI actions yet.
- [ ] Implement the optional-provider/Core conversation interface with a clean no-paid-API/no-local-model fallback.
- [ ] Keep browser/ERP work synthetic and offline; no real ERP access or school-data processing is authorized.

### P2 — Local validation and repository governance
- [ ] Owner runs the current documented test/smoke commands on the actual Windows 11 laptop after pulling the exact tested commit; record the exact commit, OS build, Python version and output.
- [ ] Complete local Windows 11 adversarial validation for service identity, process/service DACLs, AppContainer cross-role denial, Session 0 pipe binding and restart/failure paths.
- [ ] Complete full reachable-history secret/privacy scanning across branches and tags; current-tree pattern scans are not enough.
- [ ] Review CI workflow path filters, action pins and repository permissions against the latest branch.
- [ ] Prepare selective branch integration only when explicitly requested. Preserve Git history and all contributor branches; do not merge to `main`.

### Explicit readiness verdict
JARVIS remains **NOT READY** for production desktop automation or ERP access. The 662-test hosted suite and native hosted probes validate the tested prototype paths only. The two primary acceptance goals remain open: validate the rules against real running production components, and prove that no unauthorized action can bypass Guardian with zero side effects.


---

## 2026-12-12 — Latest verified Guardian work checkpoint

**Verified code/test baseline:** \`f2ddcfa5482707772cbd48c612f056e3c43a3c6f286cd03c41d974308807f511\`.

**Hosted verification:** run [48964478504](https://github.com/thupra0/JARVIS/actions/runs/48964478504) passed 12/12 Windows jobs, Python 3.11–3.14, three repetitions each, with 688 full-suite tests per job and focused native AppContainer, named-pipe, identity, Job Object and Guardian/Executor lifecycle probes.

### Completed in this checkpoint

- Added an end-to-end FREEZE race regression: if FREEZE wins after capability consumption but before Guardian's serialized STARTED boundary, the request is denied, the synthetic Executor handler is not called, and no in-flight reservation remains.
- Derived the expected Executor Windows session from the supervisor's retained process handle and used it to construct the AppContainer named-object pipe path.
- Added actual connected-pipe session verification using GetNamedPipeClientSessionId and PID recheck.
- Added a process-token preflight before HELLO: Guardian opens a query-limited handle to the pipe-reported client PID, checks the AppContainer token and process creation FILETIME, verifies the pipe session, and rechecks the PID. Message-bound impersonation remains a second check after HELLO.
- Added a native same-user full-trust pipe-open probe. It confirmed the standard-token process can open the pipe path due the user-SID ACE, but the server rejects it before HELLO and before issuing the HMAC session bootstrap.
- Re-ran the legitimate AppContainer pipe probe; the worker connected, sent HELLO and matched its expected PID, creation FILETIME and session.
- Updated the Guardian completion worklist, IPC threat model, readiness matrix, architecture, README and project status with the actual evidence and remaining gates.

### Remaining first-order work

1. **Availability:** test repeated unauthenticated connections, connection floods, simultaneous opens, endpoint squatting and service responsiveness. The user-SID ACE permits same-user connection attempts even though preflight rejects the process.
2. **Real cross-session IPC:** validate Session 0 Guardian service to interactive-session Executor on the owner's Windows 11 machine. The prototype namespace path and pipe session check are hosted same-session evidence, not proof of installed service operation.
3. **Production service:** implement and review SCM installation, restricted service identity, service-object DACLs, maintenance principal, update and uninstall. No service installation has been performed.
4. **Key provisioning:** design protected first-install provisioning, key storage, rotation, revocation and recovery. Current HMAC keys are ephemeral per connection; no production key custody exists.
5. **Containment:** resolve service-to-worker launch identity/session, creator-death, complete descendant accounting, process/thread handle inheritance and theft, hard cancellation and independent termination evidence.
6. **Persistence/recovery:** authenticate security receipts and state, add anti-rollback, validate ACLs and complete crash recovery for ambiguous consumed/started actions.
7. **Final acceptance:** independent integrated red-team review and owner-laptop Windows 11 acceptance. Keep default operation registries empty and real desktop/ERP operations disabled.

Three sequential same-user unauthenticated pipe attempts are now rejected before HELLO in the hosted harness; sustained/concurrent flood handling and service rate limiting remain open. The first worklist item remains **OPEN** for production components. Hosted prototype tests are not a complete zero-side-effect proof. Do not merge/rebase/cherry-pick into \`main\`; branch histories are diverged and require explicit owner direction.



## 2026-12-12 — Session 0 launch boundary hardening

- [x] Reconcile Claude's AppContainer feasibility review against the exact current `chatgpt-work` baseline and owner-approved `DECISIONS.md` §11.
- [x] Prevent the existing AppContainer `CreateProcessW` launcher from being used by a Session 0 Guardian service as if it created an interactive desktop process.
- [x] Bind AppContainer launch expectations to the creator's nonzero session and verify the child session before resume.
- [x] Add seven platform-independent session-policy tests.
- [ ] Verify hosted CI on `chatgpt/guardian-session-boundary-hardening` and fix any regressions.
- [ ] Design and review a distinct, narrow Session 0-to-interactive-session launch mechanism; do not assume `CreateProcessW` can do this.
- [ ] Prove real restricted Guardian service pipe creation and mutual authentication with an interactive-session peer on Windows 11.
- [ ] Keep all protected operations disabled until the full production acceptance matrix passes.



## 2026-12-12 — Verified Session 0 and IPC hardening follow-up

- [x] Add a fail-closed Session 0 guard to the AppContainer CreateProcessW launcher and verify the child session before resume.
- [x] Add standard-user context assertion to the AppContainer identity probe.
- [x] Add a disposable hosted Windows standard-user job; run the integrated process-object, same-package and pipe probes under a non-administrator account.
- [x] Add a nonblocking Guardian IPC token bucket: five initial connection attempts, then one token per second; failed authentication consumes budget.
- [x] Fail closed and release the IPC service lock if rate-limiter evaluation fails.
- [x] Add seven session-policy tests, seven token-bucket tests, three service integration tests and two static launcher-order tests.
- [x] Verify final hosted run 48984011146: 13/13 jobs passed; 707 full-suite tests per Python matrix job; 10 explicit rate-limit tests; standard-user AppContainer job passed.
- [ ] Perform sustained/concurrent connection-flood, endpoint-squatting and service-responsiveness testing against a real restricted Guardian service.
- [ ] Implement and verify a separate, narrow Session 0-to-interactive-session launch path; the existing CreateProcessW path intentionally refuses Session 0.
- [ ] Complete real service installation/DACL, key custody, authenticated persistence, cross-process emergency controls, process containment, operation-specific cancellation and local Windows 11 acceptance before any production-readiness claim.


## 2026-12-14 — Session launch feasibility and safe boundary work

- [x] Reinspect current PR #9 source and F2/F7 owner approvals before choosing a session-launch direction.
- [x] Find and fix the AppContainer pipe resolver retaining the service caller's session when the API-returned path already contained a `Sessions\\N` prefix; always rebind to the expected Executor session and test Session 1 -> Session 9.
- [x] Verify that the pipe server checks the actual client session.
- [x] Correct the earlier overbroad claim: pipe namespace targeting exists; real cross-session service acceptance and process-instance binding do not.
- [x] Research official Windows API constraints for WTSQueryUserToken, CreateProcessW, CreateProcessAsUser and Session 0 services.
- [x] Reject LocalSystem/SeTcb or extra Guardian privileges as an unapproved shortcut.
- [x] Document the Guardian-owned client-token `CreateProcessAsUserW` candidate, exact token checks, privilege requirements, desktop ACL implications, and unverified AppContainer attribute combination in docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md.
- [x] Retain the user-session bootstrap only as a fallback; do not treat a broker-supplied PID or role claim as process identity.
- [x] Add proposed OPEN owner gate F8 without changing DECISIONS.md or any existing owner decision.
- [x] Add twelve synthetic/static/session-zero rejection tests and run them in the Windows CI matrix.
- [x] Verify hosted run 49186748208: 13/13 jobs passed; 719 full-suite tests per Python matrix job; standard-user AppContainer probe passed.
- [ ] Design an authenticated cross-session process-instance binding that resists same-user impersonation; PID/path/session/role claims alone are insufficient.
- [ ] Obtain owner decision on the F8 client-token launch privilege, task-scheduler/bootstrap fallback, and privileged-broker questions before implementing deployment or privileged launch code.
- [ ] Run real multi-session Windows 11 acceptance with the restricted Guardian service after the mechanism is reviewed and separately approved.
- [ ] Keep all protected operations disabled until the production Guardian acceptance matrix passes.

## 2026-12-14 — Delegated Guardian decisions and IPC teardown fix

- [x] Re-fetch PR #9, PR #10, current branch refs and hosted workflow evidence before editing.
- [x] Create isolated branch chatgpt/guardian-production-hardening from verified PR #9 head; keep PR #9, PR #10, chatgpt-work and main untouched.
- [x] Fix GuardianExecutorChannel native-handle lifetime race: prevent new I/O, count active send/receive operations, wait for both full-duplex operations to finish, then close the shared handle.
- [x] Add deterministic concurrent send/receive/close regression test.
- [x] Record delegated decisions for F3/F4/F5/F6/F8 and B1–B4 in DECISIONS.md §12. These decisions preserve the restricted Guardian service identity, prohibit privilege expansion, require WebAuthn, define operation-specific FREEZE policy, and keep all protected operations disabled.
- [x] Verify PR #11 code-validation run 49225223855: 13/13 hosted Windows jobs passed, including all 12 Python matrix jobs and the standard-user AppContainer probe. This validates code commit 1d6ae32581ea340ca1212ef7bbfe7b9d733909635c666180a5e9734b3cde747d; latest docs-head run 49225582868 was still pending at last check.
- [ ] Implement and test a Guardian-owned client-token launch prototype only if the existing restricted service token already satisfies all privilege/API preconditions; no privilege grants.
- [ ] Implement WebAuthn challenge/credential verification, trusted confirmation display and protected credential enrollment; fail closed until complete.
- [ ] Implement authenticated SQLite records plus protected monotonic anchor and crash-ordering tests; no automatic mismatch repair.
- [ ] Complete production service/DACL/SCM integration, real cross-session Windows 11 acceptance, full process/descendant evidence, and integrated same-user red-team.
- [ ] Assemble independent review bundle; no reviewer appointed yet.

**Current verdict: NOT PRODUCTION-READY.** Hosted CI is supplemental. No service install, elevation, privilege grant, local Windows 11 process experiment, protected action, real desktop/ERP action or merge occurred.


## 2026-12-14 — WebAuthn and authenticated persistence design

- [x] Research the Windows native WebAuthn API, assertion options, user-verification requirement and native assertion lifecycle against Microsoft documentation.
- [x] Specify nonce-bound RESUME/DISENGAGE challenges, exact transition/runtime/epoch binding, assertion verification, credential enrollment/revocation, no fallback and Windows 11 acceptance in docs/GUARDIAN_WEBAUTHN_DESIGN.md.
- [x] Research CNG/KSP provider options, TPM-backed Platform Crypto Provider, key security descriptors and persisted-key APIs.
- [x] Specify ECDSA P-256/SHA-256 record signatures, canonical record encoding, append-only audit chain, HKLM monotonic anchor, crash-ordering and fail-closed backup/recovery in docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md.
- [ ] Implement and test the CNG signing adapter, protected key ACL and authenticated SQLite schema.
- [ ] Implement and test the HKLM anchor adapter, atomic anchor update and crash-between-stores recovery.
- [ ] Implement WebAuthn enrollment, assertion verification, trusted UI and Guardian challenge consumption.
- [ ] Run Windows 11 acceptance on the owner's laptop; hosted CI alone is insufficient.


## 2026-12-14 — FREEZE classification enforcement and repository hygiene

- [x] Add an explicit GuardianOperationSpec.freeze_policy field. Missing classification defaults to OUTCOME_UNKNOWN.
- [x] Deny OUTCOME_UNKNOWN and unsupported cancellation classes at GuardianActionPolicy authorization.
- [x] Restrict the current GuardianActionGateway to CANCEL_BEFORE_SIDE_EFFECT until a real supervisor/evidence provider exists for the other classes.
- [x] Add tests for unclassified operations, invalid policy names and unsupported TERMINATE_AND_VERIFY/FINISH_TO_SAFE_POINT.
- [x] Add bounded value-suppressing credential scan script and a dedicated Windows CI job that scans tracked files and reachable Git history.
- [x] Add isolated synthetic redaction checks to the workflow; latest-head result must be verified before marking this subtask complete.
- [ ] Implement actual cancellation and operation-specific terminal evidence; the classification gate is not the cancellation mechanism.


## Scanner CI follow-up — still pending

- [x] Main bounded scan passed on Windows PowerShell 5.1 in run 49229338443.
- [ ] Get synthetic current-file/history detection and redaction test green on latest workflow head.
- [ ] Re-run/verify the final full workflow after the scanner harness correction.


## Latest scanner validation

- [x] Main bounded scan passed on Windows PowerShell 5.1; no selected-pattern matches in tracked files/reachable history (run 49229544108).
- [x] Synthetic fixture creation/tracking and exact allowlist were verified; current-file/history detection checks executed. The outer step exit-code handling was corrected.
- [x] Verify run 49229861365: 14/14 hosted jobs passed, including 724 full-suite tests per Python matrix job, standard-user AppContainer probe, Windows PowerShell 5.1 repository scan and PowerShell 7 synthetic detection/redaction tests.

## 2026-12-14 — Scanner allowlist removal follow-up

- [x] Re-review the scanner's synthetic-fixture exception after the earlier CI green run.
- [x] Remove the global synthetic-value allowlist: it could suppress a real occurrence of the exact allowlisted value in any tracked file or reachable commit.
- [x] Change the synthetic workflow fixture to start clean, then use the former allowlisted value as the positive test credential. The scanner must now flag it in the current tree and in history while suppressing the value itself.
- [ ] Verify a new hosted run for the scanner and full Guardian matrix on the exact latest branch head. Previous run 49229861365 predates this hardening and does not validate it.
- [ ] Continue Guardian P0 gates: real restricted SCM service and DACLs; Session 0 to interactive Executor binding; production key custody; WebAuthn; authenticated anti-rollback persistence; cross-process FREEZE/RESUME/DISENGAGE; complete descendant/process evidence; operation-specific cancellation; independent same-user red-team; owner Windows 11 acceptance.

The scanner remains a six-pattern bounded sweep, not a comprehensive secret/privacy audit. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.

## 2026-12-14 — Scanner history finding investigation

- [x] Run latest scanner/no-allowlist change in hosted CI: runs 49244685321, 49244874761 and 49245145455 all passed the 12 Python matrix jobs and standard-user AppContainer probe, but the repository-history scanner step failed.
- [x] Confirm current tracked-file scan reports no matches for the six configured patterns.
- [x] Confirm the history finding is an AWS-pattern match attributed to `.github/workflows/guardian-policy-tests.yml`; the scanner suppresses values and reports only pattern/path.
- [x] Add commit provenance to history findings and ensure the Git log format actually includes commit IDs (`--format='commit %H'`).
- [ ] Inspect the exact historical commit/line behind the AWS-shaped workflow match. Do not restore a global value allowlist. If it is a synthetic test fixture, use a narrowly scoped, auditable exception tied to the exact fixture provenance and add a negative test proving the same value elsewhere is still detected.
- [ ] Verify run 49245441557 on the latest scanner commit; its jobs were not yet available when this note was written.

The failure is not proof of a live credential. It is an unresolved historical pattern match and must be investigated, not silently suppressed. All other jobs in runs 49244685321, 49244874761 and 49245145455 completed successfully. Guardian remains NOT PRODUCTION-READY.

## 2026-12-14 — Scanner hardening verification checkpoint

- [x] Remove the global synthetic credential-value allowlist; current tracked-file scanning never exempts that value.
- [x] Identify the historical AWS-pattern matches as synthetic fixtures introduced in five reviewed immutable commits: three workflow-fixture commits and two temporary scanner-source commits. The exception is now limited to the AWS pattern in those exact commit/path pairs only; it cannot suppress the same value in current files, another path, another commit, or another credential pattern.
- [x] Keep the fixture value constructed from fragments in the current scanner source so the scanner does not match its own test metadata.
- [x] Run hosted scanner main sweep and isolated synthetic current-file/history detection plus redaction checks successfully in Actions run 49246407277.
- [ ] Finish the remaining 12-Python-matrix (3.11–3.14, three repetitions each) and standard-user AppContainer jobs in run 49246407277 before recording the whole workflow green.

The scanner is still a bounded six-pattern sweep, not a complete secret/privacy audit. Guardian remains NOT PRODUCTION-READY pending the production Guardian and Windows 11 acceptance gates.

## 2026-12-14 — Scanner and Guardian prototype CI green

- [x] Verify GitHub Actions run 49246407277 completed **14/14 jobs successfully** on the PR head containing the scanner allowlist removal and narrowly scoped historical-fixture exception.
- [x] Verify all 12 Windows Python matrix jobs (Python 3.11–3.14, three repetitions each) passed; each full suite passed **724 tests** (8,688 full-suite executions total).
- [x] Verify the dedicated standard-user AppContainer/process-object/pipe probe passed.
- [x] Verify the Windows PowerShell 5.1 tracked-file/reachable-history sweep passed and the PowerShell 7 synthetic current-file/history detection plus value-redaction checks passed.

This validates the tested hosted Windows Server 2025 prototype paths only. It does not validate the owner's Windows 11 installation, a real restricted SCM Guardian service, real Session 0 to interactive Executor transport, production key custody, WebAuthn enrollment/verification, authenticated anti-rollback persistence, production cross-process emergency controls, full descendant termination evidence, or same-user integrated red-team. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.


## 2026-12-14 — CI verification checkpoint

- [x] Verify latest Python 3.15 + repository-wide compile workflow head in Actions run [49248272984](https://github.com/thupra0/JARVIS/actions/runs/49248272984): **17/17 jobs passed**.
- [x] Verify 15 Windows Python matrix jobs cover Python 3.11, 3.12, 3.13, 3.14 and 3.15, three repetitions each.
- [x] Verify each Python 3.15 repetition passed focused tests, `python -m compileall -q .`, full unit suite, Job Object supervisor tests and AppContainer probes; run 1/3 log confirms 724 full-suite tests and OK.
- [x] Verify standard-user AppContainer probe and bounded credential sweep passed.
- [ ] Continue Guardian production P0 gates: real restricted SCM service and DACLs; Session 0 to interactive Executor binding; production key custody; WebAuthn; authenticated anti-rollback persistence; cross-process FREEZE/RESUME/DISENGAGE; complete descendant/process evidence; operation-specific cancellation; independent same-user red-team; owner Windows 11 acceptance.

Hosted CI does not equal owner Windows 11 acceptance. The scanner remains a six-pattern bounded sweep, not a comprehensive secret/privacy audit. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


## 2026-12-14 — Latest Guardian execution checkpoint: descendant drain + gateway red-team

### Completed
- [x] Make public Windows supervisor `terminate_all()` require Job Object drain verification via `QueryInformationJobObject(...BasicAccountingInformation)` and `ActiveProcesses == 0`.
- [x] Release retained process/thread handles before the Job Object accounting check; preserve exit-code results for later waits.
- [x] Latch shutdown-only mode and block new launches/resumes after termination begins.
- [x] Exercise a real Windows parent with four inherited child processes and verify the Job Object drains to zero.
- [x] Expand gateway bypass tests for channel authentication/direction, forged peer identity, malformed envelopes, schema/type confusion, principal binding and expired grants.
- [x] Verify run [49301735888](https://github.com/thupra0/JARVIS/actions/runs/49301735888): 17/17 hosted jobs passed. Python 3.15 run 1/3 passed repository-wide compile, 747 full-suite tests and 131 focused Guardian smoke tests.

### Next safe engineering work
1. Build a Guardian-owned launch ledger that captures exact process-instance identity and serializes launch acceptance with shutdown. Do not mark process-creation coverage complete until the CreateProcessW/JOB_LIST creator-death window is resolved.
2. Design a complete Windows Job Object + external-resource evidence provider, but never translate `ActiveProcesses == 0` into full DISENGAGED evidence by itself.
3. Continue authenticated persistence and WebAuthn implementation only behind deny-all defaults; do not enable resume/DISENGAGE without credential enrollment, assertion verification, trusted display, CNG key custody, HKLM anchor and Windows 11 acceptance.
4. Integrate actual restricted SCM service identity, service-object DACLs and cross-session authenticated IPC only after the offline launch/identity acceptance matrix is complete.
5. Keep the operation registry empty and protected actions disabled. Obtain owner Windows 11 acceptance and an explicitly appointed independent reviewer before any production enablement.

### Hard gates remain
- Real Guardian SCM service startup under `NT SERVICE\\JARVISGuardian`, restricted service SID and service-object DACL.
- Session 0 to interactive Executor named-pipe transport and actual authenticated service/client processes.
- CreateProcessW/JOB_LIST creator-death window, full launch ledger and process identity binding.
- Production CNG/TPM signing key, authenticated SQLite/audit chain and protected HKLM monotonic anchor.
- Windows WebAuthn enrollment, assertion parsing/verification, trusted display, cooldown and recovery.
- Cross-process FREEZE/RESUME/DISENGAGE and operation-specific cancellation/terminal evidence.
- Integrated same-user red-team, independent review and owner Windows 11 acceptance.

Hosted Windows Server CI is necessary evidence, not owner acceptance. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


## 2026-12-14 — Real AppContainer Guardian pipe E2E passed

### Completed
- [x] Launch a separate Python Executor inside a disposable AppContainer under a standard-user token.
- [x] Run the actual Guardian named-pipe service adapter, authenticated handshake, GuardianActionGateway, ExecutorGuardianClient and GuardianBoundExecutor across the process boundary.
- [x] Authenticate the actual AppContainer peer process instance before channel acceptance.
- [x] Complete one synthetic READ_ONLY operation exactly once.
- [x] Deny unknown operation, execute-without-grant, consumed-capability replay and forged completion; verify no extra handler invocation.
- [x] Verify pending grants and in-flight action state are empty after disconnect.
- [x] Latest run [49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895): 17/17 jobs passed; Python 3.15 full suite 747 tests, Guardian smoke 131 tests and repository-wide compile passed.

### Remaining next work
1. Replace the test-only service identity substitution with a real restricted SCM Guardian service, service SID and service-object DACL. No service installation is authorized yet.
2. Run the same E2E across Session 0 Guardian service to interactive AppContainer Executor; prove the cross-session pipe DACL, peer identity, server identity and reconnect lifecycle.
3. Replace the in-memory controller fixture with the production durable repository and authenticated anti-rollback/key custody path.
4. Add WebAuthn enrollment/assertion verification and trusted display; retain deny-all behavior until acceptance.
5. Wire the verified Job Object drain to a complete Guardian process-creation ledger and shutdown evidence. The creator-death window and out-of-job process coverage remain blockers.
6. Extend red-team to malicious same-user process behavior, endpoint squatting/races, handle duplication/theft, disconnect/restart, persistence rollback and resource exhaustion.
7. Obtain owner Windows 11 acceptance and independent security review.

This E2E proves the tested real-process/pipe/gateway flow only. It does not prove every possible unauthorized action is impossible across the production service boundary. Guardian remains NOT PRODUCTION-READY; protected actions remain disabled.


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


## 2026-12-14 — Immediate next Guardian work after generic launch hardening

- [ ] Validate latest branch CI for the generic PROC_THREAD_ATTRIBUTE_JOB_LIST launch change and inspect every failure, including Python 3.15 and the native Windows Job Object harness.
- [ ] If hosted tests pass, review the process-supervision API contract and decide whether the in-call creator-death uncertainty can be bounded by authoritative Windows documentation. If not, retain the explicit blocker; do not infer atomic rollback from finite trials.
- [ ] Implement the protected HKLM monotonic anchor and CNG/SQLite integration only as a fail-closed prototype with mocked tests first; production use remains blocked until key provisioning, ACL and Windows 11 acceptance.
- [ ] Implement Windows WebAuthn challenge/credential verification foundations only with a real trusted-display plan; do not enable RESUME or DISENGAGE until Windows 11 integration and same-user spoof testing pass.
- [ ] Build a restricted Guardian service host/installer only after the service identity, service DACL, pipe DACL, key/anchor ACL and startup-frozen acceptance matrix is complete. Do not install or elevate on the owner's machine.
- [ ] Continue integrated same-user bypass tests and maintain empty production operation registry.


## 2026-12-14 — CI result for creation-time Job Object launch hardening

- [x] Validate exact PR head in hosted run [49327878641](https://github.com/thupra0/JARVIS/actions/runs/49327878641): **17/17 jobs passed**.
- [x] Confirm all 15 Python matrix jobs (3.11–3.15, three repetitions each) passed the full suite (777 tests/job), focused Guardian smoke (132 tests/job), repository-wide compile, native Job Object adapter and failure-path harness.
- [x] Confirm Python 3.15 and all other matrix versions green; standard-user AppContainer E2E and bounded credential scan passed.
- [ ] Keep the unresolved in-call CreateProcessW creator-death case explicitly blocking production use until authoritative contract/recovery evidence exists.
- [ ] Continue with a separate offline prototype for the owner-selected CNG/SQLite/HKLM authenticated persistence integration and WebAuthn challenge/credential verification; do not activate any protected operation.
- [ ] Production service, cross-session process launch, independent review and owner Windows 11 acceptance remain mandatory.


## 2026-12-14 — WebAuthn challenge ledger follow-up

- [ ] Validate the new challenge ledger's 19 tests on all Python versions and in the focused Guardian smoke.
- [ ] Implement a native Windows WebAuthn API adapter with strict version/structure bounds, cancellation, memory cleanup, assertion parsing, credential allow-list, RP ID/origin and UP/UV/signature verification.
- [ ] Design and prove a trusted interactive confirmation display; WebAuthn's HWND UI parameter is not itself proof the user saw the exact transition details.
- [ ] Add protected credential enrollment/storage/revocation/recovery and durable cross-process attempt guard.
- [ ] Keep RESUME and DISENGAGE unavailable until native Windows 11 and same-user spoof/overlay acceptance passes.


## 2026-12-14 — Latest Guardian validation and remaining blockers

- [x] Verify challenge ledger and all current code in hosted run [49329994438](https://github.com/thupra0/JARVIS/actions/runs/49329994438): 17/17 jobs passed.
- [x] Focused Guardian smoke: 152 tests passed; Python 3.15 full suite: 797 tests; all Python 3.11–3.15 matrix repetitions passed.
- [ ] Implement native Windows WebAuthn assertion verifier and trusted confirmation display; no transition enablement until Windows 11 same-user spoof tests pass.
- [ ] Inspect actual restricted Guardian service token privileges for F8. CreateProcessAsUserW may require SeIncreaseQuotaPrivilege and SeAssignPrimaryTokenPrivilege; do not grant them. If absent, fail closed and seek a new owner architecture decision.
- [ ] Design the narrow per-session winsta0\default desktop/window-station DACL required for interactive launch; no ACL changes without a separate reviewed acceptance plan.
- [ ] Implement CNG ECDSA key provisioning, protected key ACL, authenticated SQLite integration and HKLM monotonic anchor with crash-ordering/recovery tests.
- [ ] Integrate process supervisor into GuardianController/service and prove complete process-creation coverage plus non-process resource evidence.
- [ ] Complete restricted SCM service DACL/startup/recovery, cross-session IPC, independent same-user review and owner Windows 11 acceptance.


- [ ] Validate the concurrent-verification cooldown race fix on all 3.11–3.15 CI jobs and focused Guardian smoke.


## 2026-12-14 — Latest verified state

- [x] Validate WebAuthn challenge ledger and concurrent cooldown race fix: hosted Windows run [49331947011](https://github.com/thupra0/JARVIS/actions/runs/49331947011), 17/17 jobs passed.
- [x] Python 3.11–3.15 matrix, three repetitions each; Python 3.15 focused smoke 153 and full suite 798; repository-wide compile and Windows harnesses passed.
- [ ] Native WebAuthn assertion verifier and credential lifecycle.
- [ ] Trusted interactive transaction display and same-user spoof/overlay acceptance.
- [ ] Durable cross-process attempt guard and GuardianController integration.
- [ ] Owner Windows 11 acceptance under the exact restricted Guardian service identity, including CreateProcessAsUserW privilege inventory and desktop ACL review.


## 2026-12-14 — CNG key ACL follow-up

- [x] Validate 11-test CNG principal-policy suite in all Python matrix jobs and focused Guardian smoke; run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294) passed 17/17.
- [ ] Determine the exact access-mask semantics for the Microsoft Platform Crypto Provider and any permitted Software KSP. Do not use generic file-object mapping as a substitute.
- [ ] On Windows 11, inspect the real key descriptor and verify actual access for the restricted Guardian service token and explicit maintenance token, including denial of same-user user SID access and no unauthorized DACL/owner/delete rights.
- [ ] Implement key provisioning with non-exportable ECDSA P-256 signing-only properties and a protected DACL only after the access-mask policy is authoritative.
- [ ] Integrate signed SQLite state/audit records and HKLM monotonic anchor with crash-consistency/recovery tests. Keep the current SQLite repository non-authoritative.


## 2026-12-14 — Latest verified code state

- [x] CNG key ACL principal-policy hardening: hosted run [49332742294](https://github.com/thupra0/JARVIS/actions/runs/49332742294), 17/17 jobs passed.
- [x] Python 3.11–3.15 matrix, three repetitions each; Python 3.15 focused smoke 164 and full suite 810; repository-wide compile and Windows harnesses passed.
- [ ] Determine and test provider-specific CNG key ACE access-mask semantics; verify actual service/maintenance token rights on Windows 11.
- [ ] Native WebAuthn assertion verifier, credential lifecycle, trusted transaction display and durable lockout.
- [ ] Integrate reviewed production components with GuardianController/service and complete owner Windows 11 same-user acceptance.


## 2026-12-14 — Authenticated SQLite adapter follow-up

- [x] Add signed SQLite state/audit repository with external monotonic-anchor CAS protocol and fail-closed startup/commit.
- [x] Add under-write-lock full snapshot re-verification, post-anchor readback, trigger-tamper detection, strict column types and bounded audit history.
- [x] Add concurrent-writer regression test.
- [ ] Validate latest persistence changes across Python 3.11–3.15 and focused Guardian smoke.
- [ ] Implement a real protected HKLM anchor store with DACL and atomic compare-and-swap.
- [ ] Integrate production CNG signer only after provider-specific access-mask policy and Windows 11 service/maintenance token tests.
- [ ] Add crash/power-loss, backup/restore and recovery acceptance; keep adapter out of GuardianController until those pass.


## 2026-12-14 — Authenticated SQLite validation complete; production persistence remains blocked

- [x] Validate latest repository code head in hosted run [49339805688](https://github.com/thupra0/JARVIS/actions/runs/49339805688): 17/17 jobs passed.
- [x] Focused Guardian smoke 212 tests; Python 3.15 full suite 859 tests; all Python 3.11–3.15 matrix repetitions passed.
- [ ] Implement a protected HKLM monotonic anchor with an actual cross-process atomic CAS primitive and exact service/maintenance DACL.
- [ ] Establish provider-specific CNG key ACE access-mask semantics; provision non-exportable signing key only after Windows 11 service/maintenance token validation.
- [ ] Add Windows 11 process-crash, power-loss, backup/restore and first-install/recovery acceptance.
- [ ] Integrate authenticated repository into GuardianController only after the above gates; current SQLite and authenticated reference adapters remain non-authoritative.


## 2026-12-14 — HKLM anchor adapter follow-up

- [x] Add pre-provisioned HKLM anchor adapter with random Global mutex and cross-process CAS.
- [x] Flush and read back anchor writes; fail closed on mutex, registry and cleanup errors.
- [x] Require dedicated maintenance NT SERVICE SID, excluding interactive user SID.
- [x] Add fake API and authenticated repository composition tests.
- [ ] Latest registry anchor validation passed in run 49339805688: 17/17 jobs, 212 focused smoke tests, 859 full-suite tests.
- [ ] Define exact registry/mutex ACE masks and add mask-aware descriptor verification.
- [ ] Owner-approved provisioning and Windows 11 acceptance with real Guardian/maintenance service tokens, crash/power-loss and recovery. No machine changes without explicit approval.
