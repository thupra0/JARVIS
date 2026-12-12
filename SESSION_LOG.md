## 2026-12-12 — AppContainer, IPC and Guardian gateway implementation continuation

- Added a Guardian-controlled AppContainer launch method to `WindowsJobSupervisor`. It uses an explicit process/thread DACL, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, `PROC_THREAD_ATTRIBUTE_JOB_LIST`, suspended creation and token/job verification before the initial thread is resumed. The child environment obtains `LOCALAPPDATA` from the AppContainer profile API and uses profile-local TEMP/TMP rather than the interactive user's temp directory.
- Corrected an initial same-user DACL finding: AppContainer identity alone did not prevent a normal process under the same user from reopening sensitive process rights. The explicit DACL probe now individually checks process and thread rights with SeDebug disabled.
- Narrowed the package SID ACE after recognizing that a same-role process would otherwise have GENERIC_ALL access to its peer. The package SID and OWNER RIGHTS now receive query/synchronize/read-control only; SYSTEM retains recovery access. A second same-role AppContainer worker supplies its token for an impersonated access-check probe. Sensitive opens must fail with ACCESS_DENIED.
- Added shared `ipc/` frame/HMAC modules and retained Executor import compatibility shims. Added a LOCAL named-pipe handshake that checks the client HELLO before token inspection, verifies the restricted Guardian service token at the client, verifies the exact AppContainer token at the server, then establishes a fresh connection-bound HMAC session with sequence/replay protection.
- Bound the Executor pipe peer to PID and process-creation FILETIME queried from the connected pipe handle after reverting client impersonation. The production acceptor refuses PID-less expectations. `WindowsJobSupervisor.appcontainer_peer_expectation()` obtains the identity from its retained process handle and the provisioned AppContainer role SID.
- Added `GuardianActionGateway` and per-connection capability revocation. It admits only the Guardian-owned READ_ONLY/IDEMPOTENT allowlist, issues and consumes one-use exact-action grants, crosses GuardianController's STARTED boundary, and leaves an action in-flight where terminal completion cannot be independently established. The default registry remains empty.
- Added `GuardianExecutorPipeService`, with bounded sessions, grant revocation on disconnect, current-process restricted Guardian service-token verification, and a factory that binds to a supervisor-owned Executor process instance.
- CI run [48952171382](https://github.com/thupra0/JARVIS/actions/runs/48952171382) passed 12/12 hosted Windows jobs across Python 3.11–3.14, three repetitions each, with the complete 596-test suite in every job. This is hosted prototype evidence only.
- Important limitation: the initial gateway's handler map is Guardian-owned and executes only its read-only handlers inside Guardian. It is not yet an Executor-side production action dispatcher. There is no SCM service installation/startup, protected role provisioning or long-term key custody, real Core/Executor client/worker runtime, cross-process FREEZE/RESUME, independent completion proof, or local Windows 11 rerun.
- The primary acceptance items stay open: real production component validation and proof that unauthorized actions cannot bypass Guardian. No production operation is enabled; no branch other than `chatgpt-work` was changed.

---

## 2026-12-12 — Explicit AppContainer process/thread DACL probe passes hosted Windows CI

- Hosted run 48946467523 passed 12/12 Windows jobs across Python 3.11–3.14, three repetitions each.
- The probe disables `SeDebugPrivilege`, launches suspended Core/Executor AppContainer children with explicit process and thread DACLs, assigns each to a kill-on-job-close cleanup job, closes the original full-access process/thread creation handles, and tests each sensitive process/thread access right separately.
- Every tested direct same-user `OpenProcess` and `OpenThread` request was denied for both roles. This is a positive result for this specific DACL prototype, not proof of complete same-user isolation or production Guardian enforcement.
- Still open: local Windows 11 rerun; Guardian service-SID access in the process DACL; handle theft/inheritance/duplication from the real Guardian service; cross-role attacker code; production launch integration; authenticated IPC and zero-side-effect authorization bypass tests.

## 2026-12-12 — Red-team discovery: AppContainer process DACL is not isolated by default

- Hosted Windows run 48946114227 failed because the standard-user harness reopened an AppContainer child with sensitive process access. Follow-up run 48946176548 specifically reproduced `PROCESS_CREATE_THREAD`.
- The default process/thread DACL follows the creator's primary token. A distinct AppContainer token does not, by itself, prove that a same-user process cannot open the child process object.
- Updated the prototype probe to experiment with explicit process and thread DACLs, AppContainer package-SID/SYSTEM access, and an OWNER RIGHTS ACE that limits the creator/owner. Creation handles are closed before the attacker attempts each sensitive process/thread right.
- This mitigation is experimental. It has not yet passed hosted/local Windows tests, is not integrated into the production Guardian launcher, omits Guardian service-SID process access, and does not test handle theft from the real Guardian service. No security checkbox is marked complete.

## 2026-12-12 — Add same-user AppContainer process-object access probe

- Added a Windows-only probe that launches suspended harmless whoami children in distinct Core/Executor AppContainers, checks package SID and Low integrity, then attempts fresh same-user `OpenProcess` with combined memory/thread/handle/terminate/suspend/set-information rights.
- The probe requires Windows `ERROR_ACCESS_DENIED`; unexpected errors are inconclusive failures. Original creation handles are used only for cleanup.
- Added the probe to the hosted Windows Python 3.11–3.14 CI matrix. It does not prove cross-role attacker resistance, inherited/duplicated handle safety, every injection path, Guardian IPC or real action authorization. The full Guardian bypass-proof item remains open.

## 2026-12-12 — AppContainer prototype CI path and first hosted evidence

- Added the Windows identity harness directory to both push and pull-request path filters; before this, changes isolated to `tools/windows_identity_harness/**` would not reliably trigger the safety workflow.
- Hosted Windows Actions run 48945724410 passed 12/12 jobs across Python 3.11–3.14, three repetitions each. The disposable AppContainer probe passed in the matrix and observed distinct Core/Executor package SIDs at Low integrity.
- This is evidence only for distinct AppContainer token identities and integrity levels on hosted Windows runners. The probe explicitly does not test process DACLs, cross-role `OpenProcess` denial, IPC ACLs or broker security. It is not proof of same-user malware isolation.
- No local machine settings, installed services, production IPC or real automation were changed. Production readiness remains NOT READY.

## 2026-12-12 — Owner-delegated Core/Executor identity prototype selection

- The owner explicitly delegated selection of the safest engineering direction. Selected distinct AppContainer identities for Core and Executor as the first prototype; Guardian remains the already-approved restricted `NT SERVICE\\JARVISGuardian` service.
- Recorded the bounded prototype decision in OWNER_REVIEW.md §F7 and docs/IPC_ROLE_IDENTITY_OPTIONS.md.
- Reviewed the existing `tools/windows_identity_harness/appcontainer_probe.py`: it launches harmless processes under two AppContainer profiles and verifies distinct package SIDs plus Low integrity. It does not test cross-role process/handle access, same-user malware resistance, Guardian service identity, authenticated IPC or desktop automation compatibility.
- The decision authorizes harmless disposable probes and synthetic tests only. No service installation, elevation, production deployment, real automation, ERP access or system-wide security changes are authorized.
- Acceptance requires negative OS-level access tests, process DACL/handle/launch-race review, mutual IPC authentication, replay and role-confusion tests, capability/compatibility review, and local Windows 11 adversarial evidence. Keep protected operation registries empty until these gates pass.
- No other branch was modified. Operational readiness remains NOT READY.

# JARVIS — Major Session Log

A concise chronology of major changes and handoffs. This is not a transcript; detailed requirements remain in source documents.

## 2026-12-12 — Guardian deployment decision reconciliation
- Recorded the owner's approved Guardian-only runtime/deployment model: restricted `NT SERVICE\\JARVISGuardian` identity; one-time administrator approval for initial installation/configuration; FROZEN restart recovery; owner-authorized maintenance through a separate narrowly scoped elevated process with audit trail; explicit owner approval for uninstall.
- Clarified that the approval does not select a Core/Executor identity mechanism, authorize three Windows services, or approve AppContainer as a role identity.
- Reconciled OWNER_REVIEW.md §F2, DECISIONS.md §10–11, the Windows identity ADR, the Core/Executor identity options and project status. Existing prototype helpers and hosted CI are not service-installation or same-user isolation evidence.
- No runtime code, installed service, DACL or local machine configuration was changed. The operational verdict remains NOT READY.

## 2026-12-12 — Restrict service mutation helpers to Guardian
- Narrowed the Windows service-SID configuration and service-control DACL mutation helpers to `JARVISGuardian` only, matching the owner-approved Guardian deployment model.
- Explicitly reject `JARVISCore` and `JARVISExecutor` in both mutating helpers; their identity architecture remains undecided. Read-only service SID inspection remains generic.
- Added platform-independent tests proving the rejected names fail before any Windows API call and that `JARVISGuardian` passes the allowlist gate without touching the host service manager.
- No installed service or Windows service configuration was changed. Hosted Windows CI is required to validate this code change; local Windows 11 validation remains outstanding.

## 2026-12-12 — Fix Guardian service status-query access mask
- Static review found that `configure_jarvis_service_sid_restricted` called `QueryServiceStatus` on a handle opened without `SERVICE_QUERY_STATUS`; the API could reject the query with access denied.
- Added `SERVICE_QUERY_STATUS` to the requested service access mask.
- Added a platform-independent regression test that intercepts `OpenServiceW`, asserts the exact access mask and confirms no service configuration change is attempted by the test.
- No Windows service was opened or modified during this test. Hosted Windows CI and local Windows 11 validation remain required.

## 2026-12-12 — CI caught missing test-fixture import
- The first hosted run of the service access-mask regression test failed before exercising the assertion because the test used `Mock` without importing it.
- Added the missing standard-library `unittest.mock.Mock` import. This was a test-fixture error, not a product-code failure; the full Windows matrix is rerun on the follow-up commit.

## 2026-12-12 — Reconcile red-team and readiness docs with current Guardian decision
- Corrected RT-27/RT-30: Guardian's restricted service identity/deployment model is approved; Core/Executor identity, a three-service topology and broker architecture are not.
- Corrected RT-32: service mutation helpers are Guardian-only. Explicitly documented that the existing SYSTEM/Administrators DACL grants broad administrator service-object rights and does not yet satisfy the owner's narrowly scoped maintenance-process boundary.
- Added a current readiness-matrix section superseding stale 2026-12-11 snapshots, recording the owner-approved FROZEN crash recovery and owner-authorized maintenance rules.
- Reconfirmed that no JARVIS service is installed or modified and production remains NOT READY pending service/process DACL, same-user attack-denial, IPC integration and local Windows 11 evidence.

## 2026-12-12 — Add client-side named-pipe server identity verification primitive
- Added `inspect_named_pipe_service_server()` and `verify_named_pipe_service_server()`: query the server PID from the connected pipe handle, open the process with `PROCESS_QUERY_LIMITED_INFORMATION`, open its token with `TOKEN_QUERY`, and verify the expected restricted virtual service SID in TokenUser, enabled TokenGroups and TokenRestrictedSids.
- Authorization is based on the opened OS token, not a caller-supplied PID or a protocol role string. The returned PID is diagnostic only. Process and token handles are closed on every path.
- Added tests for valid Guardian service identity, wrong service identity and invalid pipe handles. Updated RT-31/readiness docs to distinguish the new primitive from production connection integration and cryptographic authentication.
- The verifier is not wired into a client lifecycle yet. Real service token/process DACL access, protected key provisioning, authenticated dispatch and local Windows 11 verification remain open.

## 2026-12-12 — Gate client pipe handles on Guardian server identity
- Added `open_verified_guardian_named_pipe_client()`: it opens the local Guardian pipe, verifies the server process token against the provisioned Guardian service SID, and returns the handle only after successful verification.
- If server identity verification fails, the helper closes the client pipe handle before propagating the failure; a close failure is surfaced as a separate fail-closed error.
- Updated the RT-31/readiness records to distinguish this verified reference opener from a production Core/client lifecycle. The raw opener remains a low-level primitive and must not be used where server authentication is required.
- Added mocked tests for successful gated open and failure teardown. Hosted Windows CI is required; actual service process-token access remains unverified.

## 2026-12-12 — Update static boundary for query-only pipe server inspection
- The first hosted run after adding client-side server-token inspection exposed an outdated static assertion that prohibited every `OpenProcess` call.
- Narrowed the assertion: the adapter must obtain the server PID from the connected pipe handle, make exactly one `OpenProcess` call, and request only `PROCESS_QUERY_LIMITED_INFORMATION` for that pipe-derived PID. Client PID claims remain forbidden.
- This updates the security test to match the new OS-token verification primitive without allowing VM, thread, duplication or termination rights.

## 2026-12-12 — Add native Windows named-pipe server-token test
- Added a Windows-only integration test that creates a local message pipe, connects a real client handle, and calls `inspect_named_pipe_service_server()`.
- The test asserts that the server PID comes from the connected pipe handle and matches the creating process, and that the server process token yields a syntactically valid user SID.
- The test uses test-only Authenticated Users / Everyone DACL entries; it does not install a JARVIS service or claim the real Guardian service DACL is correct.

## 2026-12-12 — Bound Windows token and SID inputs
- Added a 1 MiB maximum for OS-reported token-information buffer allocation before memory allocation.
- Bounded service identity expectation SID strings to 184 characters; converted token SID strings are now length- and syntax-checked.
- AppContainer peer expectations now require the `S-1-15-2-` AppContainer SID authority, not merely any syntactically valid Windows SID.
- Added regression tests for oversized service SIDs, wrong AppContainer SID authority and oversized token metadata.

## 2026-12-12 — Correct oversized token-buffer test fixture
- Hosted CI showed the oversized-size test fixture did not update the ctypes DWORD passed by reference, so the test failed at the earlier zero-size guard rather than exercising the 1 MiB cap.
- Corrected the test to set the actual ctypes object referenced by the pointer. Production code was not changed for this test-fixture failure.

## 2026-12-12 — Disable over-broad Guardian service DACL mutation
- The existing service DACL helper granted GENERIC_ALL to SYSTEM and the broad local Administrators group. That did not meet the owner's separate narrowly scoped elevated maintenance-process boundary.
- Disabled DACL mutation pending selection and protected provisioning of a dedicated maintenance principal and its exact service-control rights. The helper now fails closed with `MAINTENANCE_PRINCIPAL_NOT_CONFIGURED` and does not call the Windows API.
- Kept Guardian service-SID configuration enabled for the owner-approved Guardian service only. Core/Executor service names remain rejected.
- Updated tests, project status and RT-32/readiness docs. No service DACL was modified on any machine.

## 2026-12-12 — Make token-size cap test deterministic
- Replaced the brittle mocked ctypes-by-reference test with a pure bounded-size validator used by the actual token-buffer allocation path.
- The regression now directly covers zero, negative, non-integer, maximum accepted and over-limit sizes without relying on ctypes mock pointer semantics.

## 2026-12-12 — Verify Guardian service account and own-process type before SID restriction
- Added bounded `QueryServiceConfigW` inspection before applying `SERVICE_SID_TYPE_RESTRICTED`.
- Guardian SID configuration now requires exact `SERVICE_WIN32_OWN_PROCESS` and `NT SERVICE\\JARVISGuardian` start account. Shared-process, interactive, LocalSystem/other account and malformed configurations fail closed before `ChangeServiceConfig2W`.
- Added pure regression tests for valid and rejected service configurations and a static boundary assertion.
- This follows Windows service-SID semantics: restricted service SIDs are added to the process token's restricted SID list, and every service sharing that process must also be restricted. Guardian therefore must own its process. No service was installed or modified.

## 2026-12-12 — Native test for QueryServiceConfigW structure parsing
- Added a Windows-only test that opens the built-in EventLog service read-only and exercises the new bounded `QueryServiceConfigW` parser against a real service configuration.
- The test confirms the returned service type is a supported own/share-process type and that a non-empty start-account string is parsed. It does not modify EventLog or any JARVIS service.

## 2026-12-12 — Prove invalid Guardian service configuration blocks SID mutation
- Added an integration-seam regression test that supplies shared-process and wrong-account service configurations to the Guardian SID configurator.
- Both cases must fail before service status queries or `ChangeServiceConfig2W`; the mocked service handles must still be closed.
- This verifies the configuration gate is on the actual mutation path, not merely a standalone validator.

## 2026-12-12 — Correct Windows identity module security-scope documentation
- Corrected the module overview: service DACL inspection remains available, but DACL mutation is disabled pending the approved narrow maintenance principal. The previous overview incorrectly said the module both applied and refused DACL changes.
- Reaffirmed that named-pipe and token helpers are primitives, not an integrated production IPC boundary.

## 2026-12-12 — Type-check both named-pipe DACL principals
- Tightened the pipe SDDL builder: the server principal must be a bounded NT SERVICE SID (`S-1-5-80-...`), and the client principal must be a bounded AppContainer SID (`S-1-15-2-...`).
- This prevents callers from accidentally constructing an ACL with an ordinary user/group SID or swapping role classes while still passing generic SID syntax validation.
- Added negative tests for wrong SID authorities and malformed AppContainer prefixes.

## 2026-12-12 — Keep production pipe ACL strict while isolating native test setup
- The first strict-SID CI run exposed native integration tests that intentionally used Authenticated Users/Everyone SIDs to let the CI process connect. Those fixtures were incompatible with the production-only NT SERVICE/AppContainer SID contract.
- Kept production SDDL validation strict. Native pipe identity/handshake tests now create an ephemeral test pipe using the test process default DACL; they no longer route broad test identities through the production ACL builder.
- Relaxed the AppContainer SID syntax check to allow the valid prefix plus one or more numeric subauthorities, consistent with the broader existing expectation validator. Role authority remains enforced.

## 2026-12-12 — Validate strict named-pipe ACL principal typing on Windows
- Latest commit `98b81434d6c42d0ac7437f386ddbb218d7e9f4d721b38bed7f4af8c60f650295` passed hosted Windows CI: 12/12 jobs, Python 3.11–3.14, three repetitions per version.
- The first strict-SID run failed because native integration tests deliberately used broad test SIDs. Those tests now use isolated ephemeral pipes with the test process default DACL; production SDDL generation remains strict.
- CI exercises full unit suite, pipe peer identity contract, Guardian smoke/static checks, Job Object supervisor tests, AppContainer probe and IPC framing tests.
- Hosted CI is not local laptop validation and does not prove installed service identities or same-user malware resistance.

## 2026-12-08 — Preliminary independent static security audit
- Fetched the current chatgpt-work branch tip before writing; reviewed source baseline 275b28af4d330a25023ffd3914e3a330ae128f197914aec3b11f19b1a7f9fa9e.
- Directly inspected PROJECT_RULES.md, DECISIONS.md, guardian/state.py, guardian/transitions.py, tests/test_guardian_transitions.py, docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md and docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md.
- Added docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md in commit 64b13837022a62b3ea54688b16d2ecf44a4f0f6f2c73533cde559ac9728b6e41.
- Main conclusion: not ready for production execution, process supervision or real ERP automation. Findings are readiness blockers/design gaps, not demonstrated runtime exploits.
- Key findings: no enforcing GuardianController/authenticated IPC in reviewed implementation; no typed shutdown evidence model; crash-safe persistence/startup semantics unresolved; process launch/containment race remains a blocker; ERP integration remains design-only; transition predicate's booleans are assertions, not proof.
- Positive controls: immutable transition mapping, strict enum/exact-bool validation, exhaustive guard-combination tests, irreversible DISENGAGING, explicit fail-closed owner decisions, and clear synthetic-only browser boundaries.
- No tests were run, no process experiments were run, no ERP was accessed, no code behaviour changed, and no merge to main occurred.
- Scope limitation: full Windows Job Object harness plan, full Windows spike, complete repository configuration/history and dependency pipeline remain to be reviewed.

## 2026-12-08 — Continuity system
- Owner instructed ChatGPT to maintain durable project continuity documents proactively and update them after major changes.
- Inspected chatgpt-work TASK_BOARD.md and DECISIONS.md before writing.
- Verified Gemini brief correction commit c6e563a86cc905f750dfdc7513200409ca13f3983fd8d2990b2c9397f86e1f7f exists.
- Created PROJECT_STATUS.md, SESSION_LOG.md and NEXT_ACTIONS.md; added the continuity rule to TASK_BOARD.md.
- Documentation-only change. No application code, Guardian behavior, browser integration or process supervision changed. No tests run. No merge to main.

## 2026-12-08 — Gemini package handoff
- Owner ran Create-JARVIS-Gemini-Package.ps1 using a process-scoped PowerShell execution-policy bypass.
- Owner terminal reported ZIP created and inventory verified: 12 chatgpt-work source files, 1 claude-work harness plan, 1 supplemental brief, 1 provenance README.
- Owner located archive: C:\Users\hp\Desktop\JARVIS-Gemini-RedTeam-Package.zip.
- Gemini later reported it could read only 4 of 13 source files and did not complete the full review.
- Smaller review batches are planned; no split archives have yet been created.

## 2026-12-08 — Public repository audit (limited)
- Repository visibility confirmed public.
- Selected current-file pattern scans found no credential-pattern matches in files inspected; comprehensive all-branch/all-history scanning was not completed.
- Existing commit metadata exposes the owner's personal email.
- Branch protection was reported disabled on all four branches at that time.
- No history rewrite, protection change or visibility change was made.

## 2026-12-08 — Design and security work
- Added browser/school-ERP workflow contract as design-only; no live ERP access or integration.
- Updated architecture, task board, owner review and security review with browser boundaries and pilot gates.
- Added Guardian process-supervision contract as a design draft, not an implemented controller.
- Revised Windows Job Object harness plan on claude-work in a one-time authorized documentation change. No harness code or Windows process experiments were run.
- Added one-off read-only Gemini red-team brief.
- Corrected its primary snapshot to chatgpt-work:d28cbac2844cb3b9f70d6e5aa1dc9ecf87562a353260db84bb9c68e759690ad7 in commit c6e563a86cc905f750dfdc7513200409ca13f3983fd8d2990b2c9397f86e1f7f.

## 2026-12-08 — Earlier foundations
- Guardian pure state and transition-policy foundation and unit tests added on chatgpt-work.
- Owner reports expanded 17-test suite passed on Windows; owner-supplied evidence unless independently reproduced.
- Owner approved harness planning defaults only: folder, external runtime-results directory, base Python default and Windows 11 initial target. Execution stages and optional/race tests remain separately unapproved.
- Owner-approved FREEZE/DISENGAGE semantics recorded in DECISIONS.md.

## Logging rule
Append an entry for every major architecture/design change, owner decision, review result, implementation milestone, test result, release/merge or material blocker. Include exact branch/commit when known and distinguish verified evidence from owner-reported evidence.

## 2026-12-08 — Supplemental Windows supervision audit
- Inspected the full 147-line chatgpt-work Windows process-supervision spike and full 785-line claude-work Job Object harness plan.
- Added JARVIS-AUD-008 to the independent audit: two different optional test scenarios share T07-5 in §11 (harness plan lines 572–573), creating ambiguous approval and result traceability.
- Confirmed the process-handle ownership wording requires retaining the original handle through verification; no issue there.
- Confirmed the plan explicitly treats incomplete descendant/launch evidence as INCONCLUSIVE and labels implementation snippets illustrative/not run.
- No claude-work edits, harness implementation, local-machine inspection or process experiments were performed.


## 2026-12-08 — Repository quality and governance pass
- Enumerated the complete current `chatgpt-work` Git tree via GitHub API (24 entries; no truncation). No prior Actions workflow, dependency manifest, packaging metadata, linter configuration or project-level test config was present.
- Added `.github/workflows/guardian-policy-tests.yml`: Windows hosted runners, Python 3.11/3.12/3.13, read-only contents permission, five-minute job timeout, superseded-run cancellation.
- Added `docs/REQUIREMENTS_TRACEABILITY.md` mapping Guardian/browser/privacy requirements to current code, tests, and implementation gaps.
- Updated README with the standard-library test command and clear project readiness boundaries.
- Added repository governance/privacy findings to the independent audit and SECURITY_REVIEW: all four branches unprotected; public commit metadata exposes a personal author email.
- No branch protection changes or history rewrite were performed. Those require owner approval; recommend noreply identity for future local commits.
- First CI runs were pending/in progress at last poll. No test pass is claimed yet.
- No dependencies added; current tests use only Python standard library. No Windows process experiments or ERP access.


## 2026-12-08 — CI failures fixed and matrix verified
- First hosted attempt failed during checkout: GitHub runner could not fetch the event SHA directly. Changed checkout to fetch branch refs (`fetch-depth: 0`) and pinned checkout v7.0.1/setup-python v7.1.0 to immutable commit SHAs.
- Second attempt checked out successfully but unittest discovery failed because tests/ lacked a package marker. Added empty `tests/__init__.py`.
- Successful run 48040597030 on commit 9e57c34a9bbff08b6e4fbe9212c30336f2cb4dee1396b620062a985cd98b7b4d: 17/17 passed on Python 3.11, 3.12 and 3.13, hosted Windows Server 2025.
- Added CI validation and limitations to the independent audit, SECURITY_REVIEW and requirements traceability matrix.
- Bounded regex scan of 24 current tracked text files returned no matches for selected common key/token/credential patterns; not a full history/binary/entropy scan.
- Compared main and chatgpt-work: branch was 124 ahead/5 behind at comparison. Synced only the owner-approved current PROJECT_INSCRIPTION.md content; .gitignore was already identical. PROJECT_RULES differs intentionally; no merge/rebase/cherry-pick and no main modification.


## 2026-12-08 — Guardian IPC threat model
- Added `docs/GUARDIAN_IPC_THREAT_MODEL.md` as a transport-neutral design draft before any IPC implementation.
- Covered client role separation, Guardian-only authority, exact-action one-use capabilities, freshness/replay protection, runtime state epochs, FREEZE/DISENGAGE race handling, Windows endpoint identity/ACLs, same-user threat limits, bounded parsing/queues and abuse-case tests.
- Clarified architecture wording so Executor's user-requested computer actions are distinct from Guardian's narrow JARVIS component/worker supervision authority.
- Linked the threat model from README and requirements traceability; updated security review and independent audit.
- No IPC transport selected and no controller, server, client, token scheme or process launcher implemented.


## 2026-12-08 — CI path filtering
- Added push/PR path filters to `.github/workflows/guardian-policy-tests.yml` for Guardian source, tests and workflow changes only; manual dispatch remains available.
- Reason: documentation-only commits were creating redundant workflow runs and repeatedly cancelling earlier jobs during the documentation-heavy audit.
- Updated the requirements matrix, independent audit and security review. A new hosted run was triggered for the workflow change; it remains pending validation at this log entry.


## 2026-12-08 — Safety-focused PR template
- Added `.github/pull_request_template.md` to require exact source scope, implementation-vs-design status, test evidence, security impact, owner gates, rollback and reviewer checks.
- No PR was created and no merge was performed.


## 2026-12-08 — Final CI workflow verification
- Path-filtered workflow run 48041670986 passed on commit ec4acd62e9ca1e3a23c7892a5274a3a96cf698b4fdb19142736f27fa8ce59543.
- All 3 Windows Server 2025 jobs succeeded; Python 3.11, 3.12 and 3.13 each passed all 17 tests.
- Verified immutable action pins, branch-ref checkout and code/test-only path filters.
- Updated independent audit, security review and requirements traceability with the run evidence.


## 2026-12-08 — IPC protocol refinement
- Strengthened the IPC draft with mutual endpoint identity, atomic one-use authorization consumption before side effects, duplicate-request non-reexecution and fail-closed uncertain-outcome handling.
- Added owner-review gates for same-user attacker scope, least-privilege Guardian process model, transport/server identity, capability semantics and authentication/confirmation UI.
- Updated independent audit and security review. No transport selected and no implementation added.


## 2026-12-08 — Branch divergence recheck
- At parent commit `0cf2a74fe8ae31748d1db2846dd940dde7581fa7663bea2b16628a4d83cdfa44`, GitHub reported chatgpt-work 172 ahead / 5 behind main.
- The five main-only commits concern collaboration rules, gitignore and inscription updates. gitignore content is identical; current owner-approved inscription content was copied to chatgpt-work. Project rules intentionally differ because chatgpt-work has stronger reviewer-selection and branch-scope rules.
- No broad sync, merge, rebase, force-push or main change was performed. Future integration needs explicit review and an owner-approved plan.


## 2026-12-08 — Gemini review batch tooling
- Added `tools/Create-JARVIS-Gemini-Review-Batches.ps1` and `docs/GEMINI_REVIEW_BATCHES.md` to address Gemini's earlier partial ZIP access.
- Script pins chatgpt-work snapshot `27e015b0624664badffa0177005280c54ad8d96e3b0e36898aae4c334fe6df19` and Claude harness plan `482874f9c61972f0fc76303fa09b6f5419cdc8c0c7f3fe2576d9c51d35316e47`; it creates three archives with per-file SHA-256 provenance and verifies ZIP inventory.
- The script writes to a new timestamped Desktop folder, does not touch the original ZIP, does not modify the local Git repository, and uses no credentials.
- Added a Windows PowerShell parser check to CI, triggered for `tools/**` changes. Current workflow run is pending; script has not been executed and ZIP behaviour is not yet locally verified.


## 2026-12-08 — Gemini batch script syntax verified
- GitHub Actions run 48043203542 parsed `tools/Create-JARVIS-Gemini-Review-Batches.ps1` successfully using PowerShell 7 on Windows Server 2025.
- The same run passed all 17 Guardian policy tests on Python 3.11, 3.12 and 3.13.
- This did not execute the script or verify its downloads/ZIP creation on Windows PowerShell 5.1. Owner-local execution remains required.

## 2026-12-08 — Gemini batch builder runtime smoke test
- Run 48043681363 executed `tools/Create-JARVIS-Gemini-Review-Batches.ps1` via `powershell.exe` (Windows PowerShell 5.1) on a GitHub-hosted Windows Server 2025 runner.
- It downloaded pinned sources, created three archives, generated SHA-256 manifests and verified inventory: 9 governance files, 7 Guardian/supervision files, 6 browser/IPC/audit files.
- The same run passed 17 Guardian tests on Python 3.11, 3.12 and 3.13.
- This validates the script on hosted PS 5.1; it did not place archives on the owner's local machine. Local execution remains needed to create the files for Gemini upload.


## 2026-12-08 — Antigravity second-pass remediation

- Reconciled the Antigravity second-pass findings in `docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md`; calibrated conditional/theoretical findings and corrected the audit's independence wording.
- Split deterministic Guardian policy CI from the network-dependent review-batch tooling workflow. Guardian matrix run 48116070541 succeeded.
- Hardened the PowerShell review-batch builder: per-segment URL encoding, explicit intentional-empty-file allowance for `tests/__init__.py`, non-empty checks for all other downloads, duplicate/inventory checks, entry-length checks and SHA-256 read-back verification.
- CI initially exposed two real compatibility issues: the expected empty `tests/__init__.py` marker and Windows PowerShell ZIP entry separator differences. Both were corrected based on hosted Windows PowerShell 5.1 logs.
- Final batch-tooling run 48117016999 succeeded on Windows Server 2025 / Windows PowerShell 5.1. It created and verified all three archives (9 governance, 7 Guardian/supervision, 6 browser/IPC/audit source files); each archive passed inventory, length and SHA-256 read-back checks.
- Added `docs/IPC_ROLE_IDENTITY_OPTIONS.md` and `docs/EXECUTOR_INPUT_BOUNDARY.md`; both are design documents only and do not select an owner policy or implement enforcement.
- Added OWNER_REVIEW.md §F6 for in-flight FREEZE cancellation/containment. The authorization gate must close immediately; operation-specific cancellation remains open.
- Updated TASK_BOARD.md, NEXT_ACTIONS.md and PROJECT_STATUS.md to remove stale evidence/status claims.
- Current branch head after the recorded status/queue updates is tracked by the live `chatgpt-work` ref. No changes to `main`, `claude-work` or `gemini-work`; no merge, rebase, force-push, history rewrite, branch-protection change, Windows Job Object experiment or ERP access.
- CI verification is hosted Windows Server 2025 evidence only. The owner-local Windows 11 run and local archive creation/upload remain separate.


## 2026-12-08 — Final TLS hardening verification

- Changed the review-batch downloader to require TLS 1.2 explicitly rather than OR-ing TLS 1.2 with any legacy protocol flags already enabled.
- Hosted Windows PowerShell 5.1 workflow run 48117410771 passed after the change. Parsing and all three archive smoke tests succeeded.
- No other branch or repository settings were changed.

## 2026-12-08 — Guardian controller core implemented

- Added `guardian/contracts.py` with typed persistence/audit, authorization, action-registry, process-identity and shutdown-evidence contracts.
- Added `guardian/controller.py`: one-lock state ownership, monotonically increasing state epoch, fail-closed startup, immediate/idempotent FREEZE, verifier-gated resume/DISENGAGE, bounded metadata-only action queue, stale-challenge rejection and typed shutdown finalization.
- Added `guardian/unavailable.py` and exported `create_disabled_guardian_controller()` as the safe default. It remains FROZEN, has no durable state, zero queue capacity, denies human authentication and cannot verify shutdown.
- Added `tests/test_guardian_controller.py` and `tests/test_guardian_unavailable.py`; coverage includes startup recovery, persistence failures, freeze/disengage races, queue bounds/cancellation, in-flight actions, malformed/stale evidence and disabled default behaviour.
- Added `docs/GUARDIAN_CONTROLLER_IMPLEMENTATION.md`; updated ARCHITECTURE.md, README.md, REQUIREMENTS_TRACEABILITY.md, TASK_BOARD.md, NEXT_ACTIONS.md and PROJECT_STATUS.md.
- Hosted run 48123111382 passed 59 tests on Python 3.11, 3.12 and 3.13 on Windows Server 2025 (177 total executions). Tests use in-memory fake adapters only.
- No durable repository, human authentication UI, IPC, one-use Executor grant ledger, action dispatcher, Windows process launcher/Job Object supervisor or live shutdown evidence provider exists. The controller is not operational for desktop automation.
- No Windows 11 local test, Job Object experiment, real ERP access, merge or changes to main/claude-work/gemini-work were performed.

## 2026-12-08 — Guardian graceful shutdown and SQLite storage candidate

- Added `ShutdownCoordinator` / `ShutdownStartDecision` contracts. After DISENGAGE is confirmed and DISENGAGING is committed, the controller sends a nonblocking idempotent graceful-stop request. Verification refuses to proceed until coordinator acceptance. Coordinator failures keep the controller DISENGAGING and can be retried.
- The coordinator contract does not force-terminate processes, choose timeout/escalation policy, or decide cancellation/rollback of already-started user actions.
- Added `guardian/sqlite_repository.py`: explicit FROZEN first-install, versioned schema/application identity, transactional state+audit commit, revision CAS, epoch fencing, quick-check and bounded audit read.
- Added repository and controller integration tests. Identified and fixed a startup epoch-fencing rule bug and a failed-connect SQLite handle leak using hosted Windows CI.
- Added `docs/GUARDIAN_STORAGE_DESIGN.md` documenting the SQLite candidate and explicitly stating its missing cryptographic integrity, anti-rollback, DPAPI/key custody, Windows ACL, backup and recovery guarantees.
- Hosted run 48125217096 passed 81 tests on Python 3.11, 3.12 and 3.13 on Windows Server 2025 (243 test executions). Tests use fake adapters for authentication, notification and process evidence.
- SQLite remains a non-default reference candidate. No process-control experiments, ERP access, merge, or edits to main/claude-work/gemini-work.

## 2026-12-08 — Immediate FREEZE component notification

- Added `FreezeCoordinator` / `FreezeNotificationDecision` contracts alongside the graceful DISENGAGE coordinator.
- `GuardianController.freeze()` now closes the local action gate and clears its local queue before attempting persistence or calling the external notifier. The notifier is nonblocking and idempotent for runtime ID/state epoch.
- A successful notification asks Core/Executor components to close their own action-acceptance gates and discard queued work while preserving conversation/microphone availability.
- Notification delivery is not evidence that an in-flight side effect was cancelled, rolled back or terminated. OWNER_REVIEW.md §F6 remains open for per-operation cancellation semantics.
- Notification failure leaves Guardian FROZEN and can be retried using `retry_freeze_notification()`. The default disabled assembly has no working authenticated notification channel.
- Added tests for notification success/failure/retry, startup-FROZEN notification and preservation of in-flight action state.
- Hosted Windows run 48126744008 passed 92 tests for each of Python 3.11, 3.12 and 3.13 (276 total executions).


## 2026-12-09 — Guardian remote-work continuation

- Reviewed the current `chatgpt-work` tree and reconciled stale status statements against the actual source.
- Added `docs/GUARDIAN_READINESS_MATRIX.md` to distinguish implemented reference components, absent production boundaries, owner gates and evidence types.
- Updated README, project status, owner review, next actions, security review, requirements traceability and process-supervision contract to reflect the standalone Windows supervisor adapter and harnesses.
- Confirmed the historical CI failure was corrected: hosted Windows matrix run 48135607442 passed all Python 3.11/3.12/3.13 jobs; run 48139619345 also passed all three jobs after the supervisor adapter change.
- Did not modify `main`, other contributor branches, repository settings, secrets, or local files. Did not run any process experiment.
- Operational readiness remains blocked by authenticated IPC/OS role identity, human auth/confirmation, authenticated anti-rollback storage, canonical action dispatch, in-flight cancellation policy, creator-death recovery, complete descendant accounting and independent security review.


## 2026-12-09 — Windows supervisor cleanup follow-up

- Static review found that failed launch cleanup discarded the process handle even when termination/wait was inconclusive.
- Added a pending-cleanup registry. Failed launches retain the original process handle and report unresolved cleanup; supervisor close retries termination and wait before releasing it.
- Added a mocked regression test for failed assignment and cleanup retry. It creates no real process.
- Hosted Windows Actions run 48342178739 passed 148 tests on each of Python 3.11, 3.12 and 3.13.
- Supplemental review WJA-01, WJA-02 and WJA-03 are now fixed/tested. WJA-04 through WJA-07 remain open and are explicitly documented.


## 2026-12-10 — Core and Executor foundations

- Inspected the latest `chatgpt-work` Guardian source, controller contracts, SQLite candidate, Windows supervisor reference, IPC threat model and Executor input boundary.
- Added a complete Core/Guardian/Executor target architecture and staged build plan.
- Added `core/task_graph.py`: bounded task graph model, operation membership, dependency/cycle validation, budgets and deterministic topological ordering.
- Added `executor/registry.py`: typed operation specs, primitive parameter validation and an empty-by-default registry. Non-read-only specs require human approval and cannot use automatic idempotent retry.
- Fixed a parameter-validation consistency issue by snapshotting the exact built-in parameter dictionary once.
- Added tests for both new modules and expanded the hosted suite to 202 tests.
- Hosted Windows run 48525858066 passed all 202 tests on Python 3.11, 3.12 and 3.13.
- Added static review with residual findings and widened CI path filters to cover `core/**`, `executor/**` and future `protocol/**`.
- No local laptop tests were run. No Windows IPC, process launch, file operation, browser action, real ERP access or side-effect dispatcher was implemented.
- `main` remains at `0ef58f615ca95222ffbeda598be96e4ec9a561df40e9967e9078520a507aac94`; no merge, force-push or repository governance change was made.


## 2026-12-12 — Executor authenticated-session framing hardening

- Inspected the current `chatgpt-work` Executor package and its focused tests at baseline commit `017a3aad3e3375731fa22119575f1ea01246ca8ccf9d45d054692a7f2ceb14d5`.
- Confirmed the existing Executor is a substantial reference implementation: typed deny-by-default operation registry, deterministic action digest builder, strict bounded frame codec, HMAC session framing, admission control, cooperative in-process dispatcher, Guardian lifecycle bridge, bounded output and redacted receipt model. It is not a production worker or operational IPC client.
- Hardened `executor/authenticated_protocol.py` to authenticated-frame version 2. The MAC context now binds the intended recipient identity as well as the sender, session, sequence, length and payload. This prevents a frame intended for one configured peer from being redirected to another peer that reuses the same key/session pair.
- Added regressions for recipient binding and rejection of the previous authenticated-frame version. Updated the Executor reference status document.
- The change does not provision or secure keys, authenticate Windows process identity, create a pipe/socket, or provide a production transport. A trusted bootstrap must provide a fresh key/session pair per connection. The frame version bump is wire-incompatible and requires both endpoints to use v2.
- CI workflow on `chatgpt-work` is configured to run the focused authenticated-protocol/fuzz tests, compile checks and full Windows test matrix on pushes affecting `executor/**` or `tests/**`. CI results must be checked after the push.
- Claude's requested architecture-decision recommendation report was not present in its latest pushed branch tree; only the earlier AppContainer feasibility review was present. That earlier report is draft analysis and has a stale F2-open statement; owner F2 approval supersedes it. No Claude branch files were changed.
- No operation adapters, process workers, Windows IPC, OS identities, or side-effecting operation registrations were added. The default Executor registry remains empty.


## 2026-12-12 — Executor buffer and frame resource-bound hardening

- Replaced the bounded output buffer's list-of-chunks storage with one bounded `bytearray`. This prevents memory amplification from large numbers of tiny output fragments while retaining the strict aggregate byte limit.
- Added a regression that appends 50,000 one-byte chunks and verifies exact output and byte accounting.
- Added an early maximum-size rejection to authenticated-frame decoding before header/payload processing; added a 70 KB oversized-frame regression. The parser maximum is derived from the maximum inner frame and bounded header fields.
- These are in-process resource bounds only. They do not cap memory already allocated by the caller/transport, enforce OS memory limits, or provide worker isolation.


## 2026-12-12 — Static Executor adapter-binding contract

- Added `executor/registry.py:get_spec()` as a read-only exact-ID lookup for immutable operation specs.
- Added `executor/adapters.py`: immutable one-to-one binding of every explicit operation ID/schema version to one fixed callable; rejects missing, duplicate, unregistered and schema-mismatched adapters. Handler maps are fresh exact dictionaries and can only be requested using the exact registry instance bound at construction.
- Added `tests/test_executor_adapters.py` covering default-deny, one-to-one binding, registry mismatch, missing/extra/duplicate adapters, schema mismatch, hostile types, mutability and dispatcher wiring; added a spec-lookup regression.
- Updated the Executor reference and Core/Executor build-plan documents to distinguish static binding contracts from production adapters and OS isolation.
- Default operation and adapter registries remain empty. No side-effecting handler, process worker, Windows IPC or role identity was added.
- Hosted Windows Actions run [48940577203](https://github.com/thupra0/JARVIS/actions/runs/48940577203) for commit `7fa33c1e2453071e102b510a765224fd810b4c3e6ec42d6890511ba102aaee3b` passed all 12 jobs across Python 3.11, 3.12, 3.13 and 3.14, with three repetitions per version. This is hosted unit/smoke/harness evidence, not production IPC or local Windows 11 same-user isolation evidence.
