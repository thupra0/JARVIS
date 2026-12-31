# JARVIS repository audit and hygiene report — 2026-12-31

## Executive summary

- Repository: `thupra0/JARVIS`
- Audited branch: `work`
- Exact audited HEAD: `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`
- Default branch: `main`
- Main HEAD at audit time: `af15d02fb07513db0b142920552693fc29e59a8a3f688ee21fd3e976fb6ed59b`
- Audit type: remote GitHub repository inventory, documentation consistency, branch/PR governance, hosted CI evidence review, and targeted static source inspection.
- This is **not** an independent security audit, a complete line-by-line source review, owner-machine acceptance, or production-readiness certification.

**Verdict:** The active tree is reasonably organized and contains no confirmed duplicate tracked files or obvious scratch artifacts. The main cleanup need is documentation drift and governance configuration, not deleting source, tests, logs or historical evidence. No tracked file or branch was deleted during this audit. No history was rewritten, no merge was performed, and `main` was not changed.

## 1. Repository inventory

The recursive Git tree at the audited commit contained **177 entries: 166 blobs and 11 directory entries**.

| Area | Tree entries | Tracked files |
|---|---:|---:|
| `guardian/` | 26 | 25 |
| `executor/` | 14 | 13 |
| `core/` | 4 | 3 |
| `ipc/` | 5 | 4 |
| `tests/` | 51 | 50 |
| `docs/` | 42 | 41 |
| `tools/` | 11 | 8 |
| `.github/` | 6 | 4 |
| Root-level tracked files | 18 | 18 |
| **Total** | **177** | **166** |

Tracked file extensions: 101 Python files, 59 Markdown files, 3 workflow YAML files, 1 PowerShell file, 1 C probe, and 1 `.gitignore`.

The repository has no tracked `.pyc`, `__pycache__`, virtual environment, ZIP archive, generated binary, or local log artifact in this tree snapshot.

## 2. Hygiene and deletion decision

### Verified checks

- Compared blob object IDs across the entire tracked tree: **zero duplicate-content blobs under different paths**.
- Checked tracked filenames for common scratch/backup markers. The only matches were legitimate items such as `guardian/sqlite_backup.py`, its recovery test, and the pull-request template.
- Reviewed `.gitignore`: it excludes Python caches/bytecode, virtual environments, `.env` files, editor folders, logs, temporary files, OS metadata, and generated Gemini review archives.
- No malformed pasted-command filenames, random scratch files, or obvious disposable artifacts were found in the active `work` tree.

### Deletion result

**No tracked files were deleted.** That is intentional, not unfinished cleanup. The candidate files are source, tests, design records, security evidence, logs, handoffs, or owner decisions. Removing them would discard context or regression protection without a verified replacement.

The three `executor-ci-validation-*` branches are historical CI experiments and cleanup candidates. The minimal `claude-work` and `gemini-work` branches are also historical. However, `PROJECT_RULES.md` requires explicit owner approval before deleting branches. They were not deleted. The historical review branches contain unique material and should not be pruned blindly.

Logs and historical documents were preserved.

## 3. Branch and pull-request governance

### Remote branches

The GitHub branches endpoint returned **19 branches**. `main` and `work` are the two principal refs; the remaining refs are contributor, review, Core, Executor CI, or historical branches.

| Branch | Current classification |
|---|---|
| `main` | Default/production branch; unchanged |
| `work` | Active integration/development branch |
| `chatgpt/claude-architecture-reconciliation` | Historical review/contribution branch |
| `chatgpt/guardian-production-hardening` | Guardian hardening contribution branch |
| `chatgpt/guardian-scanner-exception-tests-2026-12-15` | Unique scanner/persistence review material; retain read-only pending review |
| `chatgpt/guardian-session-boundary-hardening` | Historical Guardian contribution branch |
| `chatgpt/guardian-session-budget` | Historical IPC session-budget contribution branch |
| `chatgpt/ipc-doc-reconciliation` | Historical documentation branch with unique material |
| `chatgpt/repository-hygiene-survey` | Earlier hygiene survey branch/PR; superseded by this report but retained |
| `chatgpt/windows11-acceptance-prep` | Gated Windows acceptance preparation |
| `claude/appcontainer-feasibility-review` | Unique feasibility review; retain as evidence |
| `claude/point-main-to-work` | Pointer/documentation PR branch targeting main; owner approval required |
| `claude-work` | Minimal historical contributor branch |
| `codex/guardian-hardening-2026-12-12` | Historical Guardian hardening branch |
| `core/conversation-engine-2026-12-15` | Core contribution branch; general Core work is currently paused |
| `executor-ci-validation-2026-12-10` | Historical CI experiment; cleanup candidate, owner approval required |
| `executor-ci-validation-final` | Historical CI experiment; cleanup candidate, owner approval required |
| `executor-ci-validation-run` | Historical CI experiment; cleanup candidate, owner approval required |
| `gemini-work` | Minimal historical contributor branch |

The GitHub API returned **404** for the old `chatgpt-work` and `chatgpt-resume-2026-12-30` refs. The owner-clone `git ls-remote` check has not been run in this audit, so the existing issue #14 / local-clone verification note should remain open until that exact check is completed.

### Open pull requests

Ten open PRs were visible: #5–#13 and #16. Most are drafts retargeted to `work`; PR #13 targets `chatgpt/guardian-production-hardening`, and PR #16 targets `main`. PR #16 proposes contributor pointer files on `main`. No PR was merged, closed, or retargeted during this audit. Review their diffs and ancestry before any cleanup or closure.



### Open-PR branch content comparison

Tree comparisons were made against the audited `work` tree. These counts are paths present on a PR branch but absent from `work`, not counts of all changed files:

| PR | Unique paths absent from work | Notable material |
|---|---:|---|
| #5 | 1 | Historical Guardian IPC engineering log; its IPC service/test files differ from current work and should not be merged as an old snapshot |
| #6 | 1 | Earlier repository hygiene survey; superseded by this report but retained as historical evidence |
| #7 | 1 | Claude architecture-review reconciliation |
| #8 | 3 | Windows 11 acceptance plan, environment-report test and harness |
| #9 | 9 | Session-0 launch design, rate-limit/session-policy modules and tests, standard-user probe runner |
| #10 | 1 | Custom secret-scan PowerShell script |
| #11 | 27 | Authenticated records/SQLite, CNG signer, HKLM monotonic anchor, WebAuthn challenge ledger, session launch and associated tests/harnesses |
| #12 | 0 | Its Core conversation implementation, contract and tests are byte-for-byte identical to files already on work |
| #13 | 27 | Stacked on #11; carries the same substantial persistence/CNG/registry/WebAuthn material plus scanner history-exception regression changes |
| #16 | Compared against main | Pointer/branch guidance files and a runtime-phase test; targets main and remains owner-gated |

**Do not prune #11/#13.** They contain substantial work not present in the current `work` tree. The existing `docs/SCANNER_EXCEPTION_BRANCH_REVIEW_2026-12-31.md` records a read-only review and correctly recommends against a wholesale merge because these are parallel/alternative persistence, identity and recovery paths.

Verification limits for #11/#13:
- PR #11's hosted run [49339805688](https://github.com/thupra0/JARVIS/actions/runs/49339805688) passed 17/17 jobs on code commit `74d2633585fd5e5be62468021372ab43aa484c91013abb902c59cb9a4acbf309`. The current PR #11 branch tip is later; its PR description says later commits are documentation-only.
- The exact PR #13 head `c8ed45a81e5306cdf2fc8abccb484c350e5fda36533c91f25be7a7b3fd04c08d` has no matching completed run in the branch-run listing. An older branch run [49477720713](https://github.com/thupra0/JARVIS/actions/runs/49477720713) failed on ancestor commit `06975d3913a74d466c6b064c9515e25968d4afb65438f7598b045e82db5e9a44`; its failure reason was not available from the retrieved job listing.
- PR #12's three Core conversation files are identical to the current work versions, but no PR was closed during this audit. Preserve branch/PR history until the owner decides.
- No PR was merged or closed, and no branch was deleted.


### Main/work divergence

The compare endpoint reports `work` and `main` as **diverged**: `work` is 2,284 commits ahead and 11 behind the main merge base. Do not merge the full working branch into `main` as a cleanup operation. Owner approval and a deliberate integration/release plan remain mandatory.

## 4. Branch protection finding

GitHub reports:

- `main`: protected, with an active repository ruleset named `JARVIS-main-protection`.
- `work`: not protected.
- The active main ruleset blocks branch deletion and non-fast-forward updates and requires pull requests.
- **The ruleset currently requires zero approving reviews, has no required reviewers, and has no required status checks.**

Therefore, main has an active protection ruleset, but the release controls are incomplete: a pull request can satisfy the ruleset without an approving human review or successful required CI checks. The ruleset was not modified. Owner review is required before changing governance. The development branch `work` is also unprotected.

## 5. Hosted verification

### Safety-core workflow

- Run: [52922480765](https://github.com/thupra0/JARVIS/actions/runs/52922480765)
- Commit: `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`
- Result: **12/12 jobs passed**
- Matrix: Python 3.11, 3.12, 3.13 and 3.14, three repetitions each.
- Full suite: **940 tests per job**, or 11,280 test executions across the 12 repeated jobs.
- The workflow also ran focused Guardian/IPC/Executor tests, compileall, Windows Job Object adapter/failure-path tests, AppContainer identity/process-object probes, and a native AppContainer pipe peer probe.

This is hosted Windows CI evidence. It is not a test on the owner's Windows 11 laptop, an installed SCM service, or proof of the complete same-user attacker threat model.

### Full-history secret scan

- Run: [52922480722](https://github.com/thupra0/JARVIS/actions/runs/52922480722)
- Commit: `10f9789c411cc732c690ab9da1d2ff8280f7ecb43387b0ed70669059780fc59f`
- Result: **passed**.
- The post-audit documentation-head scan [52923668990](https://github.com/thupra0/JARVIS/actions/runs/52923668990) also passed on commit `920e05f266b0d672ab2743c23ce84bd83ca666645a66a0e2de4a7514cabbf9e7`.

A passing scan is evidence for this workflow run and commit. It does not remove the need to investigate any future finding or rotate a confirmed live credential.

## 6. Targeted source review

The audit inspected the current service-status model and its tests, action-reconciliation reference, authenticated SQLite candidate, Guardian named-pipe service/control coordinator, Executor Guardian runtime/dispatcher, and Core conversation engine.

### Implemented reference foundations

- Guardian owns a serialized in-process state controller with explicit states, epochs, action-gate handling and typed dependency ports.
- Guardian and Executor have a duplex named-pipe/HMAC prototype with action lifecycle and FREEZE/RESUME/SHUTDOWN control messages.
- The Executor reference runtime checks Guardian authorization before entering synthetic handlers and closes admission on Guardian disconnect; cancellation remains cooperative.
- The action reconciliation policy/journal exists as an in-memory reference.
- Authenticated SQLite schema-v3 action-start records bind new start events to runtime ID and canonical action digest under the audit MAC; legacy v1/v2 rows remain preserved.
- The fake SCM lifecycle model checks handler-before-status ordering, pending checkpoints, STOP_PENDING behavior and refuses STOPPED unless the controller reports a durable closed state and the fake cleanup input is verified.
- Core has a bounded, provider-neutral text conversation port and a task-graph validator.
- Executor has typed operation registration, canonicalization, bounded dispatch/output, safe-point enforcement and a Guardian-bound reference runtime.

### Important limitations

- The reconciliation journal is not integrated into the authenticated SQLite audit chain or Guardian startup/recovery. Typed durable terminal events, atomic authenticated append/CAS, and full identity reconstruction remain open.
- The SCM lifecycle model is fake/test-only. There is no native SCM dispatcher or installed Guardian service.
- The named-pipe implementation is a prototype. Real installed Session 0 service ↔ interactive-session acceptance, production DACLs, protected key/role provisioning, and adversarial availability/endpoint-squatting acceptance remain open.
- The Job Object supervisor is not integrated into the production Guardian service/controller. Creator-death races, external handle theft/inheritance, alternate process-creation routes and complete descendant accounting remain open.
- The authenticated SQLite class uses key-provider and monotonic-anchor interfaces. Production key custody, rotation/recovery, a genuinely non-rollbackable anchor, restrictive service ACLs and restore acceptance remain open.
- The human-control endpoint/helper, trusted display, protected credential entry and production Windows Hello verifier are not implemented.
- Core has no integrated AI provider, voice pipeline, desktop application or HUD.
- Executor has no production desktop/file/browser operation adapters. Its default operation registry remains empty.
- No real desktop, browser, ERP, payment, submission, or mutating action is enabled.

## 7. Documentation drift found

The following documents contained older status snapshots that no longer represented the audited commit:

- `README.md`: older CI runs and old test counts; stale branch deletion wording; repeated obsolete Executor verification addenda.
- `TASK_BOARD.md`: stale pending-deletion wording and old test baseline.
- `PROJECT_STATUS.md`: older pending SCM-model CI result.
- `NEXT_ACTIONS.md`: references to the earlier 907afca/529118 run as pending, despite the later 10f9789c run.
- `docs/REQUIREMENTS_TRACEABILITY.md`: last reviewed 2026-12-20; old governance scan and branch-protection status.
- `docs/GUARDIAN_READINESS_MATRIX.md`: latest recorded implementation checkpoint was 2026-12-20.
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`: evidence baseline was an earlier December 20 snapshot.
- `SECURITY_REVIEW.md`: useful historical review, but its original scope/branch and old findings must not be read as a current source-tree review.

These documents should be updated by dated addenda, preserving earlier evidence and historical notes rather than rewriting the history.

## 8. Required remaining Guardian work

1. Integrate typed reconciliation events with the authenticated audit chain and controller recovery.
2. Finish production key custody, key rotation/recovery, and a non-rollbackable anti-rollback anchor.
3. Implement and review the Guardian-controlled human-control path, trusted display and protected credential-entry flow.
4. Implement the native SCM service host and restricted service DACL/maintenance model, without installing it until separately approved.
5. Resolve Session 0 ↔ interactive-session Executor launch and named-pipe acceptance.
6. Integrate the process supervisor with Guardian and close creator-death, handle-theft/inheritance and descendant-accounting gaps.
7. Define and verify operation-specific cancellation and independent terminal evidence; preserve outcome-unknown and no-retry behavior.
8. Complete same-user attacker, flood, endpoint-squatting, starvation and emergency-responsiveness acceptance on Windows.
9. Complete the requirements-to-evidence matrix and obtain an independent human security review appointed by the owner.
10. Obtain owner-approved Windows 11 acceptance stages and prove zero unauthorized side effects before any protected operation is enabled.

## 9. Actions performed and not performed

- Performed remote GitHub inventory and targeted source/document inspection at the exact commit above.
- Verified current hosted safety-core and full-history secret-scan outcomes.
- Verified branch refs, open PRs, branch protection state and main/work divergence.
- Identified documentation drift and produced this report.
- **No tracked file deletion, branch deletion, history rewrite, merge, PR closure, branch protection change, service installation, elevation, DACL change, protected action, ERP access, or owner-machine test was performed.**
- ₹0 budget preserved.
