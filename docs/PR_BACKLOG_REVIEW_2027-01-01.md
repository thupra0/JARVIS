# JARVIS — CI and Pull Request Cleanup Review — 2027-01-01

## Scope and evidence

Repository: `thupra0/JARVIS`  
Current target branch inspected: `work` at `42f62eb04356b9b72ccf9e262605074920e19e48bc2cb032c6fec1a5b2d86a5c`  
`main` inspected SHA: `ba762dd6a669cad4d2019acb643d7e90e9a72c5986c50c30156c551b9c87eeaf`

Read before this review: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `NEXT_ACTIONS.md`, and `OWNER_REVIEW.md`.

## CI status

| PR / snapshot | Workflow | Result |
|---|---|---|
| PR #8 historical Windows acceptance branch | [48982487767](https://github.com/thupra0/JARVIS/actions/runs/48982487767) | 13/13 jobs passed |
| PR #11 historical Guardian hardening branch | [49341348324](https://github.com/thupra0/JARVIS/actions/runs/49341348324) | 17/17 jobs passed |
| PR #29 Session 0 guard, final code/test snapshot | [53110505265](https://github.com/thupra0/JARVIS/actions/runs/53110505265) | 12/12 jobs passed |
| PR #29 latest documentation-updated head | [53110856682](https://github.com/thupra0/JARVIS/actions/runs/53110856682) | 12/12 jobs passed |
| PR #29 latest full-history scan | [53110856685](https://github.com/thupra0/JARVIS/actions/runs/53110856685) | Passed |
| PR #30 code/test head after dispatcher-test fix | [53120918379](https://github.com/thupra0/JARVIS/actions/runs/53120918379) | **13/13 jobs passed** |
| PR #30 full-history scan after dispatcher-test fix | [53120918358](https://github.com/thupra0/JARVIS/actions/runs/53120918358) | **Passed** |

PR #8's 13 jobs and PR #11's 17 jobs passed on their own historical branch snapshots. They are not current-`work` integration evidence. PR #29's latest head passed all 12 Windows matrix jobs and the full-history scan.

## Inbox failure-notification triage

Searched the connected Gmail inbox for GitHub Actions `Run failed` notifications dated 2026-12-30 onward. Found 17 notification threads, corresponding to failed runs on intermediate commits. The newest was [53091799958](https://github.com/thupra0/JARVIS/actions/runs/53091799958), on the source-only unknown-outcome reconciliation commit before its matching tests were pushed.

The later combined source/test snapshot passed [53091813058](https://github.com/thupra0/JARVIS/actions/runs/53091813058), 12/12 jobs. The later PR #29 snapshots passed as recorded above. These inbox alerts are historical failure records, not evidence that the latest code still fails. No currently failed CI run was found on the verified PR #29 head.

## PR #8 — Windows 11 acceptance preparation

Historical branch: `chatgpt/windows11-acceptance-prep`  
Historical head: `8212976cb5c261ff8db2cb2ba8ba204f55c955e2cec303e0867817b5825e2eba`

Comparison against current `work`: 15 commits ahead, 1,137 behind, diverged; GitHub reported non-mergeable.

The acceptance plan and read-only inventory were useful, but the original inventory emitted `sys.executable` in full. That could disclose a Windows account/profile path when reports are copied into public CI logs or issues.

A clean successor was created from current `work`:
- Branch: `chatgpt/windows11-acceptance-clean-2027-01-01`
- PR: [#30](https://github.com/thupra0/JARVIS/pull/30)
- Carries only the acceptance plan, inventory script, pure tests and a hosted inventory workflow job.
- Inventory now emits only `python_executable_name`, derived with `ntpath.basename`.
- Added a regression test using a Windows-style `C:\\Users\\Alice\\...` path.
- The preflight command in the plan also prints only the executable basename.
- No local Job Object stage, service install, elevation, DACL change or protected operation is performed or authorized.
- Windows 11 local acceptance remains NOT RUN; hosted Windows Server results are labelled HOSTED-WINDOWS-CI.

The original PR #8 was closed as superseded after clean successor PR #30 passed safety-core run [53120918379](https://github.com/thupra0/JARVIS/actions/runs/53120918379), **13/13 jobs**, and full-history scan [53120918358](https://github.com/thupra0/JARVIS/actions/runs/53120918358). Its source branch is retained. The inspected Python 3.13 run 2/3 job passed **991 full-suite tests**, including the inventory/path-redaction tests and the dispatcher terminal-observer regression. A preceding run [53120588619](https://github.com/thupra0/JARVIS/actions/runs/53120588619) exposed a test-only timing flaw: the cancellation and output-overflow cases shared a 10 ms deadline, allowing the test to time out before the cancellation handler set its event. Test commit `984922b68d37969a0dc127d4047b7886a8ce2789158d18c9d4fc04fdf1cc0c6d` gives cancellation and overflow cases 1,000 ms and keeps 10 ms only for the deliberate timeout case. No production dispatcher code changed. The inventory identified the host as Windows Server 2025 Datacenter, build 26100 UBR 34034, Python 3.13.17 x64, process session 2, and emitted only `python.exe` as the executable name. This is HOSTED-WINDOWS-CI, not Windows 11 local acceptance.

## PR #11 — Guardian production-hardening prototypes

Historical branch: `chatgpt/guardian-production-hardening`  
Historical head: `9f981ab227f5711efad3ab94661d7d6bc3f03c0520103b62599a27c32847abd7`

Comparison against current `work`: 493 commits ahead, 1,137 behind, diverged; 64 files changed; GitHub reported non-mergeable. Historical hosted safety-core run [49341348324](https://github.com/thupra0/JARVIS/actions/runs/49341348324) passed 17/17 jobs.

Static inspection found blocking defects:
1. `guardian/windows_registry_anchor.py:153` references `MUTEX_ALL_ACCESS`, which is not defined or imported in that module. The real Win32 mutex creation path will raise `NameError`.
2. The maintenance SID ACE is constructed with `MUTEX_ALL_ACCESS`, while the security-descriptor verifier requires both trusted ACE masks to equal `MUTEX_ACCESS_REQUIRED`. The construction and verification policy conflict; do not broaden access to satisfy a test.
3. `guardian/windows_cng.py:228-249` clears the key/provider handles and marks the signer closed before `NCryptFreeObject` succeeds. A native close failure therefore loses the handles and prevents retry. `CngEcdsaP256KeyRing.close()` also marks the ring closed before all signers have closed, preventing retry after signer cleanup failure.

The 64-file, 493-commit stack cannot be safely rebased/merged through the available GitHub file APIs. No PR #11 source was copied into current `work`. PR #11 was closed as deferred, not discarded; its source branch remains intact. Follow-up is tracked in [issue #31](https://github.com/thupra0/JARVIS/issues/31), requiring reviewed successor slices based on current `work`.

## PR #29 — Session 0 launch guard

PR [#29](https://github.com/thupra0/JARVIS/pull/29) remains a draft against `work`. Its latest documentation-updated head passed safety-core run [53110856682](https://github.com/thupra0/JARVIS/actions/runs/53110856682), 12/12 jobs, and full-history scan [53110856685](https://github.com/thupra0/JARVIS/actions/runs/53110856685). No merge was performed. The change deliberately rejects Session 0 rather than pretending to provide a service-to-interactive broker.

## Safety and merge boundaries

- `main` remains unchanged.
- No branch history was rewritten and no source branch was deleted.
- PR #11 was closed as deferred with issue #31 tracking successor work.
- PR #8 remains open until its clean successor PR #30 passes CI; the historical branch is retained.
- PR #29 remains draft and unmerged.
- No local Windows acceptance, service installation, elevation, registry/DACL change, key provisioning or protected action occurred.
- Guardian remains **NOT PRODUCTION-READY**. Protected actions remain disabled.

## Post-review disposition — 2027-01-01

- PR #30 was reviewed at head `db2ffe3b15becd3e87dd9f8334032266b467236affbc66cd7f7ef0224528bdeb` and squash-merged into `work` as `f06ae1f9141848b7e54be87f42bf65857f3c806ba55fe2da5b240d49ed396822`.
- Post-merge safety-core run [53129058912](https://github.com/thupra0/JARVIS/actions/runs/53129058912) passed 13/13 jobs; full-history scan [53129058743](https://github.com/thupra0/JARVIS/actions/runs/53129058743) passed.
- PR #29 remains a draft pending independent human review of its security-boundary change. ChatGPT's supplemental review is not independent approval. Hosted tests do not establish Windows 11 local acceptance or a real Session 0-to-interactive broker.
- Current `main` remains unchanged. Work/main are diverged (2,514 ahead / 22 behind at the post-merge comparison); no main integration was attempted.
- The open PR queue now contains only PR #29. Historical PR #11 remains closed/deferred; issue #31 tracks successor work. Its native CNG/registry-anchor files are absent from current `work`, so they require a reviewed port, not a blind cherry-pick.

