# JARVIS — Open Guardian PR Review
Date: 2027-01-02

## Scope and provenance

This is a bounded supplemental static review performed against the live GitHub repository, not an independent human security audit and not a production acceptance test.

- Repository: `thupra0/JARVIS`
- Base snapshot: `work` at `090c82f0b9b35979d2ff584ef4bf5313989d3711bb7dd41964249853951cc06a`
- Confirmed the current `work` ref was identical to that SHA before creating this report branch.
- Review branch: `chatgpt/jan02-guardian-open-pr-review`
- `main` was not changed.

The review used GitHub PR metadata, changed-file inventories, diffs and focused source reads. It did not execute repository code locally. CI claims below are taken from the PR descriptions / linked workflow evidence, not independently rerun in this review. The review branch's first full-history Gitleaks run (53203741599) failed on the existing test-fixture false positive at `tests/test_guardian_authenticated_sqlite.py:228`, commit `cae0ab507e0db002ac8cf7d1f0fd12503617f3e7d0589196dbb6619c89bd5f65`. I fetched that exact source line and verified it is `key_provider=self.key_provider` in a test setup, not a credential. Added only the exact Gitleaks fingerprint to `.gitleaksignore`; no broad path/rule suppression. Replacement full-history scan [53203922801](https://github.com/thupra0/JARVIS/actions/runs/53203922801) passed: 3,329 commits scanned, no leaks found. The push scan [53203919029](https://github.com/thupra0/JARVIS/actions/runs/53203919029) also passed after the exact fingerprint suppression.

## Executive result

No confirmed source-level authorization bypass was established in the focused portions of PRs #32–#35. That is not a clean bill of health: these are security-boundary changes, the review was bounded, and their production integrations remain incomplete. Keep all six PRs as drafts pending the required independent human review and their stated gates. Do not enable protected actions.

## PR-by-PR findings

### PR #29 — fail-closed Session 0 Executor launch
- Head: `37d1a7183c75177fd946692144bd6058ddd65bdabd179e2da0aa19996003f49d`
- Scope inspected here: PR metadata and diff; prior repository review records describe the changed source paths.
- The stated change is a fail-closed guard: reject Session 0 before AppContainer launch work, bind the expected worker session to the creator's interactive session, and verify the child session before resume.
- It deliberately does not implement a Session 0-to-interactive broker. That is the correct fail-closed limitation rather than a reason to weaken the guard.
- **Integration blocker:** PR base is `42f62eb...`, while current `work` is `090c82f...`. The PR description says it is five commits behind; its CI predates the current base. Refresh without rewriting history and rerun safety-core CI and full-history secret scan before considering integration.
- Independent human security review remains mandatory.

### PR #32 — bind durable action lifecycle to full identity
- Head: `f05d51433ef565af809e9c206ba9bf4b4d9e0c574d2225d284f1fd769a692ddd`
- Focused source inspected: `guardian/contracts.py`, `guardian/controller.py`, `guardian/sqlite_repository.py`.
- The identity tuple carries runtime ID, original action epoch, request ID, operation ID and canonical action digest. Legacy incomplete starts are intentionally unresolved; terminal events must match the original identity.
- No confirmed mismatch/bypass was established in the inspected contract/controller paths.
- **Integration note:** PR #35 carries overlapping identity/schema changes while adding reconciliation. GitHub comparison shows #32 and #35 have diverged histories (PR #35 is 87 commits ahead and 14 behind #32, common base `090c82f...`). Do not merge #32 and #35 independently or assume one is a fast-forward/superset. Compare the exact final trees and reconcile source, migrations, tests and docs in one reviewed integration sequence.

### PR #33 — Windows registry monotonic-anchor backend
- Head: `7e7b7cf86139039baf575363fde282518779c0d9eb8e31707a5d11f4b3615246`
- Focused source inspected: `guardian/windows_registry_anchor.py`, `guardian/registry_anchor_adapter.py`, the changed portions of `guardian/windows_identity.py`, and `tests/test_guardian_windows_registry_anchor.py`.
- The backend opens an already-provisioned HKLM key, checks the owner/protected DACL/exact ACE masks, uses a named mutex with limited rights, performs byte-CAS, flushes and reads back, and retains failed-close handles for retry. It does not provision keys or change ACLs.
- No confirmed source-level bypass was established in those paths.
- **Acceptance limits:** native tests use synthetic descriptors/SIDs and do not prove the actual service token, real provisioned registry ACL, installer/maintenance path, rollback resistance, TPM semantics or owner Windows 11 acceptance. Registry flush/readback is not proof against every power-loss/rollback scenario. The adapter is not wired into Guardian startup.
- Keep production key/anchor provisioning and service integration disabled.

### PR #34 — bind reconciliation events to human challenge
- Head: `d97642655d7d0d8553e16e6435911e71e9e19efc94de537b78cfba0b425285da`
- Focused source inspected: `guardian/action_reconciliation.py` and `tests/test_guardian_action_reconciliation.py`.
- Approval and denial records carry a challenge digest; denial carries no authorization ID; reconciliation-only fields are rejected on start events. The standalone reference journal has no retry API.
- No confirmed defect was established in the inspected validation and reference-journal paths.
- **Integration note:** PR #35 implements challenge binding as part of its durable controller-owned reconciliation path. GitHub comparison shows #34 and #35 have diverged histories (PR #35 is 87 commits ahead and 20 behind #34, common base `090c82f...`). PR #34's requirements/tests may be reusable, but reconcile exact trees before integration; do not merge both blindly.

### PR #35 — controller-owned durable reconciliation
- Head: `56f8264ddc0dc5a0e9ea212f18f7dfa15cdd3da7d9c20299135e682ad53333dc`
- Focused source inspected: `guardian/action_reconciliation.py`, `guardian/controller.py`, `guardian/contracts.py`, `guardian/sqlite_repository.py`, `guardian/authenticated_sqlite.py`, and the related reconciliation/authenticated-SQLite tests.
- The adapter delegates authorization and append to GuardianController. The controller checks FROZEN state, authenticated storage health, revision, exact prior action identity, challenge digest and a one-use Guardian-owned receipt. The audit-history cache is prepared before commit and updated only after the repository commit succeeds.
- Startup reconstructs bounded authenticated start/reconciliation history and fails closed on missing, malformed or inconsistent history.
- Administrative human disposition is separate from operational recovery: every start remains an operational blocker in this reference path; OBSERVED_SUCCEEDED/OBSERVED_FAILED and OUTCOME_UNKNOWN dispositions do not prove that a worker or descendant stopped. No retry/replay path is introduced.
- No confirmed source-level authorization bypass was established in the inspected paths.
- **Confirmed live-path defect:** `start_authorized_action()` adds a bare `request_id` to `_unresolved_action_ids`, while `authorize_action_reconciliation()` and the durable journal's `snapshot()` look for `epoch:request_id`. The existing durable tests seed the start directly in SQLite, so they cover restart reconstruction but miss a start created through the live controller. In that live path, the action is not exposed in `pending_actions` and its reconciliation challenge is rejected as not pending.
- A corrective stacked PR [#39](https://github.com/thupra0/JARVIS/pull/39) separates exact reconciliation keys from the live/recovery request-ID set, snapshots revision/history/pending keys atomically, and adds live-path regressions for reconciliation, trusted completion and pre-start abort. The branch was temporarily retargeted to `work` to run the configured workflows against the exact combined PR #35 + fix tree, then returned to its stacked base. Safety-core run [53205950033](https://github.com/thupra0/JARVIS/actions/runs/53205950033) passed **13/13 Windows jobs**, Python 3.11–3.14 × 3; the inspected Python 3.13 job passed **1,003 full-suite tests**, including all three new regressions. Full-history Gitleaks scan [53205950044](https://github.com/thupra0/JARVIS/actions/runs/53205950044) scanned **3,338 commits with no leaks**. This is hosted Windows Server CI, not owner Windows 11 acceptance. PR #39 remains draft/stacked and unmerged.
- **Remaining blockers:** injected production Windows Hello/trusted UI, OS-protected integrity-key custody, genuinely nonrollbackable production anchor, independent operation/descendant termination evidence, service wiring, independent human review and owner Windows 11 acceptance. Do not treat the PR's hosted CI as any of those.
- PR #35 overlaps #32 and #34 and has divergent history relative to both. It is feature-richer in the inspected reconciliation path, but that is not evidence of a clean superset or approval to merge.

### PR #37 — authenticated bounded audit archival design
- Head: `681d1df3164d5118186d9af7c9497950f3f12afcc57f09607c2252a9018ac003`
- Design-document review only: `docs/GUARDIAN_AUTHENTICATED_BOUNDED_ARCHIVAL_DESIGN_2027-01-02.md`.
- The proposal preserves exact archived event history and unresolved-action identities, defines anchor-first staging/finalization, and explicitly identifies the conflict between bounded startup and verifying every historical archive byte before RUNNING.
- The design correctly leaves that trade-off unresolved rather than claiming both guarantees. Independent human review and an owner decision are required before implementation.
- No archive implementation or tests were added by this review.

## Recommended integration sequence

1. Keep all PRs draft. Appoint the required independent human security reviewer before treating any security-boundary review as satisfied.
2. Refresh PR #29 onto current `work` without history rewriting; rerun its complete CI/secret scan. It remains a fail-closed guard, not a cross-session solution.
3. Reconcile #32's action-identity work with #35's durable reconciliation implementation. Prefer one combined, reviewed integration path; port any unique tests from #34 into that path if needed.
4. Review #33 independently against the actual service/maintenance provisioning design. Keep it unconnected to production startup until key custody, anti-rollback and owner-machine evidence exist.
5. Obtain independent review and owner decision on PR #37's archive verification/startup trade-off before writing archive code.
6. Preserve empty production operation registries and all protected-action gates until installed-component adversarial acceptance demonstrates zero unauthorized side effects.

## Exact status and limitations

- This review branch adds the review document and one exact Gitleaks false-positive fingerprint suppression; no Guardian source or tests were modified.
- No local tests were run in this review. Full-history Gitleaks PR scan [53203922801](https://github.com/thupra0/JARVIS/actions/runs/53203922801) and push scan [53203919029](https://github.com/thupra0/JARVIS/actions/runs/53203919029) passed; both scanned the full reachable history (3,329 commits in the PR scan). Final safety-core run [53205579943](https://github.com/thupra0/JARVIS/actions/runs/53205579943) passed **13/13 Windows jobs** across Python 3.11–3.14, with **991 full-suite tests** in the inspected Python 3.13 job. Corrective PR #39 separately passed combined-tree safety-core run [53205950033](https://github.com/thupra0/JARVIS/actions/runs/53205950033), **13/13 jobs** and **1,003 full-suite tests**, and full-history Gitleaks [53205950044](https://github.com/thupra0/JARVIS/actions/runs/53205950044), **3,338 commits scanned, no leaks**. This is hosted Windows Server evidence, not owner Windows 11 acceptance.
- No Windows service was installed; no elevation, registry/DACL change, TPM operation, process-control experiment, protected action or ERP access occurred.
- No PR was merged, no branch was deleted, no history was rewritten, and `main` was not modified.
- Guardian remains **NOT PRODUCTION-READY**.
