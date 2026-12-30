# Review: chatgpt/guardian-scanner-exception-tests-2026-12-15

Review date: 2026-12-31
Working branch inspected: `work`, head `4fe94bdcc22ccffdcec52edf0dbcb40876d68acdc8c60216a0f82fc4259ed84d`
Review branch inspected: `chatgpt/guardian-scanner-exception-tests-2026-12-15`, head `c8ed45a81e5306cdf2fc8abccb484c350e5fda36533c91f25be7a7b3fd04c08d`
Merge base: `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`

## Comparison

GitHub compare reports the review branch is diverged from `work`: 495 commits on the review-branch side and 857 commits on the `work` side from the common merge base. The compare lists 64 changed paths on the review-branch side (27 added, 37 modified, none removed). These commit counts are graph ancestry, not a measure of unique source-code value.

The review branch head was committed 2026-12-15. `work` has since continued through the December 30/31 Guardian-only work. No commits were made to the review branch during this inspection.

## Material unique work found

The following paths exist on the review branch and are absent from current `work`:

- Authenticated persistence design and reference code: `docs/GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md`, `guardian/authenticated_records.py`, `guardian/authenticated_sqlite_repository.py`, `guardian/windows_cng.py`, `guardian/windows_registry_anchor.py`.
- Human authentication design/reference: `docs/GUARDIAN_WEBAUTHN_DESIGN.md`, `guardian/webauthn_challenge.py`, plus rate-limit/session-policy modules and focused tests.
- Session-0 launch design: `docs/GUARDIAN_SESSION_LAUNCH_DESIGN.md` and `tests/test_guardian_session_launch_boundary.py`.
- Security scanner: `tools/Scan-JARVIS-Secrets.ps1`, with synthetic scanner/history tests embedded in `.github/workflows/guardian-policy-tests.yml`.
- Additional Windows identity, named-pipe end-to-end attacker, CNG, registry-anchor, authenticated-record, and process-containment test/harness work.

Important implementation limits stated by those files:
- `authenticated_records.py` is a pure canonical-record codec/snapshot verifier. It does not provision/protect signing keys, implement CNG, protect the registry anchor DACL, or integrate with SQLite.
- `authenticated_sqlite_repository.py` is a reference adapter and still depends on external signer/anchor providers and production Windows acceptance.
- `windows_cng.py` opens an already-provisioned KSP key; it does not provision, delete, export, or change keys.
- `windows_registry_anchor.py` opens an already-provisioned HKLM anchor; it does not create the key or change its ACL.
- `webauthn_challenge.py` is an in-memory challenge ledger. Its own module description says it does not call the Windows WebAuthn API, parse assertions, verify signatures, provision credentials, or provide a trusted display.
- The scanner is explicitly a bounded pattern sweep, not a complete secret/privacy audit. It checks selected token patterns in tracked files and, optionally, reachable history; it suppresses matched values. Five exact commit/path exceptions are used for known synthetic AWS-shaped fixtures. The workflow tests current-file detection, deleted-history detection, and verifies that the exception does not suppress new commits at the same path or matches at another path.
- The scanner branch's final commit is titled "Fix scanner scope regression workflow indentation". The final workflow step indentation is corrected in the branch tip.

## Relationship to current work

Current `work` has different files/implementations for parts of this surface, including `guardian/authenticated_sqlite.py`, `guardian/sqlite_repository.py`, `guardian/windows_identity.py`, `guardian/windows_job.py`, and the newer lifecycle, human-control, reconciliation and launcher design documents. The scanner branch therefore contains parallel/alternative implementation paths, not a clean fast-forward or a small isolated scanner patch. Wholesale merge risks duplicate persistence, identity and recovery architectures.

No GitHub Actions workflow run was returned for the review branch head `c8ed45a...` during this inspection. The branch-specific tests and scanner workflow changes have therefore **not** been independently verified by a hosted run in this review. No local execution was performed.

## Recommendation

**Keep the branch for now as read-only archival/reference material. Do not merge it wholesale and do not delete it.** Its authenticated-persistence, CNG/registry-anchor, WebAuthn, session-launch and scanner work is substantial enough that deleting it now would discard useful review material. The scanner's commit/path-scoped exception tests are especially worth selectively reviewing.

Before any selective port:
1. Compare each candidate against the current `work` implementation and current owner decisions.
2. Review migration, key/anchor ownership, DACLs, same-user attacker resistance, and recovery semantics independently.
3. Re-run the candidate tests on a temporary review branch based on current `work`.
4. Port only reviewed, non-duplicative changes with fresh CI evidence.

This recommendation is not approval to merge, cherry-pick, install, elevate, change permissions, or enable protected actions. Per owner instruction, do not delete any branch other than the explicitly approved retired `chatgpt-work` branch.
