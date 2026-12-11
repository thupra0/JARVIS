# Guardian engineering log — 2026-12-11

## Scope of this update

This entry records the backup/recovery addition, correction of the first Windows CI failure, and the expanded verification sequence. It is an engineering record, not a security certification.

## Work completed

- Added `guardian/sqlite_backup.py` with SQLite online backup, full integrity/schema/application-ID validation, temporary same-directory copy and atomic replacement.
- Added backup/restore regression coverage for state and audit preservation, corrupted/unrelated database rejection, compare-and-swap contention with 16 simultaneous writers, and recovery of an unresolved action from a pre-completion backup.
- Corrected the Windows filename regression fixture: the previous fixture contained `?`, which is not a valid Windows filename. The supported test now uses spaces and `#`, both valid Windows filename characters. The initial failure was in the test fixture's attempt to create an invalid Windows path, not in Guardian authorization or the backup helper.
- Updated the backup helper to use URI-encoded SQLite read-only file URIs for paths containing reserved URI characters.
- Added `tools/guardian_smoke_test.py`, which composes focused Guardian controller, capability lifecycle, SQLite persistence/recovery, Executor reference-flow, disabled-assembly and Windows supervisor reference tests.
- Updated `.github/workflows/guardian-policy-tests.yml` to run, in order, the focused backup/recovery tests, Guardian smoke suite, full unittest suite and real Windows Job Object supervisor adapter harness on every Windows/Python matrix job.

## Verification sequence

Run from the repository root in the activated virtual environment:

```powershell
python -m unittest tests.test_guardian_sqlite_backup_recovery -v
python -m unittest discover -s tests -t . -v
python -m tools.windows_job_harness.test_supervisor_adapter
python -m tools.guardian_smoke_test
```

The CI workflow runs the backup suite, smoke suite, full suite and supervisor harness on Python 3.11, 3.12 and 3.13, with three repetitions per version. A workflow is green only when all steps in all nine jobs pass.

## Findings and limitations

- The earlier all-job failure was traced to the test's invalid Windows filename containing `?`. The failure occurred before the backup helper was called.
- The smoke runner exercises reference integrations and fake/in-memory ports. It is not a real Core/Guardian/Executor multi-process smoke test.
- The Job Object harness runs a real disposable child process on the hosted Windows runner, but local Windows 11 execution on the owner's laptop remains a separate verification step.
- Guardian still has no authenticated Windows IPC transport, OS-enforced Core/Executor role identity, production worker isolation, handle-based path/reparse-point defense, production human-authentication adapter, or end-to-end production side-effect adapter.
- SQLite backup is local file backup only. It is not encrypted, off-device, authenticated, anti-rollback or a complete disaster-recovery solution.

## Status

Verification is pending for the workflow triggered by the latest commit. Do not mark Guardian production-ready or begin real desktop automation based solely on this reference implementation.
