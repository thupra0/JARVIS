# JARVIS failure, stress, backup and disaster-recovery plan

Status: test plan and reference backup helper. This is not a production recovery certification. The Guardian SQLite repository and backup helper remain reference implementations until the Windows storage boundary, ACLs, key management, operational integration and restore procedure are approved and tested locally.

## Safety rules
- Run fault injection only against temporary test directories and disposable processes. Never target the user's real files, Windows installation, credentials, browser profile, or production data.
- Stress tests must have explicit worker, duration, memory, output and disk limits. Do not run unbounded load on the 8 GB development laptop.
- Red-team tests are confined to the repository's local test harness and mock adapters. No third-party systems or public services are targets.
- A test pass means only that the tested scenario behaved as asserted. It is not proof of security or production readiness.

## Current automated coverage
| Area | Current coverage | Important gap |
|---|---|---|
| Input/error handling | Strict protocol envelope, malformed frame corpus, hostile Python subclasses, invalid types | No live named-pipe transport or real peer-credential boundary |
| Protocol attacks | Authenticated frame tampering, replay/sequence rejection, duplicate JSON key rejection, aggregate node limits | No independent cryptographic review or key bootstrap |
| Executor failure | Handler exceptions, cancellation, timeout, output overflow, observer failures | In-process dispatcher is not a process-isolation boundary |
| Guardian policy | Capability lifecycle, FREEZE races, stale revision and fail-closed behavior | No complete multi-process production wiring |
| SQLite integrity | Schema/application checks, quick integrity checks, atomic state+audit commits, corruption rejection | No ACL, tamper-evident audit chain, rollback resistance or host compromise defense |
| Concurrency | Multi-instance compare-and-swap and 16 simultaneous stale-revision contenders | Not a sustained throughput or resource-exhaustion benchmark |
| Backup/restore | SQLite online backup, full integrity check, same-directory atomic replacement, restore round-trip and corrupt-backup rejection | No off-device copy, encryption, scheduled backup, retention or power-cut test |
| Windows supervision | Job Object reference tests and failure-path harness | Must run on the actual Windows laptop; not proof of all process-tree failure modes |

## Backup helper
guardian.sqlite_backup.create_verified_backup(source, backup) creates a point-in-time SQLite backup using SQLite's backup API, validates the resulting database, then atomically replaces the destination. The destination directory must already exist. The source and destination must be different absolute paths.

restore_verified_backup(backup, destination) validates the backup first, copies it to a temporary file beside the destination, validates the copy, then atomically replaces the destination. Stop Guardian and close every connection before restore. If replacement fails (for example, because Windows still has the database open), the helper raises and leaves the original destination in place.

These helpers do not encrypt backups, authenticate them, prevent an attacker from replacing both database and backup, or protect against rollback. A backup on the same laptop is not disaster recovery against disk loss, theft, ransomware, or account compromise. Keep a separately protected offline/off-device copy before calling the system recoverable.

## Repeatable test commands
From the repository root in the activated virtual environment:

```powershell
python -m unittest tests.test_guardian_sqlite_backup_recovery -v
python -m unittest discover -s tests -t . -v
python -m tools.windows_job_harness.test_supervisor_adapter
```

The SQLite stress test starts 16 concurrent writers using the same expected revision. Exactly one may commit; all others must observe a revision conflict. The backup tests verify state and audit restoration and ensure corrupt/unrelated files are rejected without changing the destination.

## Disaster-recovery scenarios still required
1. Kill a disposable Guardian process at each durable transition boundary: before transaction, after state update but before audit insert, after commit, after action-start record, and before terminal record. Verify SQLite atomicity and that every ambiguous in-flight action remains unresolved and fail-closed.
2. Simulate disk-full and permission-denied errors in a temporary directory. Verify no action is authorized when persistence fails.
3. Restore a verified backup into a fresh temporary path, reopen it with a new repository instance, compare state, audit tail and unresolved-action set.
4. Test backup while writes are occurring and prove the snapshot is internally consistent. Do not assume the newest transaction is included unless the backup API snapshot semantics establish it.
5. Test Windows process termination, parent crash, child crash, handle cleanup, and Job Object closure on the actual Windows host.
6. Test path substitution, symlinks/reparse points, alternate data streams, UNC/device paths and destination replacement behavior on Windows.
7. Measure recovery time and recovery point under a documented workload before setting RTO/RPO targets. No RTO/RPO is claimed yet.

## Exit criteria before operational use
- All automated tests pass on Python 3.11, 3.12 and 3.13 on Windows.
- The local Windows harness passes on the actual target laptop.
- A separate offline/off-device backup exists and a restore drill succeeds.
- ACLs, backup encryption/key handling, retention and tamper/rollback detection are designed and reviewed.
- Guardian refuses to resume if storage is corrupt, unavailable, stale or has unresolved actions.
- End-to-end tests prove Guardian authorization, process supervision, Executor work and durable terminal evidence are connected across real process boundaries.