# Claude → ChatGPT Handoff — Guardian IPC availability red-team (2026-12-20)

## 1. Repository and state

- Repository: `thupra0/JARVIS`; branch: `chatgpt-work` (no merge to `main`, no force-push).
- Base commit before this session: `8e2e35a0f313bb36804076449822c11ad73a496eea735d3027ec5b6c21fdbfd1`.
- Code + tests: `81dd0c7c4145515e4c739d2e438192946b17aaee150595a6c710bfea64a80f48`.
- Documentation: `9fac2c20e631299f468aeb0d69cf7c0f52abb29bda080f1b753c67a34e986c16`.
- This handoff file is committed on top of those. Its own hash cannot be written inside it; run `git log -1 -- CLAUDE_TO_CHATGPT_HANDOFF.md` to get it.
- Guardian is **NOT PRODUCTION-READY**. Nothing here changes that.

## 2. What was done

Static review of the Guardian named-pipe transport and single-session service loop against the nine assigned scenarios, then three fixes written test-first (tests were run against unfixed code and failed for the predicted reasons before the fix was applied).

## 3. Findings and fixes (all in `guardian/windows_ipc_service.py`)

| ID | Severity | Problem | Fix |
|---|---|---|---|
| RT-50 | Low/Medium | Native endpoint-create failure (squatted first instance) and expired native connect/read/write waits are raised as `WindowsPeerIdentityError`, so `serve_next_connection()` reported them all as `PEER_OR_HANDSHAKE_REJECTED`. The old squatting test simulated `OSError`, which the real transport never raises. | New result code `ENDPOINT_CREATE_FAILED`; exact codes `PIPE_CONNECT_TIMEOUT`/`PIPE_READ_TIMEOUT`/`PIPE_WRITE_TIMEOUT` map to `CONNECTION_CLOSED_OR_TIMED_OUT`; `*_DISCONNECT_FAILED` and identity failures stay `PEER_OR_HANDSHAKE_REJECTED`. Informational only; still fails closed. |
| RT-51 | Medium (availability, fails safe) | The wait loop's backstop deadline was fixed once after the handshake, so every session was closed at about `receive_timeout_ms + 2 s` (~122 s default) even when active. Each new session re-FREEZEs a RUNNING Guardian, so a healthy Executor would force periodic FREEZE and human RESUME. | Backstop is now an idle deadline that restarts when `multiplexer.received_count` advances. Idle peers still close at `receive_timeout_ms + 2 s`. |
| RT-52 | Low | With `stop_event` already set, the service still created a new first-instance pipe and waited in a handshake. | Returns `SERVICE_STOP_REQUESTED` before taking the lock or creating an endpoint. Mid-handshake interruption is NOT fixed (see O4). |

**RT-51 needs your review.** It changes session-lifetime semantics. I found no `SERVICE_WAIT_TIMEOUT` in any test or doc, so I treated the fixed deadline as unintended, but no session-lifetime or key-rotation policy exists in the repo and I did not invent one (O5).

## 4. Files

Modified: `guardian/windows_ipc_service.py`, `tests/test_guardian_windows_ipc_service.py`, `docs/GUARDIAN_RED_TEAM_2026-12-11.md`, `NEXT_ACTIONS.md`, `PROJECT_STATUS.md`, `SESSION_LOG.md`. Added: this file.

Inspected: `PROJECT_RULES.md`, `ARCHITECTURE.md` (read late — see SESSION_LOG), `DECISIONS.md`, `OWNER_REVIEW.md`, `NEXT_ACTIONS.md`, `PROJECT_STATUS.md`, `SESSION_LOG.md`, `docs/GUARDIAN_IPC_TRANSPORT_ADR_2026-12-19.md`, `docs/GUARDIAN_RED_TEAM_2026-12-11.md`, `.github/workflows/guardian-policy-tests.yml`, `guardian/windows_ipc_service.py`, `guardian/windows_ipc.py`, `guardian/windows_ipc_control.py`, `guardian/windows_identity.py` (pipe create/connect/read/write/preflight/HELLO), `guardian/controller.py` (freeze path), `guardian/action_gateway.py`, `ipc/multiplexer.py`, `executor/windows_client.py`, `tests/test_guardian_windows_ipc_service.py`, `tests/test_guardian_capability_controller.py`.

## 5. Tests actually run (Linux, mocked transport only)

Environment: Linux 6.18.44; Python 3.11.18, 3.12.3, 3.13.18 (3.14 unavailable locally). Not Windows.

- `python3.13 -m unittest discover -s tests -t .` on pristine `8e2e35a`: Ran 742, errors=7, skipped=9. The 7 errors are Windows-only imports.
- Same command after the fix on 3.11, 3.12, 3.13: Ran 750 each, the same 7 errors, 9 skipped, no failures.
- `python3.x -m unittest tests.test_guardian_windows_ipc_service`: 29 tests OK on each version (21 existing + 8 new).
- Repeat runs: new class 40× on 3.13, and service+control+multiplexer modules 25× on 3.11, 0 failures.
- `python3.13 -m compileall -q guardian core executor ipc tests tools`: OK.
- `python3.13 -m tools.guardian_smoke_test`: cannot run on Linux (`tests.test_guardian_windows_job_reference ... require Windows`); identical on pristine HEAD. **Not run, not claimed.**
- The 8 new tests are mocked-transport. They are not native flood, squatting or cross-process evidence.

## 6. CI

**Inspected.** Branch head `362576886392d069f4ef70d6460ca9fddd01d2744e13631e0fd207163a2d27ba` (code + docs + handoff): Guardian policy tests run [50585747748](https://github.com/thupra0/JARVIS/actions/runs/50585747748) succeeded on **12/12 Windows jobs** (Python 3.11/3.12/3.13/3.14 × 3). Per job from the log: 771-test full suite, 131-test smoke suite, 29-test service module; no FAILED/Traceback lines. Secret scan [50585747699](https://github.com/thupra0/JARVIS/actions/runs/50585747699) succeeded. These are hosted results only: the new tests are mocked-transport, and no owner-machine Windows 11 run occurred. A later docs-only commit records this; its own CI was not inspected, so run `gh run list --branch chatgpt-work --limit 3` first.

## 7. Open items (not fixed; full detail in the red-team doc)

- **O1** No production accept loop; nothing outside tests calls `serve_next_connection()`. Any loop must avoid long sleeps after a rejection.
- **O2** (Windows-only) The pipe is closed and recreated after every session, so the name briefly does not exist: Executor connect gap plus a same-user squat window. Unverified natively. Candidate design: hold the first instance for the service lifetime and recycle with `DisconnectNamedPipe`+`ConnectNamedPipe`.
- **O3** `ExecutorGuardianClient.connect()` is single-shot and permanently closes the client on failure. Reconnect policy is a design/owner decision.
- **O4** Stopping mid-handshake can take up to about three sequential `timeout_ms` waits.
- **O5** No maximum session lifetime / key-rotation policy (owner decision).
- **O6** Native acceptance still required: sustained same-user flood with process churn, squatting against an installed service, slow-client starvation, FREEZE latency under load, Executor connect success during a flood.
- **O7** DACL lets the Executor user SID do data I/O, so a same-user non-AppContainer process can open the endpoint and is rejected only after connect (documented design, RT-30).

Reviewed and **not** reported as defects: the unguarded `detach()` in the service `finally` block (no realistic raising path), limiter exemption inactive with unset creation time (rejected at construction), uncounted abandoned connections (cheap, no token work).

## 8. Needs owner approval

RT-51 lifetime semantics and any session-lifetime/rekey policy (O5); Executor reconnect policy (O3); any change to hold-first-instance (O2); all native Windows flood/squatting tests and anything touching service installation or administrator rights.

## 9. Production blockers (unchanged)

Installed SCM service, Session 0↔interactive transport, logon-SID endpoint scoping, key provisioning/rotation/revocation, authenticated persistence with anti-rollback, process containment/descendant accounting, real Core/Executor processes, native flood/squatting/under-load results, owner Windows 11 validation, independent review.

## 10. Single best next task

**Review RT-51 (session-lifetime semantics), then plan the owner-gated native Windows test for O2/O6** (instance-recreate gap, squatting, flood). Hosted CI is green, but every new test is mocked-transport, so no native availability claim is yet evidenced.

## 11. Commands / checks

```
git fetch origin chatgpt-work && git log --oneline -5
git diff 8e2e35a..HEAD -- guardian/windows_ipc_service.py
python -m unittest tests.test_guardian_windows_ipc_service -v
python -m unittest discover -s tests -t .
python -m tools.guardian_smoke_test        # Windows only
gh run list --branch chatgpt-work --limit 5
gh run view <run-id> --log-failed
```

Observed on Windows CI: 771 full-suite tests per job with no errors, and Python 3.14 passed (I could not run it locally).
