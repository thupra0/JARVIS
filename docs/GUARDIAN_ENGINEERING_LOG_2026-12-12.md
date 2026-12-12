# Guardian Engineering Log — 2026-12-12

## Scope

Repository: `thupra0/JARVIS`  
Base branch: `chatgpt-work`  
Base commit: `c25fa6bdfbc6f655896d710d3f381cc10d1be17053c93e0620bc75406fa47305`  
Working branch: `chatgpt/guardian-session-budget`

## Change

The serialized Guardian named-pipe service previously bounded the number of messages per authenticated connection but had no independent wall-clock limit for the entire session. A slow authenticated peer could therefore keep the single-session service occupied by repeatedly taking time on each request, up to the per-I/O timeout.

The service now applies a finite session budget (30 seconds by default; strict configurable range 1–120 seconds). Each gateway request receives a reduced per-I/O timeout based on the remaining budget. When the budget is exhausted, the existing cleanup path revokes unused connection grants and closes the channel.

## Files changed

- `guardian/windows_ipc_service.py`: session budget, monotonic clock dependency, bounded per-I/O timeout calculation, expiry reason code, and factory forwarding.
- `tests/test_guardian_windows_ipc_service.py`: slow-peer budget test, timeout reduction assertions, invalid-budget checks and factory forwarding test.
- `ARCHITECTURE.md`: records the new prototype bound and explicitly limits its security claim.
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`: tracks the completed code change and pending validation/remaining flood tests.
- `NEXT_ACTIONS.md`: records the branch checkpoint and evidence status.

## Validation

- Reviewed the committed source and test diff from GitHub; exact implementation commit: `1b369b71663de1f46303bea4b34518cb670ab0894f3e293d657fe67672963b94`.
- Hosted Windows CI run [48976638718](https://github.com/thupra0/JARVIS/actions/runs/48976638718): **12/12 jobs passed**, covering Python 3.11, 3.12, 3.13 and 3.14 with three repetitions each.
- The complete unittest suite reported **690 tests passed in every job**. The focused Guardian IPC service test module reported 10 tests passed, including both new session-budget tests.
- All workflow stages passed, including compileall, Guardian/Executor integration tests, Job Object supervisor harnesses, disposable AppContainer identity and process-object probes, native named-pipe peer probe build, and the integrated AppContainer launch/pipe probe.
- Hosted runner environment: Windows Server 2025 (build 10.0.26100). This is hosted Windows evidence, not the owner's Windows 11 laptop.
- Owner Windows 11 validation: PENDING.
- Production service installation, Session 0 integration, unauthenticated flood resistance, endpoint-squatting resistance and production readiness: NOT ESTABLISHED.

## Limitations

This is not unauthenticated connection rate limiting. It does not prove resistance to concurrent floods, endpoint squatting, Session 0 service/interactive Executor integration, or denial-of-service against a production Guardian service. The default operation registries remain empty; no real desktop action is enabled. No production service was installed. No changes were made to `main`.
