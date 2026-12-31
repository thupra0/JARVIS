# Guardian named-pipe service/client static review — 2026-12-31

## Scope

Static review of the `work` branch at pre-fix commit `f2be02eb24a866fdca4dc61b0a292215a3149e0019dbc23350a31d28a90d4b3d`, covering:

- `guardian/windows_ipc_service.py`: sequential accept loop, process-attempt limiter, teardown and worker-drain handling.
- `guardian/windows_ipc.py`: server/client handshake and native pipe-handle ownership transfer.
- `guardian/windows_identity.py`: process-token preflight, process-instance/session binding, overlapped I/O cancellation and peer identity verification.
- `tests/test_guardian_windows_ipc_service.py`: limiter, service-loop and mocked availability regressions.
- `docs/GUARDIAN_IPC_THREAT_MODEL.md` and `docs/GUARDIAN_IPC_AVAILABILITY_NATIVE_TEST_PLAN_2026-12-20.md`: threat assumptions and native acceptance gates.

This was a GitHub source review only. No local checkout, Windows execution, service installation, elevation, native flood test, endpoint-squatting test, or owner-machine acceptance was performed.

## Finding: per-process rejected attempts bypassed aggregate accounting

**Severity: Medium availability weakness; no authentication bypass identified.**

The limiter's `allow()` method previously appended to `_global_attempts` only after the per-process limit passed. Once one process instance reached `max_attempts`, every later attempt from that same process returned `False` without consuming aggregate budget. The service still had to create/accept a pipe and perform OS process identity preflight before the limiter decision. Consequently, a single process could continue producing rejected handshakes indefinitely without exhausting the intended aggregate window.

The fix charges every identified untrusted attempt to the aggregate window before applying the per-process decision. The exact supervised Executor remains exempt because `_admit_pipe_peer()` returns before calling the limiter only when PID, creation FILETIME and session all match the supervisor-provided expectation. Unidentified peers continue to use the separate aggregate-only path.

A regression test verifies that a per-process-rejected attempt consumes aggregate capacity, PID churn cannot reset the aggregate budget, and the budget expires after the configured window.

## Other reviewed boundaries

- The service is sequential and refuses overlapping sessions; endpoint creation failure remains fail-closed and distinguishable from peer rejection.
- The handshake performs OS process identity preflight before waiting for HELLO, binds PID to a retained process handle and creation time, checks session and AppContainer identity, and rechecks the pipe PID.
- The authenticated session key is issued only after identity preflight; the key is ephemeral per connection.
- Teardown revokes the connection before multiplexer shutdown, closes transport, waits for inbound workers, and permanently disables further accepts if cleanup/drain cannot be proven.
- The service still closes and recreates the first-instance pipe after each session. Logon-SID scoping, Session 0-to-interactive IPC, endpoint ownership/DACLs, sustained native flood/starvation, persistent-handle evaluation and native stop/cancellation races remain open.

No additional source-level authentication bypass was established in this bounded review. This is not an independent security review or evidence of native Windows availability.

## Verification status

- Regression test `test_per_process_rejections_also_consume_aggregate_attempt_budget` passed in hosted Windows safety-core run [53017922182](https://github.com/thupra0/JARVIS/actions/runs/53017922182): **12/12 jobs passed** across Python 3.11–3.14 × 3. The inspected Python 3.13 job passed **982 full-suite tests**, including the new regression, compileall, Windows Job Object tests, AppContainer probes, native SCM callback self-tests and the integrated AppContainer launch probe.
- Full-history secret scan [53017922246](https://github.com/thupra0/JARVIS/actions/runs/53017922246) passed on the same code commit `ce226c25c670e4131d37a095f4651e451b01ac3fab4d5d81b20ba9c7afabd779`.
- Local tests were not run because this environment has GitHub source access but no attached working repository checkout or Windows runtime.
- Production gates remain unchanged: Guardian is **NOT PRODUCTION-READY**, default operation registries stay empty, protected actions remain disabled, and real ERP access remains prohibited.
