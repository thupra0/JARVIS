# Non-installing Guardian service-control bridge prototype

Status: portable Python callback/worker bridge prototype only. This is not a Windows SCM service host and is not installable.

## Purpose

Exercise the security-critical separation between a short SCM callback and Guardian's normal worker-thread FREEZE path before any native service dispatcher is written.

The bridge is deliberately limited to:
- signal-only emergency FREEZE from the callback path;
- coalesce repeated power/session/stop signals;
- wake a service worker;
- invoke the normal durable GuardianController.freeze() only when the worker calls process_pending();
- preserve STOP/SHUTDOWN intent without confusing either event with human DISENGAGE. Accepted STOP/SHUTDOWN also latch the current controller instance as stopping so RESUME cannot reopen it.

## Event policy

| Event | Callback action | Worker action |
|---|---|---|
| STOP | signal FREEZE; record stop request; wake; report STOP_PENDING before handler returns | persist/notify FROZEN; later host owns cleanup and final SCM status |
| SHUTDOWN | signal FREEZE; record shutdown request; wake; report STOP_PENDING before handler returns | persist/notify FROZEN; no long PRESHUTDOWN drain |
| POWER_SUSPEND / POWER_RESUME | signal FREEZE; wake | persist/notify FROZEN |
| SESSION_LOCK / LOGOFF / DISCONNECT | signal FREEZE; wake | persist/notify FROZEN |
| SESSION_UNLOCK / LOGON | reassert FREEZE; wake | persist/notify FROZEN; never auto-resume |
| INTERROGATE | read-only accepted result | none |
| PRESHUTDOWN | not accepted | none |

The Python model calls signal_emergency_freeze(), takes the bridge's in-process lock to set flags, and sets a threading.Event. For accepted STOP/SHUTDOWN, the fake lifecycle layer reports STOP_PENDING before the modeled handler returns. It does not call freeze(), write SQLite, wait for IPC, terminate processes, join threads, or authenticate a human.

**Native callback limitation:** this Python path uses locks (including the controller's emergency-signal lock) and is not guaranteed non-blocking. Microsoft instructs HandlerEx callbacks to avoid potentially blocking operations such as taking locks. Do not call this Python `handle_control()` directly from a native HandlerEx callback. A native adapter must use lock-free/atomic signaling (for example, an interlocked latch plus a wake event), report STOP_PENDING with `SetServiceStatus` after accepted STOP/SHUTDOWN, and return promptly. The worker performs durable FREEZE and cleanup. The Python tests do not establish native callback responsiveness or lock-free behavior.

process_pending() must be called by the service coordinator/worker thread. It invokes freeze() and returns the captured STOP/SHUTDOWN intent. It does not claim that peer notification, process cleanup, worker termination, or action reconciliation succeeded. A future host must not report SERVICE_STOPPED until its separately reviewed cleanup/evidence contract is satisfied.

## Implementation and tests

- Module: guardian/service_host_prototype.py
- Tests: tests/test_guardian_service_host_prototype.py
- The tests construct the in-process GuardianController with in-memory test adapters and exercise the callback/worker boundary.
- `process_pending()` retains a pending FREEZE request when the worker raises, when closed-state verification fails, when the resulting closed Guardian state is not durable, or when the peer FREEZE notification is pending/unavailable. Local persistence and peer gate notification are separate completion conditions; an `applied=True` result alone is not proof that the Executor acknowledged FREEZE. It does not leave the wake event permanently set after failure, avoiding a tight retry loop while storage is unhealthy. The portable bridge exposes `freeze_pending`; `GuardianServiceWorkerRetryPolicy` provides capped delays of 1, 2, 4, 8, 16 and 30 seconds (30 seconds thereafter). A future worker should pass the delay to `wait_for_work(timeout=...)`, re-check pending work after either a new event or timeout, and reset the policy only after the closed state is durably persisted and `freeze_pending` is false (peer notification completed or the Guardian is already terminal). New control events wake the wait early. The model does not sleep or retry work itself; the delay is not evidence that storage recovered or that SCM shutdown may complete.
- No native SCM API, ctypes binding, service registration, service DACL, service account, installer, Task Scheduler task, elevation or machine configuration is used.

## Explicit non-goals and blockers

This prototype does not implement:
- StartServiceCtrlDispatcher, ServiceMain, RegisterServiceCtrlHandlerExW, SetServiceStatus, SCM status checkpoints or exit codes;
- SCM service start/recovery configuration;
- native power/session event subscription or Windows callback ABI validation;
- service identity, service SID, executable/data/pipe DACLs or protected key provisioning;
- actual Guardian service composition, production persistence/key/anti-rollback providers, human control channel or Executor interactive-session launcher;
- stop-time process supervision, descendant accounting, unresolved-action reconciliation or verified cleanup.

The selected Manual start, bounded 5/30/120-second unexpected-failure restarts, normal DISENGAGED no-restart behaviour and FREEZE-on-power/session defaults are design decisions only (DECISIONS.md §14). They are not applied to Windows.

Guardian remains NOT PRODUCTION-READY. Protected actions remain disabled.

## Fake SCM lifecycle/status model

A separate portable model now exists in `guardian/service_status_model.py`, with deterministic tests in `tests/test_guardian_service_status_model.py`. It models only the ordering and status invariants needed before a native `ServiceMain` adapter is considered:

- Register the modeled control handler before the first `START_PENDING` report.
- Keep accepted controls empty during startup; advance checkpoints only while pending.
- Advertise STOP, SHUTDOWN, power and session controls only after the modeled service reaches SCM `RUNNING`. This does not imply Guardian's internal state is RUNNING or action-ready.
- The short service-handler model delegates to the signal-only bridge, latches the current Guardian controller instance as stopping, and reports `STOP_PENDING` for accepted STOP/SHUTDOWN before returning. The worker persists FREEZE and performs later cleanup; the callback does not perform persistence, peer notification or cleanup.
- Preserve stop checkpoints across repeated worker polls.
- Do not report SCM `STOPPED` unless the Guardian closed state is durable, the bridge has no pending FREEZE/peer-notification work, and the fake cleanup input is true. Failed persistence, pending/unavailable peer notification or incomplete cleanup remains `STOP_PENDING`.
- A failed startup remains `STOP_PENDING` until both cleanup and Guardian's current closed state are verified. Both the immediate `complete_startup(..., cleanup_verified=True)` path and later `complete_failed_startup_cleanup()` require `closed_state_is_durable()`; exceptions or a non-durable/RUNNING Guardian keep the service pending. Generic `complete_stop()` rejects this state, preserving the original nonzero startup failure code. The durability check is still only a model-level query, not native SCM or process-cleanup evidence.
- SCM `STOPPED` does not mean Guardian `DISENGAGED`; the model leaves Guardian FROZEN.

The cleanup flag is deliberately a fake test input, not a production evidence provider. This model does not call native SCM APIs, validate callback ABI, install/register a service, change DACLs, create processes, or establish that real workers/descendants have terminated. It is not a production host and must not be wired into a release composition root.


### SCM status ordering under worker failure

The fake lifecycle model reports `STOP_PENDING` in the accepted STOP/SHUTDOWN handler path before that handler returns, matching the Windows SCM status contract. Durable FREEZE, peer notification and cleanup remain worker-thread work. The worker also re-checks retained stop/shutdown flags on success and exception paths to cover a callback racing with its initial snapshot. The model represents status reporting only; a native HandlerEx implementation must call `SetServiceStatus` and implement its own bounded retry/escalation policy.


### Portable worker retry policy model

The prototype now includes `GuardianServiceWorkerRetryPolicy` and the read-only `freeze_pending` property:

- Consecutive failures yield 1s, 2s, 4s, 8s, 16s, then a capped 30s delay.
- Retries continue with a capped interval; the policy does not stop trying after a fixed count. A permanently unhealthy Guardian remains closed and must remain `STOP_PENDING`.
- The worker loop is not implemented here. A future worker should call `wait_for_work(timeout=delay)`; a new control signal interrupts the wait, while timeout triggers a check of `freeze_pending`.
- Reset the failure count only after `closed_state_is_durable()` succeeds. Do not reset merely because `process_pending()` returned or because a timer elapsed.
- Do not advance SCM checkpoints just because a retry timer elapsed. Report progress only when a real lifecycle/persistence stage advances.

This is a deterministic scheduling policy model, not a native worker, timer service or production retry guarantee.
