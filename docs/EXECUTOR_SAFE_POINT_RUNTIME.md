# Executor named safe-point runtime contract

## Implemented reference behaviour

For an operation registered with `CancellationMode.SAFE_POINT`, the dispatcher passes its immutable `CancellationContract` into `ExecutionContext`. The trusted handler must call `context.safe_point(checkpoint_id)` with an exact ID declared in `safe_point_ids`. Every ID in the declared safe_point_ids tuple must be reached at least once before the handler can return success. An undeclared ID, missing checkpoint, or caught-and-suppressed contract violation is rejected. The dispatcher detects a checkpoint interval that exceeds `max_safe_point_ms` and returns a timeout result.

## Evidence boundary

This is cooperative runtime instrumentation, not a hard execution deadline or security boundary. Python cannot preempt a handler blocked in native code, sleeping, deadlocked, or deliberately avoiding calls to `safe_point`. A late checkpoint is detected only when the handler next calls the context or returns. A malicious handler can still perform side effects between checkpoints. Therefore:

- SAFE_POINT operations must remain trusted code and must not be enabled against untrusted planner/provider code.
- Do not interpret a successful checkpoint as proof that an external side effect was rolled back or did not happen.
- A handler that fails its contract has still run after Guardian STARTED; the terminal result reports handler failure or timeout, not rollback.
- Non-cooperative or uncontained side-effecting operations remain disabled.
- Guardian's independent action authorization, process containment, terminal evidence and same-user attacker acceptance gates are unchanged.

The default Executor registry remains empty. No real desktop, shell, filesystem mutation, browser or ERP operation is enabled.
