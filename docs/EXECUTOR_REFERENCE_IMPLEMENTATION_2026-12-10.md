# Executor Reference Implementation: Status and Boundaries

- Date: 2026-12-10
- Branch: `chatgpt-work`
- Status: **reference implementation; not operational for real-world side effects**

## Implemented

### Operation registry

`executor/registry.py` provides:
- explicit operation IDs and schema versions;
- typed bounded string, integer and boolean parameter rules;
- exact key validation and rejection of unknown/missing parameters;
- exact integer checks for time and output budgets;
- aggregate UTF-8 parameter-payload limits;
- a maximum of 64 declared parameters per operation;
- strict UTF-8 validation, including rejection of unpaired surrogates;
- immutable registry snapshots and deterministic parameter ordering;
- mandatory human-approval metadata for mutating and external-side-effect operations;
- rejection of automatic idempotent retry metadata for non-read-only operations;
- an empty default registry.

The aggregate parameter-byte budget is a resource bound, not a canonical serialization or action digest. Guardian must independently canonicalize and authorize.

### Output capture

`executor/output.py` provides a bounded append-only byte buffer:
- exact bytes only;
- a strict aggregate limit;
- no partial append on overflow;
- overflow is latched, so later writes remain rejected;
- immutable snapshots.

It does not attach to stdout/stderr, launch processes, open files, or terminate a producer. A future adapter must enforce producer termination and report whether the producer actually stopped.

### In-process reference dispatcher

`executor/dispatcher.py` provides a narrow orchestration seam for trusted, explicitly registered Python handlers:
- handler IDs must exactly match the explicit registry;
- proposal validation is repeated at dispatch time;
- an authorizer callback is mandatory and must return the exact boolean `True`;
- authorization exceptions and malformed proposals fail closed;
- handlers receive immutable parameter snapshots;
- dispatch is serialized within this process, with queue wait included in the cooperative request deadline;
- handlers can check cooperative cancellation and deadlines;
- output is aggregated under the proposal's strict byte budget;
- output overflow, timeout, cancellation and handler failure have distinct result statuses;
- exception messages are not copied into results.

**Critical limits:** this dispatcher is not a security boundary. The authorizer callback is supplied by the same process and is not authenticated Guardian IPC or proof of human approval. A Python handler can ignore cancellation/deadline checkpoints, block forever, mutate process state, or perform side effects. The timeout is cooperative and cannot forcibly stop a handler. The request deadline covers time waiting for the process-local serial slot and handler work, but not proposal validation or the authorizer callback. The serialization lock is process-local. Register only trusted, side-effect-free test handlers. Never register planner-generated code, shell commands, or real-world adapters here.

## Intentionally not implemented

The following remain blocked by unresolved Guardian/Windows security requirements and owner decisions:
- production worker process and OS-enforced isolation;
- OS-authenticated Core/Executor identity and authenticated IPC;
- capability transport and Guardian-owned authorization/approval integration;
- filesystem, shell, process, browser, UI, network or ERP adapters;
- hard cancellation, hard timeout enforcement, descendant accounting and crash reconciliation;
- target canonicalization for paths, URLs, reparse points, handles or executable identity;
- persistence of execution receipts and recovery of interrupted actions;
- trusted packaging, deployment and update integrity for workers.

No generic shell or arbitrary-code operation is registered. Do not add one as a shortcut.

## Verification

The repository workflow runs the complete unittest suite three times on each of Python 3.11, 3.12 and 3.13 using hosted Windows runners. Final dispatcher verification: [48547959290](https://github.com/thupra0/JARVIS/actions/runs/48547959290), with all nine jobs passing and 233 tests per job (2,097 successful test executions). The final matrix includes the bounded queue-wait test.

Hosted tests cannot certify local Windows IPC, process containment, DACLs, path/reparse behaviour, or cancellation of real processes. Those remain laptop-only gates. The local Windows harnesses and the full current suite still need to be rerun on the owner's laptop.

## Verdict

The registry, bounded output capture and cooperative in-process reference dispatcher are implemented. The Executor is **not complete for operational use** and must not execute real-world side effects. The missing Guardian authorization bridge and OS-enforced worker boundary are deliberate release blockers, not optional polish.
