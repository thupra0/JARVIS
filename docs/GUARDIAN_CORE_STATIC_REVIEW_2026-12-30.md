# JARVIS Guardian/Core Static Review Checkpoint

**Date:** 2026-12-30  
**Review checkpoint branch:** `chatgpt-resume-2026-12-30` (preserved); documentation consolidated into active `chatgpt-work`.  
**Scope:** Focused source inspection of Guardian IPC/service identity, persistence, action gateway, Executor cancellation boundary and Core contracts.  
**Review type:** Static source review only; not an independent security audit or Windows acceptance.

## Files and line ranges inspected

- `guardian/windows_ipc_service.py` — lines 1–11, 169–430, 431–611.
- `guardian/windows_identity.py` — lines 1–17, 429–641, plus function inventory through line 2106.
- `guardian/authenticated_sqlite.py` — lines 1–201, 201–319, 319–373.
- `guardian/unavailable.py` — lines 1–220.
- `guardian/action_gateway.py` — lines 1–300.
- `guardian/controller.py` — function inventory and lines 1550–1685.
- `executor/registry.py` — lines 64–110.
- `executor/dispatcher.py` — lines 60–363.
- `core/conversation.py` — lines 1–233.
- `core/task_graph.py` — lines 1–209.
- Supporting documentation: Guardian completion worklist, production-gap review, readiness matrix, requirements traceability, storage design, IPC identity ADR, Core conversation contract, owner review and project decisions.

## Confirmed safety properties in the inspected source

1. **Disabled default Guardian assembly:** `guardian/unavailable.py` constructs a FROZEN controller with no persistent repository, deny-all human authorization, unavailable action runtime/evidence/coordinators and zero queued actions. It is a disabled shell, not a production deployment.

2. **Service identity is checked, but service installation is absent:** `GuardianExecutorPipeService.__init__` verifies the current process's restricted Guardian service identity. The service adapter requires a supervisor-derived exact Executor process instance and session. Its module documentation and class contract explicitly say it does not install or register a Windows service.

3. **The service control DACL is intentionally not changed:** `lock_jarvis_service_control_dacl` fails closed with `MAINTENANCE_PRINCIPAL_NOT_CONFIGURED`. Do not bypass this by granting broad SYSTEM/Administrators control or by inventing a maintenance principal. The owner-approved maintenance design must be completed first.

4. **Authenticated SQLite is only a protocol-backed reference:** key custody and monotonic anchoring are interfaces. The repository advances the external anchor before SQLite COMMIT; a crash after anchor advancement can make the anchor newer than the database, which is deliberately fail-closed. Production OS-protected key custody and a genuinely non-rollbackable anchor do not exist in this code.

5. **Action gateway is deliberately narrow:** its constructor rejects any registered operation that is not READ_ONLY and IDEMPOTENT. The gateway has no Executor handler map. Executor completion messages are attestations, not independent proof that arbitrary side effects have ceased.

6. **Cancellation remains cooperative:** `ExecutionContext.safe_point` checks declared safe-point IDs, elapsed time, cancellation and deadline only when trusted handler code calls it. The dispatcher explicitly states that a synchronous authorizer cannot be forcibly preempted and the safe-point implementation cannot preempt a blocked or malicious handler. A hard-kill boundary requires a separately proven contained process and trusted Job Object evidence.

7. **Core has no authority path in the inspected contracts:** the conversation provider receives bounded immutable user/assistant text and returns plain text; the module exposes no network, tools, Guardian, Executor or persistence surface. Task-graph validation checks shape, registered operation IDs, bounds and DAG structure only; it is not authorization.

## Gaps confirmed by this review

- No SCM service installer/entrypoint, stop-control integration or hardened production service-object/process DACL is present.
- No production maintenance principal, protected identity/key enrollment, key rotation/revocation or production Windows key provider is present.
- No proven Session 0 service to interactive-session Executor acceptance on the owner's Windows 11 system.
- No production monotonic anti-rollback anchor implementation is selected or wired.
- No complete process-supervision integration into Guardian's production shutdown/recovery path.
- Cooperative safe points cannot guarantee termination of a blocked/native/non-cooperative handler.
- Core has no selected provider, scheduler, voice stack, persistent task state or full orchestration runtime.

These are already represented in the main worklists and readiness docs. This review does not mark any production gate complete.

## Defect disposition

No new code-level defect is declared from this limited inspection. This is not evidence that the modules are defect-free. The source review did not execute native APIs, reproduce Windows races, inspect every function/branch, or test the integrated system.

## Next engineering actions

1. Design and review the narrow maintenance principal plus service installation/upgrade/uninstall DACL model before writing an installer.
2. Specify a concrete OS-backed Guardian key provider and non-rollbackable anchor; reject software-only file counters as anti-rollback proof.
3. Build a service lifecycle adapter that owns start/stop/recovery and calls the existing service host only after verifying all provisioned identities.
4. Resolve and test Session 0 ↔ interactive-session IPC, including endpoint scoping, service DACL, peer authentication, stop cancellation and same-user availability attacks.
5. Wire the Job Object supervisor to the production service and define independent evidence for process-tree termination and in-flight action reconciliation.
6. Keep non-cooperative/native operations disabled unless they can be contained and independently verified.
7. Advance Core with provider-neutral orchestration and fake providers; do not make a Gemini API call until terms and privacy eligibility are cleared.

## Verification record

No files were modified by this review document. No tests were run. No native Windows APIs were executed. The hosted CI evidence is recorded separately in `PROJECT_RESUMPTION_2026-12-30.md` and is not a substitute for these missing acceptance tests.
