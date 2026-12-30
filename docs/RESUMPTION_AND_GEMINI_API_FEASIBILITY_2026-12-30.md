# JARVIS Gemini API and Guardian/Core Feasibility Notes

**Date:** 2026-12-30  
**Active working branch:** `chatgpt-work`  
**Preserved documentation checkpoint:** `chatgpt-resume-2026-12-30`  
**Starting commit:** `3ceb63e943e8bff2914afe46b917e67323ec13288fd9f25af3b92fa09b28294c`  
**Base:** `chatgpt-work`  
**Authority:** Routine documentation review; project remains suspended.  
**Production verdict:** **NOT PRODUCTION-READY.**  
**Budget:** ₹0. No billing, paid API, purchase, hosting, or hardware upgrade is authorized.

## 1. Scope of this documentation checkpoint

The owner explicitly reopened JARVIS after the 2026-12-30 suspension record and requested that safe work continue toward Guardian and Core completion. This record supersedes the suspension's "no active implementation" status only for work on this new branch. It does not waive any separate owner-approval, independent-review, local-machine, installation, elevation, or protected-action gate.

The historical `PROJECT_PAUSE_2026-12-30.md` remains intact. It records the correct decision at the time it was made. The owner has now chosen to resume; no prior history is rewritten.

Routine review recorded in this checkpoint:
- Re-read `PROJECT_RULES.md`, `ARCHITECTURE.md`, and `DECISIONS.md` from the repository branch.
- Reconciled the pause/status/task queue and inspected the Guardian completion worklist, production-gap review, readiness matrix, Core build plan, Core conversation contract, IPC identity ADR, storage design and owner-review gates.
- Inspected the current repository root and the tracked Guardian, Core, Executor, test and documentation inventories.
- Verified the current branch head and latest relevant hosted Windows workflow evidence.
- Researched current official Gemini API pricing, rate-limit and Additional Terms pages.
- A temporary documentation checkpoint branch was created. Its documentation-only changes are being consolidated into `chatgpt-work`; the temporary branch is preserved and must not be deleted. No changes were made to `main`.

No production code was modified in this checkpoint. No tests were run by this checkpoint. The report must not be interpreted as a new test result.

## 2. Verified repository baseline

The source snapshot immediately before resumption was `chatgpt-work` at `3ceb63e943e8bff2914afe46b917e67323ec13288fd9f25af3b92fa09b28294c`. It is the five-document suspension update; the latest implementation changes predate it.

The latest relevant Guardian/Windows implementation checkpoint inspected in GitHub Actions was commit `1f12fef18fd25af46e96152b6935b03e34d2c0c9aa924961dd0e59d21305cecc`:
- Safety-core run [50626145334](https://github.com/thupra0/JARVIS/actions/runs/50626145334) completed successfully with **12/12 Windows jobs** across Python 3.11–3.14, three repetitions each.
- An inspected Python 3.11 job log reports **890 full-suite tests passed**, plus the focused Guardian/IPC/Executor and Windows harness steps.
- The preceding run [50625960157](https://github.com/thupra0/JARVIS/actions/runs/50625960157) failed in the focused Guardian smoke step because a test expected a Windows handle wrapper but received an integer (`AttributeError: 'int' object has no attribute 'value'`). The following test-only commit `1f12fef` corrected the fixture/assertion; run 50626145334 then passed. The failure and correction are both retained as history.
- This is hosted Windows Server CI evidence for the tested reference code. It is not owner-laptop Windows 11 acceptance, installed-service acceptance, or proof of the complete same-user attacker threat model.

The repository contains these meaningful foundations:
- Guardian state/controller, typed transitions, one-use capabilities, action gateway, fail-closed unavailable assembly, SQLite and authenticated-SQLite reference repositories, backup helpers, Windows identity/IPC/service-host prototypes and a Windows Job Object supervisor reference.
- Core provider-neutral in-memory conversation and bounded DAG task-graph validation.
- Executor typed registry, canonicalization, bounded dispatcher/output, authenticated protocol and Guardian lifecycle client/runtime prototypes.
- Extensive focused tests and hosted Windows workflows.

## 3. Guardian completion verdict

Guardian has substantial reference implementation work, but is **not a deployable security authority yet**. The current production blockers are not cosmetic:

1. **Service deployment and OS boundary**
   - The owner-approved Guardian identity is `NT SERVICE\\JARVISGuardian` with a restricted service SID.
   - No production SCM installer/service lifecycle, final service-object/process DACL, maintenance workflow or owner-machine identity acceptance has been demonstrated.
   - The service-host prototype is not an installed Session 0 service.

2. **Real cross-session IPC and endpoint security**
   - Named-pipe, token inspection, HMAC and duplex lifecycle prototypes exist.
   - Real Session 0 Guardian ↔ interactive-session Executor communication on the owner's Windows 11 system remains unproven.
   - Logon-SID endpoint scoping, installed endpoint ownership, sustained/concurrent same-user flood, endpoint squatting and emergency responsiveness remain acceptance gates.

3. **Production key and identity provisioning**
   - Session HMAC and role identity prototypes do not supply protected production key custody.
   - Protected provisioning, delivery, storage, rotation, revocation and recovery remain unimplemented/ungated.

4. **Authenticated persistence and anti-rollback**
   - The repository contains an authenticated SQLite reference adapter with external-anchor interfaces.
   - Its key provider and monotonic anchor are contracts/test abstractions, not a production Windows-protected key provider or genuinely non-rollbackable hardware/OS anchor.
   - DACLs, first-install, backup/restore, power-loss and owner Windows 11 acceptance remain open.

5. **Human authorization**
   - Recovery-password verification foundations and tests exist.
   - Production Windows Hello authorizer, protected credential storage, enrollment, durable cross-process attempt guard, Guardian-controlled RESUME authentication UI and DISENGAGE confirmation flow remain open.

6. **Process containment and in-flight truth**
   - Job Object reference supervisor and hosted failure-path tests exist, including creation-time job assignment.
   - It is not wired into a production Guardian service/shutdown coordinator.
   - Creator-death, external handle inheritance/theft, breakaway/alternate process-creation routes, independent completion evidence and crash reconciliation remain open.
   - FREEZE must not be described as rolling back or terminating already-started side effects.

7. **Acceptance and governance**
   - Same-user standard-user malware is in scope.
   - Independent human security reviewer has not been appointed.
   - Owner Windows 11 acceptance and an integrated adversarial zero-unauthorized-side-effect proof remain mandatory.

**Required safety posture:** keep Guardian's default action registry and Executor's default operation registry empty. Keep all real desktop, browser, file mutation, terminal and ERP operations disabled. Do not install services, elevate, alter Windows security settings or run gated native stages without the applicable explicit approval.

## 4. Core completion verdict

Core is intentionally small at present:
- `core/conversation.py` defines a bounded, synchronous, provider-neutral text port. It keeps volatile user/assistant context in memory, serializes turns, commits only valid responses and exposes no tools, action authority, Guardian or Executor access.
- `core/task_graph.py` validates a bounded DAG and registered operation IDs. It is structural planner hygiene only, not Guardian approval or execution.
- No provider SDK/API adapter, model router, voice input/output, scheduler, persistent memory, production Core process identity, or full task orchestration runtime is selected/implemented.

The right design remains: **Core proposes; Guardian decides; Executor performs only the exact approved operation.** AI-provider output is untrusted input. Do not add tool execution or Guardian credentials to a model adapter.

## 5. Gemini Developer API feasibility — official-source research

Research date: 2026-12-30.

### Potential technical fit

Google's current pricing page lists `gemini-3.1-flash-lite` with free standard input and output token pricing. It is described as a cost-efficient model for high-volume agentic tasks, translation and simple data processing. `gemini-3.8-flash` also lists free standard input/output on the pricing page as of the research date. Availability is model- and project-specific; do not hard-code a quota assumption.

Google's rate-limit documentation says limits are applied per project, not per API key; dimensions include requests/minute, input tokens/minute and requests/day; limits vary by model and can be checked in AI Studio. Daily request quota resets at midnight Pacific time. The free tier is therefore not an unlimited or dependable production service.

Official sources:
- Pricing: https://ai.google.dev/gemini-api/docs/pricing
- Rate limits: https://ai.google.dev/gemini-api/docs/rate-limits
- Getting started/API key: https://ai.google.dev/gemini-api/docs/get-started
- Additional Terms: https://ai.google.dev/gemini-api/terms
- Python SDK: https://github.com/googleapis/python-genai

### Blocking terms and privacy constraints

The current Gemini API Additional Terms (effective 2026-03-23) state:
- API users must be **18 years of age or older**.
- The service is for developers building with Google AI models for **professional or business purposes, not consumer use**.
- For unpaid services, Google may use submitted prompts and responses to improve/develop products and machine-learning technologies; human reviewers may read, annotate and process inputs/outputs.
- Google says not to submit sensitive, confidential or personal information to unpaid services.

JARVIS is documented as a personal desktop assistant. Therefore, the free Developer API is **not cleared for integration or use** merely because an API key can be created or the pricing page shows free tokens. The consumer-use restriction appears potentially incompatible with JARVIS's intended personal use, and the age condition is also unverified. Do not work around these terms, create a key on the owner's behalf, or send JARVIS prompts/data to the service until eligibility and permitted purpose are confirmed against Google's current terms.

Even if a future eligible use is confirmed, the following must remain mandatory:
- No school ERP content, student data, credentials, cookies, personal files, private logs or secrets in unpaid API requests.
- API key only in a local secret store/environment variable; never in Git, prompts, logs, crash reports or source.
- Explicit user opt-in for every remote provider; remote calls disabled by default.
- No billing account linked and no paid-only models/tools enabled.
- Bounded request size, response size, timeout, concurrency and local request budget; no automatic retry loops on quota errors.
- Plain text or strictly validated structured output only. No automatic function/tool execution.
- Gemini output remains untrusted and can only produce Core proposals; Guardian never imports, calls or trusts the provider.

**Decision for this checkpoint:** do not integrate or activate Gemini API. Keep the existing provider-neutral interface. The next Core implementation can continue with fake-provider tests and a provider interface design without transmitting personal data or creating an API dependency.

## 6. Governance snapshot

- GitHub's branch endpoint reports `main` as protected, but the accompanying protection summary reports required status-check enforcement as off with no required contexts. The detailed branch-protection endpoint returned HTTP 403 to this integration, so the effective rule set could not be independently verified. The owner should verify branch protection and required checks directly in repository settings.
- The new resumption branch is not protected. No repository settings were changed.
- GitHub compare reports the resumption branch diverged from `main`: 2,162 commits ahead and 11 behind at the time of this check. No merge or synchronization was attempted.

## 7. Recommended work order

1. Reconcile the latest source branch and current CI state; maintain a separate working branch.
2. Produce a focused, line-referenced static review of the current Guardian service/IPC/identity/persistence/process-supervision modules. Do not conflate code correctness with deployment proof.
3. Close platform-independent defects and tests only where source and test environment are available.
4. Complete Core's provider-neutral orchestration, proposal schema, provider lifecycle, quotas, cancellation and fake-provider tests without connecting an external service.
5. Keep Guardian/Executor empty-by-default and continue building synthetic-only integration coverage.
6. Prepare a precise owner-machine acceptance runbook for service installation, Session 0 IPC, DACLs, key custody, anti-rollback, process containment, flood/squat resistance and emergency responsiveness.
7. Obtain the independent human reviewer appointment and owner approvals before gated native testing, installation or protected-action enablement.
8. Only after all acceptance evidence passes may a production-readiness decision be considered. A green CI matrix is not sufficient.

## 8. Exact files inspected in this checkpoint

Repository governance and status:
- `PROJECT_RULES.md`
- `ARCHITECTURE.md`
- `DECISIONS.md`
- `OWNER_REVIEW.md`
- `PROJECT_PAUSE_2026-12-30.md`
- `PROJECT_STATUS.md`
- `NEXT_ACTIONS.md`
- `TASK_BOARD.md`
- `SESSION_LOG.md`
- `README.md`

Implementation and tests:
- `core/conversation.py`
- `core/task_graph.py`
- `guardian/runtime.py`
- `guardian/unavailable.py`
- `guardian/authenticated_sqlite.py`
- `guardian/sqlite_repository.py`
- `guardian/sqlite_backup.py`
- `guardian/windows_identity.py`
- `guardian/windows_ipc_service.py`
- `guardian/windows_ipc.py`
- `guardian/recovery_password.py`
- Directory inventories for `guardian/`, `core/`, `executor/`, `tests/` and `docs/`.

Project evidence/design:
- `docs/GUARDIAN_COMPLETION_WORKLIST.md`
- `docs/GUARDIAN_PRODUCTION_GAP_REVIEW_2026-12-19.md`
- `docs/GUARDIAN_READINESS_MATRIX.md`
- `docs/REQUIREMENTS_TRACEABILITY.md`
- `docs/CORE_EXECUTOR_ARCHITECTURE_AND_BUILD_PLAN.md`
- `docs/CORE_CONVERSATION_CONTRACT.md`
- `docs/GUARDIAN_STORAGE_DESIGN.md`
- `docs/IPC_ROLE_IDENTITY_OPTIONS.md`
- `docs/WINDOWS_OS_IDENTITY_ISOLATION_ADR_2026-12-11.md`
- `docs/GEMINI_REVIEW_BATCHES.md`

## 9. Exact changes and verification

This checkpoint is a documentation/research resumption record. It does not implement or enable any protected operation. No tests were run for this documentation update. The hosted CI results above are historical results from the exact cited commits and are not tests run by this checkpoint.

No merge to `main`, force-push, rebase, history rewrite, branch deletion, service installation, elevation, machine-security change, API-key creation, billing activation, or ERP access was performed.
