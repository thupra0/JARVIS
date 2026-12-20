# JARVIS — Complete Owner Decision Catalogue

- Decision date: 2026-12-20
- Repository: thupra0/JARVIS
- Branch reviewed: chatgpt-work
- Reviewed HEAD: 29d964f5dcb5fbfa2781a717cdaaac9ff26701971c2176010bc99796b1e129c5
- Authority: the owner explicitly delegated selection of the best technical design defaults to ChatGPT in the 2026-12-20 conversation.
- Scope: design and documentation decisions only. This does not approve production deployment, privileged installation, protected actions, gated native tests, external data access or a merge to main.

## 1. Executive outcome

The owner delegated unresolved technical design choices so work does not stall on a long questionnaire. The choices below are selected design defaults under that delegation, not evidence that the designs are implemented or production-accepted.

Governing invariant:

> Core proposes. Guardian decides. Executor performs only the exact authorized operation. Guardian verifies lifecycle and emergency state.

Selected defaults:
- Windows named pipes remain the IPC transport; Guardian remains a restricted Windows service; distinct Core/Executor AppContainer identities remain prototype-only.
- Every authorization is exact, one-use, short-lived and bound to the authenticated Executor process/session, operation, canonical target and parameters, Guardian runtime and state epoch.
- An ambiguous side effect is never automatically retried.
- FREEZE closes the gate immediately. Queued work is cancelled. In-flight handling is operation-specific and conservative.
- Windows Hello is the normal human authentication method for RESUME and DISENGAGE confirmation. The dedicated master recovery password remains exclusively for DISENGAGED recovery.
- DISENGAGE requires deliberate typed confirmation plus a Guardian-verified human authentication assertion.
- SQLite is the persistence base, but only with authenticated integrity, anti-rollback, protected key custody, restrictive ACLs, atomic transactions and verified backups.
- Core uses bounded DAG plans, a provider-neutral router and local/free-first operation. No paid API or external provider is required.
- Executor remains deny-by-default with an empty production registry. No generic shell or arbitrary-script operation is permitted.
- Any future ERP pilot is read-only, user-present, single-origin and separately approved. Raw school documents are not sent to remote AI by default.
- The future HUD scanner remains deferred.

Guardian remains NOT PRODUCTION-READY. Both primary acceptance goals remain open: validate rules against real running production components, and prove that unauthorized actions cannot bypass Guardian with zero side effects.

## 2. Decisions selected under owner delegation

### G-01 — Authenticated IPC session lifetime and rekey
**Decision:** Maximum absolute session lifetime of 1 hour, in addition to the existing idle deadline and bounded message count. On expiry, close the session and require a fresh OS-authenticated connection and fresh HMAC handshake. Do not add in-session rekey in the first production protocol version.

At expiry, revoke unused grants and pending authorizations from that session; cancel work that has not crossed the serialized STARTED boundary; keep already-started work in the in-flight registry until independently reconciled; mark uncertain outcomes outcome-unknown; never auto-retry. A new session starts fail-closed and must complete the current FROZEN/RESUME handshake before actions are accepted.

**Why:** A bounded lifetime limits session/key exposure. Fresh OS authentication is simpler to audit than an in-session rekey state machine. One hour is a usability/security compromise, not a substitute for identity checks or revocation.

**Status:** Policy selected; expiry/reconnect semantics and tests remain to be implemented.

### G-02 — Exact one-use authorization and lost response
**Decision:** Bind each authorization to the exact authenticated Executor process instance and OS role identity, IPC connection/session, unique request/action ID, operation ID and schema version, canonical target identity and parameter digest, Guardian runtime ID, state epoch, expiry and one-use capability ID.

Consumption/reservation must be atomic in Guardian immediately before the serialized STARTED boundary and before any side effect. If FREEZE wins that boundary, the handler must not run.

**Lost response:** Never automatically retry an action whose start or completion may have occurred. Reconcile using trusted evidence. If the outcome remains ambiguous, keep it unresolved and require human-led recovery. A timeout, lost pipe response or Executor self-report is not proof of safe retry.

**Why:** Exact binding prevents grant redirection. No-retry semantics prevent duplicate side effects.

**Status:** Reference capability/lifecycle logic exists; production OS identity, IPC, durable reconciliation and real operation semantics remain incomplete.

### G-03 — FREEZE and already-started operations
**Decision:** Per-operation cancellation policy. Default sequence:
1. Guardian closes its authorization gate immediately without waiting for Executor.
2. Revoke unused grants, cancel queued work and reject new starts.
3. Send an idempotent cancellation request to in-flight operations.
4. Every enabled operation declares and tests cancellation points, maximum safe-point latency, containment/escalation and terminal evidence.
5. If safe cancellation cannot be proven, retain the operation as in-flight/outcome-unknown. Never claim rollback, cancellation or process termination without evidence.

Do not force-kill arbitrary user processes as a generic FREEZE action. Forced termination is permitted only for an explicitly contained JARVIS worker whose ownership and containment are independently established.

**Why:** A universal kill policy can corrupt files or interrupt unrelated work; a universal let-it-finish policy can permit unbounded side effects after FREEZE.

**Status:** Policy selected; operation contracts, cancellation adapters and adversarial tests remain required. No real operation is enabled.

### G-04 — Human authentication for FROZEN-to-RUNNING
**Decision:** Windows Hello is the primary human authentication method for normal RESUME. Use a fresh nonce-bound challenge and a Guardian-verifiable assertion from a narrowly scoped interactive-session broker. Guardian validates the cryptographic assertion and binds it to the current runtime, state epoch, requested transition and expiry.

- Never accept a Boolean authenticated=true from Core or the UI.
- Never send PINs, biometrics or raw credentials over the application protocol.
- The DISENGAGED master recovery password is not a fallback for ordinary RESUME.
- If Windows Hello or its verifier is unavailable, remain FROZEN. Do not silently downgrade authentication.
- Rate-limit failed Guardian assertions with a durable bounded cooldown; avoid permanent lockout that an attacker can trigger.

**Why:** Windows Hello delegates credential handling to Windows and avoids creating another normal-use application password. Fail-closed unavailability is safer than an improvised fallback.

**Status:** Policy selected; signed challenge, broker, verifier, durable rate-limit and Windows 11 acceptance remain unimplemented.

### G-05 — DISENGAGE confirmation
**Decision:** Require both (1) the exact typed phrase DISENGAGE JARVIS and (2) a fresh Windows Hello assertion bound to the current Guardian runtime and state epoch.

The Guardian-controlled confirmation expires after 60 seconds. Before entering DISENGAGING, the user may cancel or allow it to expire. Repeated FREEZE, state/epoch change, stale challenge, verifier error or persistence failure invalidates confirmation.

After Guardian atomically enters DISENGAGING, the existing irreversible-shutdown rule applies. No password, PIN or cancellation path can reverse that runtime.

**Why:** The phrase confirms intent; Windows Hello authenticates the human. Neither alone is sufficient.

**Status:** Policy selected; UI/broker and production authentication remain unimplemented. Preserve the RT-49 stale-confirmation regression.

### G-06 — Graceful DISENGAGE timeout and escalation
**Decision:** Allow 15 seconds for cooperative shutdown. Then permit bounded termination only for worker processes proven to belong to the Guardian-owned containment job. Allow a further 5 seconds to obtain independent terminal evidence. Never terminate arbitrary user processes or rely solely on worker self-report. If containment, descendant accounting, process ownership or termination evidence is incomplete, remain DISENGAGING and surface a stalled/failed shutdown.

These are initial design limits, not performance claims; measure and adjust from evidence before production.

**Why:** A finite cooperative period gives normal workers time to close resources. Verified escalation avoids indefinite waiting without pretending uncontained processes are gone.

**Status:** Policy selected; integrated supervisor, creator-death/descendant coverage and real terminal evidence remain blockers.

### G-07 — Interrupted DISENGAGING recovery
**Decision:** Restart into a recovery-only, action-disabled mode. Preserve the persisted DISENGAGING record and do not resume normal Core/Executor operation. Recovery may establish a new FROZEN runtime only after state/audit integrity and anti-rollback checks pass; all previous workers and descendants are independently accounted for and stopped; every started action has a durable terminal outcome; no unresolved action remains; old capabilities/sessions are invalidated; fresh Core/Executor identities are established; and the owner completes Guardian-verified human authentication.

If any check is missing, contradictory or unavailable, remain recovery-blocked. Never automatically restore RUNNING. Never rewrite an ambiguous DISENGAGING record to FROZEN merely to make startup succeed.

**Why:** This provides an explicit safe recovery path without reversing the old runtime's irreversible transition.

**Status:** Policy selected; recovery coordinator, production evidence providers and Windows acceptance remain unimplemented. DISENGAGED recovery remains separate and can only reach FROZEN.

### G-08 — Guardian persistence, integrity and backups
**Decision:** Use SQLite as the transactional state/audit store, with all of the following mandatory before production:
- Atomic state-plus-audit transactions and compare-and-swap revisions.
- Keyed integrity protection for state and audit continuity; a tamper-evident audit chain.
- Key material protected outside the database using Windows OS-backed protection and restrictive service-identity ACLs.
- Anti-rollback evidence anchored outside the rollbackable SQLite database. Prefer a TPM-backed monotonic mechanism when supported; if no trustworthy anchor can be established, production actions remain disabled.
- Explicit schema/version migration with fail-closed recovery.
- Authenticated, integrity-checked backups and a restore drill.
- An offline copy under owner control; no paid cloud storage.
- Missing, corrupt, stale, rolled-back or unauthenticated state/backup fails closed.

Do not store secrets in plaintext. A same-laptop backup is not disaster recovery against disk loss, theft or ransomware.

**Why:** SQLite already has a tested transactional reference adapter and suits the laptop. The additional controls address integrity, rollback, key custody and recovery gaps.

**Status:** SQLite reference repository and backup helper exist. Production key custody, anti-rollback anchor, ACLs, authenticated backups and restore acceptance do not.

### G-09 — Independent security review
**Decision:** A genuinely independent human security reviewer is mandatory before production protected actions. Independent AI/code review may supplement but cannot replace that review. The reviewer must inspect the exact release commit, threat model, implementation, test evidence and residual risks.

**Still requiring owner action:** The owner must appoint the actual human reviewer. No AI tool or person is appointed here. Gemini, Claude or another model is not the independent reviewer by default.

**Why:** The implementer and coordinating AI cannot independently assure their own security boundary.

### G-10 — Native Windows test approvals
**Decision:** No new native test stage is approved by this design delegation. Existing Job Object and IPC test plans remain individually gated. No approval is inferred for A0-A8, optional/race tests, process termination, service installation, elevation or machine security changes.

**Why:** Selecting a design is not approval for a test that creates/terminates processes or changes machine state. Approve only the exact bounded stage with its scope and cleanup defined.

### G-11 — Core planning and autonomy
**Decision:** Core uses a bounded directed acyclic task graph, not an unrestricted autonomous agent loop. Each node is one versioned operation proposal; Guardian authorizes each side-effecting node independently. No hidden substeps, arbitrary scripts, dynamic code loading, shell chaining or self-expanding permissions. Downstream work is blocked when dependencies fail or become uncertain. Retry only after Guardian-side outcome reconciliation.

**Why:** DAGs are inspectable, bounded and testable.

**Status:** Pure bounded DAG validator exists. It is not a scheduler, authorization system or execution engine.

### G-12 — AI providers and resource policy
**Decision:** Provider-neutral adapter/router with local/free-first policy. No paid API, subscription, hosting or billing. No provider is mandatory for Guardian or Executor. Do not ship or require API keys. Deterministic local logic remains available when no AI provider is configured. External providers are optional, manually configured and used only when data-flow is appropriate. Never provide Guardian credentials, Executor handles, browser cookies, passwords or school/ERP documents to a model. Provider failure must not block emergency controls or grant authority. Account for the 8 GB RAM laptop and do not run large local models by default.

**Why:** This preserves the ₹0 budget, reduces data exposure and avoids making a provider a safety dependency.

**Status:** Architecture direction only; provider adapters, resource measurement and local-model feasibility remain.

### G-13 — Executor operation policy
**Decision:** Keep the production operation registry empty until all production Guardian gates pass. Build only typed, narrow operation adapters. Each operation requires its own schema, canonical target identity, risk classification, human-approval rule, timeout/output budget, cancellation policy, retry semantics and terminal evidence.

No generic shell, arbitrary Python, arbitrary script, unrestricted process launch or general-purpose browser command. Read-only does not automatically mean low-risk because it can disclose private data. File access is denied outside explicit owner-configured roots; read/write/delete are distinct; reject UNC, device namespaces, ADS, reparse-point escapes and ambiguous paths by default. Process launch uses allowlisted executable identity, fixed arguments and controlled environment/working directory. Browser actions are origin-bound and individually authorized. Operations without proven cancellation/recovery remain disabled.

**Why:** A generic executor turns upstream parsing or prompt-injection bugs into arbitrary computer control.

**Status:** Typed registry, canonicalization and in-process reference dispatcher exist. Default registry remains empty; no production operation adapter exists.

### G-14 — Browser technology and ERP pilot boundary
**Decision:** For a future disposable prototype, use Playwright with a dedicated JARVIS browser profile. Do not attach to the personal browser profile or expose a remote-debugging port. Keep credentials inside the normal visible browser login flow; never extract cookies/session tokens or bypass MFA/CAPTCHA.

The first possible real pilot, only after separate approval, is user-present, one exact owner-configured HTTPS origin, read-only, one task at a time, with no form submissions, registration, RSVP, uploads, edits, payments or account changes. School policy and ERP terms must permit automation; otherwise use a manual workflow.

**Still requiring owner/external confirmation:** exact ERP origin, school permission, browser profile creation and actual pilot authorization. This catalogue does not authorize access to any school account or data.

### G-15 — ERP document privacy and retention
**Decision:** Do not send raw ERP pages, school documents, student records, credentials or session data to remote AI by default. Prefer local extraction and local deterministic processing. Any exceptional external disclosure requires separate per-task confirmation of the exact redacted excerpt and destination; never include credentials, cookies or unnecessary student identifiers.

Use a per-task temporary directory with restrictive ACLs. Delete temporary copies after the task result is verified and any owner-selected output is saved to an explicitly authorized destination. On interruption, clean up only after confirming files are not in use. Do not claim secure deletion unless demonstrated.

**Why:** School documents may contain sensitive third-party information; local processing avoids unnecessary disclosure.

### G-16 — Voice interaction
**Decision:** Start with push-to-talk as the default. Keep FREEZE available through a separate immediate control that does not depend on speech recognition or Core. Prefer local/offline speech processing where practical; remote speech services are optional and must not receive secrets or sensitive school content. Defer wake-word/background listening until false-activation, privacy and resource tests pass. Voice transcription is untrusted input and never human authorization.

**Why:** Push-to-talk is easier to audit, lighter on the laptop and less likely to trigger unintended actions.

### G-17 — Memory and context handling
**Decision:** Application memory is local, minimal and task-scoped by default. Persistent preferences/project facts require an explicit user-visible save decision. Never persist passwords, cookies, tokens, student records or raw sensitive documents as conversational memory. The context broker supplies only minimum necessary files/fields; task artifacts have explicit retention and cleanup rules.

**Why:** Least-privilege context reduces disclosure and prompt-injection impact.

### G-18 — Future HUD Guardian scan
**Decision:** Keep the HUD and Guardian scan button deferred. Do not implement the HUD yet. Before a scanner is built, define signed/integrity-verified component baselines, scanner trust boundaries, false-positive handling, evidence retention and human-approved remediation. The scanner must not modify Core/Executor automatically.

**Why:** A scanner cannot be trusted merely because it runs inside the system it inspects.

### G-19 — Git governance and release controls
**Decision:** Before production release, require PR-based integration, successful relevant CI, no force-push/deletion, full-history secret scanning, requirements-to-evidence traceability, release rollback and verified backups. Keep work on chatgpt-work until the owner explicitly approves integration. Do not merge or alter branch protection as part of this catalogue.

**Status:** CI and secret-scan workflows exist. Branches are currently unprotected; GitHub integration could not change/read all protection settings. Repository governance remains a release blocker.

## 3. Existing decisions preserved, not reopened

- Same-user standard-user malware is in scope. Local administrator compromise, kernel compromise and arbitrary code execution inside Guardian remain explicit exclusions.
- Guardian uses NT SERVICE\\JARVISGuardian with a restricted service SID; normal runtime is not LocalSystem/admin. One-time admin approval is allowed only for installation/configuration. Crash/reboot starts FROZEN.
- Windows named pipes are the selected Guardian ↔ Executor transport, subject to the transport ADR security gates.
- Distinct AppContainer identities for Core and Executor are approved for offline prototyping only, not production.
- No three-service topology or broad generic broker is approved.
- FREEZE is immediate and one-step, cancels queued work, blocks new actions and preserves conversation/microphone. It never waits for confirmation.
- DISENGAGE requires human confirmation before shutdown; DISENGAGING is irreversible for the current runtime; DISENGAGED is terminal for that runtime.
- Missing/corrupt/ambiguous state fails closed.
- The dedicated master recovery password is exclusively for DISENGAGED recovery; successful recovery can only reach FROZEN after all evidence passes. It is not normal RESUME authentication.
- Default Guardian and Executor operation registries remain empty.
- No production desktop/browser/file mutation/terminal/ERP operation is enabled.
- The future HUD scanner is deferred.

## 4. Decisions and gates deliberately not resolved

These are not ordinary technical preferences and remain open:
1. Independent reviewer appointment: policy G-09 is selected, but the owner must appoint the actual human reviewer.
2. ERP permission and origin: the owner must supply the exact official origin and confirm school policy/ERP terms permit supervised automation.
3. Native test stages: no A0-A8 or Job Object stage is newly approved; each exact stage requires separate approval.
4. Owner Windows 11 acceptance: tests must run on the actual laptop and exact commit.
5. Production service installation/elevation: still requires separate installation/maintenance approval and evidence.
6. Protected-action enablement: prohibited until identity, IPC, key custody, persistence, containment, operation-specific cancellation, independent review and zero-side-effect acceptance gates pass.
7. Main integration and branch-protection changes: no merge, force-push, ruleset change or main modification is authorized here.
8. Hardware-dependent anti-rollback: verify TPM/OS support on the target machine. If a trustworthy anchor cannot be implemented and tested, keep production actions disabled.
9. Browser profile and account access: no profile creation, login, ERP connection or document retrieval is authorized by this design decision.

## 5. Implementation order

1. Implement G-01/G-02 session and capability lifecycle policy with deterministic tests.
2. Implement G-04/G-05 human-authentication protocol contracts and Guardian-controlled confirmation.
3. Implement G-06/G-07 shutdown and recovery evidence contracts.
4. Complete G-08 authenticated persistence/key custody/anti-rollback design and Windows adapter.
5. Complete production OS identity, named-pipe accept loop, reconnect and Session 0 integration.
6. Resolve process creator-death, complete descendant accounting and Job Object containment.
7. Implement operation-specific FREEZE cancellation and terminal evidence.
8. Keep Core provider/router, task scheduling and voice implementation inside the selected resource/privacy boundaries.
9. Implement only synthetic Executor operations until the production trust boundary passes.
10. Complete sustained native availability testing, full integrated red-team review, independent human review and owner Windows 11 acceptance.
11. Only then consider a narrowly scoped read-only pilot; mutating actions remain a separate future gate.

## 6. Review evidence and limits

Prepared from the live chatgpt-work branch at the SHA above. Inspected PROJECT_RULES.md, ARCHITECTURE.md, DECISIONS.md, OWNER_REVIEW.md, NEXT_ACTIONS.md, PROJECT_STATUS.md, SESSION_LOG.md; Core/Executor build plan and static review; Executor input boundary, reference implementation and red-team report; Guardian IPC transport ADR, threat model, availability test plan, storage design, production-gap review, completion worklist and recovery architecture; Core task-graph, Executor dispatcher/registry and Guardian recovery-password source.

This was documentation and source inspection. No local Windows tests, native test stages, service installation, elevation, protected actions or ERP access were performed. Existing CI evidence is recorded in source documents and was not rerun by this catalogue.

**Final status: design defaults selected under owner delegation; implementation and production acceptance remain incomplete.**
