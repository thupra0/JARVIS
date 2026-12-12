# JARVIS — Project Decisions

This document records owner-approved project decisions. Unresolved implementation details are listed separately and must not be treated as approved.

## 1. Authority and precedence

- The human project owner makes all final project decisions.
- Guardian independently enforces emergency controls, authentication and state transitions.
- Core, Executor and external AI models cannot bypass or override Guardian decisions.
- AI contributors may recommend changes, but cannot silently change owner-approved decisions.

## 2. Emergency controls

JARVIS has two separate emergency controls: FREEZE and DISENGAGE. Neither can be overridden by an AI model.

### 2.1 FREEZE

When FREEZE is activated:

- Stop automation immediately.
- Cancel queued actions.
- Block new computer actions.
- Keep conversation available.
- Keep the microphone available.
- Preserve logs and configuration.

FREEZE is an immediate, one-step emergency brake. It does not require a separate confirmation before activation.

Resuming from FROZEN requires explicit human authorization. AI/Core/Executor requests alone cannot authorize resumption.

### 2.2 DISENGAGE

DISENGAGE performs a complete JARVIS shutdown. It requires deliberate human confirmation before Guardian begins shutdown.

When confirmed:

- Guardian atomically blocks new computer actions and automation.
- Cancel queued tasks.
- Stop background workers.
- Disconnect AI sessions.
- Stop microphone and voice activation.
- Terminate tracked worker processes and their tracked child processes.
- Release resources.
- Preserve logs and configuration.

The confirmation must be handled through a Guardian-controlled path that does not rely on Core or an external AI model to authorize it.

### 2.3 DISENGAGING

DISENGAGING is the shutdown-in-progress state.

- Entering DISENGAGING is irreversible for the current runtime.
- No transition from DISENGAGING back to RUNNING or FROZEN is permitted.
- There is no PIN/password recovery or cancellation path after DISENGAGING begins.
- Guardian must keep automation and computer actions blocked throughout shutdown.
- Guardian must verify that all required tracked workers and child processes have terminated and required resources have been released before declaring DISENGAGED.
- A shutdown timeout or unresponsive worker must not be treated as successful shutdown.
- If shutdown cannot be verified, Guardian remains in DISENGAGING (which may be reported as stalled), records the failure locally, and does not claim that JARVIS is DISENGAGED.

### 2.4 DISENGAGED

DISENGAGED is terminal for the current runtime.

- No ordinary runtime transition out of DISENGAGED is permitted.
- Restart requires manual JARVIS launch and successful authentication.
- Guardian must not automatically resume RUNNING after a restart from a persisted DISENGAGED state.

## 3. Crash and incomplete-shutdown safety

- State changes and shutdown progress must be persisted safely.
- If Guardian crashes or the machine restarts while the last persisted state is DISENGAGING, the next startup must not automatically enter RUNNING.
- An interrupted shutdown must be detected and treated as incomplete; normal automation remains blocked.
- Any future human-led startup/recovery procedure must first establish a safe condition and must be explicitly designed. It does not authorize a transition from DISENGAGING back to RUNNING or FROZEN in the original runtime, and it must never assume that shutdown completed when it was not verified.
- Missing, corrupt or ambiguous persisted state must fail closed rather than defaulting to RUNNING.

## 4. Guardian, Core and Executor authority

- Guardian owns emergency state and policy decisions.
- Core handles voice, conversation and AI-provider communication.
- Executor performs computer actions.
- Executor must obtain authorization directly from Guardian before performing each protected action; it must fail closed if Guardian is unavailable, denies the action, or the authorization is stale.
- Core cannot manufacture or relay an approval that substitutes for Guardian authorization.
- Emergency activation must not depend on Core being healthy or responsive.

## 5. Logging and privacy

- Emergency events, rejected transitions, shutdown progress and shutdown failures are recorded locally.
- Logs must not contain PINs, passwords, authentication tokens or raw confirmation secrets.
- Logs and configuration are preserved during FREEZE and DISENGAGE.
- Logs must distinguish a DISENGAGE request, shutdown in progress, shutdown failure/stall, and verified DISENGAGED completion.

## 6. AI collaboration and review

- ChatGPT coordinates architecture, reasoning and review.
- Claude is a planned implementation contributor when available.
- No independent reviewer has been selected. The human owner will decide whether to assign an independent reviewer and which tool or person to use.
- Mentioning or considering Google AI Studio/Gemini does not constitute a decision to assign it.
- Each AI works only on its assigned branch or explicitly assigned read-only review task and must inspect project rules, architecture and existing code before editing.
- Reviews must identify the exact branch/commit or uploaded snapshot inspected and distinguish owner-approved requirements, recommendations and unresolved questions.
- No AI may merge directly into main. The human owner approves all merges.

## 7. Unresolved implementation decisions

The following details remain open and must be designed and tested before the relevant implementation:

1. Exact Guardian-controlled DISENGAGE confirmation interaction and its timeout/cancellation behaviour before DISENGAGING begins.
2. Graceful worker shutdown timeout, escalation policy and how a stalled shutdown is surfaced to the user.
3. Exact human-led startup procedure after an interrupted DISENGAGING state. It must remain fail-closed and must not restore the original runtime from DISENGAGING to RUNNING or FROZEN.
4. Windows process containment and verification details, including Job Object configuration and child-process escape handling.
5. Persistence format, atomic-write strategy and corruption-recovery procedure.
6. FREEZE resume authentication mechanism and its lockout/recovery details.


## 8. Windows Job Object harness setup decisions

The owner approved the following harness setup defaults on 2026-12-08:

- The experimental harness belongs in `spikes/windows_job_object/`, outside production Guardian code and ordinary test discovery.
- Raw machine-specific runtime results stay outside Git under `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\`. Only a reviewed summary may be committed when useful.
- The base Python interpreter is the default for dummy workers. The planned venv comparison remains a separate characterization test.
- Windows 11 is the initial target. No broader Windows support claim may be made without evidence on each claimed version; the actual build and SDK must be recorded before experiments.

These approvals select setup defaults only. They do **not** approve harness implementation, local-machine execution, process creation, Job Object creation/assignment, failure injection, process termination, optional/race tests, or any test stage. Each stage and each optional/race test remains separately gated by explicit owner approval.

The owner has not appointed an ongoing independent reviewer. A prior one-off Gemini document review does not constitute such an appointment.


## 9. Same-user attacker threat model — owner-approved 2026-12-11

- **Owner decision:** JARVIS must defend against malicious software already running under the same standard Windows user account.
- A shared user SID, logon SID, session ID, process ID, executable path, command line, protocol role label, or shared secret known to Core is not sufficient to distinguish trusted Core, Guardian and Executor roles.
- The architecture must use demonstrated OS-enforced identity/isolation boundaries and least privilege. Candidate directions include distinct AppContainer identities or a separate restricted account/service identity with a narrowly scoped interactive broker. The final mechanism is not yet selected.
- Role-specific inherited handles may be used as an additional capability channel, but are not sufficient alone against same-user malware if that malware can open, debug, inject into, or duplicate handles from the target process.
- Guardian must not receive broad administrator privileges by default. Any elevated broker, if proven necessary, must be narrow, separately authenticated, and incapable of becoming a general-purpose command proxy.
- Same-user malware operating with an ordinary standard-user token is in scope. Local administrator compromise, kernel compromise, and arbitrary code execution inside Guardian itself remain outside this initial user-mode threat model and must be stated as limitations.
- No protected desktop action, file access, credential access, or ERP operation may be enabled until the chosen boundary passes adversarial tests demonstrating that an unapproved same-user process cannot impersonate Core/Executor, obtain protected capabilities, inspect or alter Guardian, or bypass the action gate.
- This decision raises the security bar; it does not mean the current implementation already meets it.


## 10. Guardian OS identity architecture — owner-approved direction, 2026-12-12

**Owner-approved architecture direction (implementation and production verification still pending):**

1. Guardian should run as a Windows service under its own virtual service identity (NT SERVICE\JARVISGuardian) with a restricted service SID. It must not run as LocalSystem or receive broad administrator rights at runtime.
2. Core and Executor must not share a Windows security principal. Prototype distinct AppContainer identities with minimal, separately reviewed capability sets. AppContainer is a candidate boundary for those untrusted roles, not a substitute for protecting Guardian's service identity.
3. A per-user interactive broker is a separate, untrusted component. It may relay narrowly typed user interaction requests, but must never accept arbitrary commands, paths, scripts, process handles, or caller-selected service operations.
4. Guardian's service endpoint must use an explicit DACL granting only the required broker/service principals, reject remote clients, authenticate the peer token, and bind every request to a role-specific OS identity. Default named-pipe ACLs are forbidden.
5. Any UI automation or user-file operation that cannot run inside the AppContainer must be mediated by a narrow broker API with exact-action authorization. Broad filesystem or desktop access is not granted to Executor merely for convenience.
6. **Service installation:** one-time administrator approval is approved for installing/registering Guardian and configuring required service/IPC ACLs. This does not authorize a local installation now.
7. **Service recovery:** after a recoverable service restart, initialize FROZEN and require fresh human authorization before RUNNING. Preserve DISENGAGING as incomplete and DISENGAGED as terminal according to the existing emergency-state rules. Missing, corrupt or ambiguous persisted state remains unavailable/fail-closed.
8. **Maintenance:** updates, replacement and uninstall require an explicit owner-authorized, auditable maintenance workflow. Elevation is limited to the narrowly required maintenance steps; normal runtime remains restricted.

**Why this direction:** a separate service identity is the primary protection for Guardian against ordinary same-user processes. Distinct AppContainer identities are the proposed Core/Executor separation. Inherited handles and authenticated framing remain defense-in-depth only. AppContainer feasibility for desktop automation, browser control, file dialogs, child processes and networking must be proven before accepting it.

**Deployment consequence:** installing/configuring the service and its ACLs may require one-time administrator consent. Runtime Guardian must not be an administrator. If the owner declines the installation requirement, the same-user-malware security objective cannot be claimed with a same-user desktop process.

**Hard implementation gates:** native Windows prototype; verify actual token SIDs and integrity levels; negative tests for same-user process open/read/write/thread creation/handle duplication; pipe squatting and remote access; Core-to-Executor capability theft; restart/stale-handle races; service stop/config tampering; and interactive broker abuse. All tests must run on supported Windows versions. No protected automation is enabled by this ADR.

The owner approved the four F2 choices on 2026-12-12: dedicated restricted Guardian service identity; one-time administrator approval for installation/maintenance only; restart into FROZEN/fail-closed; and owner-authorized, auditable updates/uninstall. This approval selects the privilege/deployment direction only. It does not authorize local installation or experiments, and it does not establish that the service, ACLs, IPC boundary, AppContainer roles, update mechanism or crash recovery have been implemented or verified. OWNER_REVIEW.md §F2 records the approval boundary.


## 11. Deferred Guardian HUD health and security scan — owner-requested, 2026-12-12

- The future HUD should provide an explicit **Ask Guardian to scan** control for an owner-triggered health, integrity and security assessment of Core and Executor.
- This feature is deliberately deferred until the Core and Executor foundations exist. It is a planned architecture requirement, not a current capability or implementation task.
- The scan should cover, as appropriate to implemented components: source/static checks; dependency and configuration review; expected process identity and containment; approved build/file integrity; runtime health; unexpected changes or policy violations; and suspicious code or behaviour indicators.
- Guardian owns whether a scan request is accepted and the scan's scope. Scanning work must run in a separately constrained, read-only analysis worker; do not parse or execute untrusted Core/Executor content inside the privileged Guardian service.
- Scan results must include timestamp, exact component/build or snapshot identity, scan coverage, findings, severity, evidence, limitations and an explicit INCONCLUSIVE state when coverage is incomplete. Preserve a local audit record without secrets.
- A clean scan is not proof that code is benign or vulnerability-free. The UI and reports must distinguish "no findings in checked areas" from "safe" or "certified clean".
- The scan control must not itself grant permission to modify, delete, quarantine, terminate or execute files. Any remediation is a separate owner-authorized workflow with its own Guardian authorization and audit trail.
- The scan must not weaken FREEZE/DISENGAGE, bypass the action gate, or give Core/Executor authority to self-certify their own integrity.
