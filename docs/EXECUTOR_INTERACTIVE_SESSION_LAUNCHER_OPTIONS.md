# Executor interactive-session launcher options

Status: options analysis and recommendation; no launcher selected or implemented.

## Problem

The approved Guardian identity is a restricted virtual service account in Session 0. The current `WindowsJobSupervisor` uses `CreateProcessW`, which creates a child in the caller's session. Calling it from the Guardian service would place Executor in Session 0, not the owner's interactive desktop session.

The usual direct service-to-user-session route, `WTSQueryUserToken` followed by `CreateProcessAsUser`, requires LocalSystem and `SE_TCB_NAME` under the documented Windows model. That conflicts with the approved restricted Guardian service identity and must not be added as a shortcut.

The launch path must also preserve the same-user standard-user malware threat model. A user-session launcher is untrusted. It may request a launch, but it cannot authorize Executor, supply trusted identity claims, or decide that process containment succeeded.

## Options

### A. Guardian service directly obtains the interactive token

Guardian runs with LocalSystem/SeTcbPrivilege, obtains the logged-on user's token, and creates Executor in that session.

- Advantages: Guardian controls process creation and can retain the process/thread handles and Job Object ownership from the start.
- Disadvantages: expands Guardian privilege to LocalSystem/SeTcbPrivilege, contrary to the approved restricted service identity; greatly increases the impact of a Guardian defect; requires a new owner decision and separate security review.
- Assessment: **not recommended** under the current approved privilege model. Do not implement unless the owner explicitly reopens that decision.

### B. Separate privileged launch-broker service

A narrowly scoped broker holds the privilege needed to create a process in the interactive session. Guardian sends it a typed, one-use launch request; the broker accepts only the fixed Executor image/AppContainer identity and returns OS-derived process evidence.

- Advantages: Guardian can remain restricted; the privileged component can be smaller than Guardian; service-to-session launch is explicit.
- Disadvantages: introduces another privileged service, service identity, DACL, update/maintenance path, IPC boundary, key/nonce lifecycle and failure mode. The broker becomes a high-value target and must not become a generic process launcher. It still needs a reviewed process-handle/Job Object handoff so the process cannot execute before Guardian has verified containment.
- Assessment: technically viable but high complexity and not approved. No installation/elevation is authorized.

### C. Per-user Task Scheduler logon task plus a minimal user-session launcher

Windows Task Scheduler starts a small launcher in the logged-on user's interactive session. The launcher connects to Guardian and requests the exact Executor launch. Guardian remains the policy authority; the launcher is untrusted and must not receive general action authority.

- Advantages: uses Windows' existing session/logon machinery; avoids granting Guardian LocalSystem/SeTcbPrivilege; keeps the service identity restricted; can start after user logon without a custom privileged broker.
- Disadvantages: task registration, task DACL, executable/configuration ACLs and update path must be protected. A task running as the same user is not a security boundary against same-user malware. Task Scheduler's launch alone does not prove Executor identity or containment. The process must be placed into Guardian-owned containment before any Executor code can run, and Guardian must retain trustworthy handles/evidence. A simple "launcher reports PID" design is insufficient.
- Assessment: **recommended for a non-privileged prototype direction**, provided the prototype first proves a race-free launch/containment handoff and a protected task/image configuration. This is not a production recommendation until those proofs exist.

### D. User Startup folder or Run-key launcher

A per-user Startup shortcut or Run key starts the launcher at logon.

- Advantages: simple and requires no new privileged service.
- Disadvantages: weak lifecycle management; user-writable persistence/configuration; easy for same-user malware to replace or race; poor task identity and failure reporting; does not solve process containment.
- Assessment: not recommended, even as the long-term design.

### E. Launch Executor directly from the Session 0 Guardian service with CreateProcessW

- Advantages: reuses the current supervisor.
- Disadvantages: starts Executor in Session 0, where it cannot control the user's interactive desktop.
- Assessment: unsuitable for the intended desktop Executor.

## Recommendation

Prototype **Option C (Task Scheduler logon task + minimal untrusted user-session launcher)** first, without installing a service or changing machine permissions. It is the least-privilege direction that uses Windows' existing interactive-session mechanism and does not expand Guardian to LocalSystem.

This recommendation is conditional, not a claim that Option C solves the security problem. The prototype must stop before any protected operation unless it proves all of the following:

1. Task definition, launcher binary, runtime, configuration and parent directories cannot be replaced by an untrusted same-user process under the selected installation model.
2. Guardian verifies the actual process token: expected AppContainer SID, user/logon/session identity, integrity and exact process creation instance. Client-supplied PID, path, command line or role is never accepted as proof.
3. Executor is created suspended and cannot execute before Guardian has independently verified it and placed it into the intended Guardian-owned Job Object, or an equivalently reviewed creation-time containment mechanism.
4. The launch/handle handoff does not expose a Job Object control handle or reusable launch capability to the helper or another same-user process.
5. Guardian retains authoritative process/thread/job handles and can prove descendant accounting, termination and resource release. A helper's success message is not evidence.
6. Helper crash, replacement, duplicate launch, logoff, session switch, fast user switching, sleep, lock and Guardian disconnect all fail closed.
7. Native same-user attacker tests and owner-approved Windows 11 acceptance pass. Hosted tests alone are insufficient.

If any requirement cannot be met without granting the helper broad privileges or weakening the AppContainer boundary, stop and revisit Option B with a separate owner/security review. Do not fall back to LocalSystem Guardian or a generic elevated broker.

## Owner decision required

No option is selected by this document. The owner must choose whether to authorize a non-installing Option C feasibility prototype, pursue the more complex Option B design, reopen Option A's privilege model, or reject all current options and keep desktop Executor unavailable.

No option authorizes service installation, elevation, DACL changes, native owner-laptop tests, protected actions, or a merge to `main`.
