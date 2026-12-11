# JARVIS — Core/Executor Role Identity Options

- Status: design options only; same-user attacker scope owner-approved 2026-12-11; no mechanism selected or implemented
- Branch: `chatgpt-work`
- Date: 2026-12-08
- Authority: `PROJECT_RULES.md`, `DECISIONS.md` and `OWNER_REVIEW.md`

## Problem statement

Core and Executor are separate processes, but separate process IDs do not automatically create separate security principals. If both run under the same Windows account and logon session, they normally present the same user SID, logon SID and session ID to a named-pipe server. Those token fields identify the account/session, not the application role.

A PID, executable path, command line or claimed role string is not sufficient authentication. PIDs are reused, paths can be replaced or redirected, and a client can lie about its role. Giving Core a shared secret that also authorizes Executor would let Core impersonate Executor if Core is compromised.

The owner decided on 2026-12-11 that malicious software already running as the same standard Windows user is in scope (OWNER_REVIEW.md §F1 and DECISIONS.md §9). The required mechanism must therefore provide a demonstrated OS-enforced boundary; Option C alone is insufficient.

## Candidate mechanisms

### Option A — Distinct AppContainer identities

Run Core and Executor under distinct AppContainer SIDs, with separate profiles and only the capabilities each role needs. Guardian binds each IPC endpoint to the expected AppContainer identity and applies restrictive ACLs.

Strengths:
- Gives the operating system distinct security principals for the roles.
- Can constrain filesystem, network and object access beyond a protocol-level role label.
- Better starting point if hostile same-user processes are in scope.

Costs and limitations:
- Executor's desktop automation and broad user-file access may not fit a restrictive AppContainer without carefully designed brokers/capabilities.
- Browser automation, UI access, child-process launch and file dialogs need feasibility tests.
- AppContainer configuration and capability grants become security-critical code and need platform-specific tests.
- Do not assume that AppContainer secures every brokered capability automatically.

### Option B — Separate Windows account or service identity

Run one or more components under a dedicated restricted account/service SID, with explicit ACLs and a narrow broker for user-authorized actions.

Strengths:
- Provides a distinct Windows identity and clearer ACL boundary.
- Can reduce access to the owner's interactive profile and secrets.

Costs and limitations:
- More operational complexity, account/session management and user experience work.
- Interactive desktop/UI automation across sessions is difficult and may require a carefully designed user-session broker.
- Service elevation must not become a general-purpose privileged action path.

### Option C — Guardian-created role-specific inherited IPC handles

Guardian creates separate private channels and passes only the intended handles to each child at process creation, using an explicit handle allow-list such as `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Core receives only Core's channel; Executor receives only Executor's channel. Guardian retains the authoritative ends and binds the channel to the process it launched.

Strengths:
- Avoids relying on equal user SIDs to infer the role.
- Avoids distributing an Executor authentication secret to Core.
- Can protect against accidental role confusion and unauthorized clients that cannot obtain the inherited handles.

Costs and limitations:
- Handle inheritance, startup failure, duplicate launches, process restart and handle lifetime require precise implementation.
- Same-user malicious code may still be able to open, debug, inject into or duplicate handles from another process if the selected process DACL/integrity boundary permits it.
- This is not, by itself, a defence against arbitrary same-user process compromise.

### Option D — Named pipe plus process metadata only

Use a named pipe and check PID, image path, user SID and session ID.

**Disposition: insufficient as the sole role-authentication mechanism.** These values can be useful corroborating evidence, but they do not reliably distinguish Core from Executor under the same account and do not solve same-user process compromise.

## Decision matrix

| Owner threat model | Minimum design direction |
|---|---|
| Accidental bugs and untrusted model/page content; no hostile same-user code execution | Option C may be evaluated as role separation, with explicit documentation that same-user malware is out of scope |
| Hostile same-user process is in scope | Prefer an OS-enforced identity/isolation boundary such as distinct AppContainer identities or a separate restricted account; Option C alone is insufficient |
| Broad interactive desktop automation and hostile same-user isolation are both required | No design is accepted yet. Prototype the capability boundary and threat model before choosing an architecture |

## Required decision and tests

1. Resolve OWNER_REVIEW.md §F1-F2: same-user attacker scope and Guardian privilege model.
2. Choose the role identity mechanism and record it in DECISIONS.md.
3. Demonstrate that Core cannot open Executor's channel or obtain an Executor capability.
4. Demonstrate that an unapproved same-user process is denied under the selected threat model.
5. Test process restart, PID reuse, stale handles, duplicate Guardian startup and failed child creation.
6. Have a reviewer challenge the design before implementing production IPC.

No candidate is selected by this document. Do not implement a shared secret known to Core as a shortcut.
