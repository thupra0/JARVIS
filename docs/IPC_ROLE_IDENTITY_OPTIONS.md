# JARVIS — Core/Executor Role Identity Options

- Status: distinct Core/Executor AppContainer identities selected for prototyping by owner delegation 2026-12-12; not production-approved or implemented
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


## 2026-12-11 engineering direction: service identity + AppContainer prototype

The next prototype will evaluate a separate restricted Windows service identity for Guardian, plus distinct AppContainer identities for Core and Executor, with a narrow per-user interactive broker. This is an engineering direction, not a claim that the mechanism is implemented or an owner approval of the installation/privilege model.

Why a split design:
- A service identity is the primary boundary protecting Guardian itself from ordinary processes running as the interactive user. AppContainer alone is not selected as Guardian's protection.
- Distinct AppContainer SIDs are the proposed way to keep Core and Executor from sharing a role identity. Each gets only explicitly granted capabilities.
- The broker is untrusted and exposes only typed, action-specific operations. It cannot become a generic command, filesystem, process, or shell proxy.
- Guardian runs with a restricted service SID and no broad administrator token at runtime. Installation/configuration may require one-time administrator consent.

Microsoft documents AppContainer process creation through SECURITY_CAPABILITIES and PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES; service SIDs can be configured as restricted. Those APIs are building blocks, not proof that this architecture works for JARVIS's desktop automation needs.

### Prototype sequence and acceptance evidence

1. Guardian service identity spike: install a disposable test service under a virtual service account; set restricted service SID; inspect the resulting token and service/process/object ACLs. Prove an ordinary same-user process cannot obtain PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, terminate, or reconfigure Guardian.
2. Core/Executor AppContainer spike: create two distinct profiles; launch harmless probe children; inspect package SIDs, integrity levels and effective capabilities. Prove cross-role access and handle acquisition fail.
3. IPC spike: create the Guardian-owned named pipe with an explicit DACL; reject remote clients; verify client tokens and role SIDs; test squatting, duplicate instances, stale endpoints and reconnect/replay.
4. Broker spike: define a tiny typed protocol for user-visible actions. Reject arbitrary command lines, scripts, caller-supplied handles, unbounded paths and generic execute methods.
5. Compatibility spike: test browser, desktop UI, file selection, network access and child-process needs under the proposed identities. If an operation requires broad escape from the container, keep it disabled until a broker design is reviewed.
6. Red-team gate: test same-user standard-token attacker behavior on real Windows 11, then hosted Windows CI. Capture exact OS build, token groups/restrictions, requested access masks and denial evidence.

### Explicit limitations

- A process running under an ordinary user token may have access to other same-user processes depending on their process DACL and integrity level. Never assume the AppContainer child automatically has a safe process-object DACL; inspect it.
- A restricted service SID and a carefully configured service DACL are not magic against administrators, kernel compromise, service misconfiguration, or code execution inside Guardian.
- Service isolation does not solve user-presence/authentication spoofing in the interactive broker. The broker is untrusted; secure confirmation requires a separately reviewed user-presence mechanism.
- AppContainer may be incompatible with unrestricted desktop automation. This is a feasibility question, not permission to silently weaken isolation.

The earlier statement that no candidate was selected is superseded only as to the engineering prototype direction above. Production role identity remains unimplemented and unverified.


## 2026-12-12 owner-decision clarification

The owner has separately approved Guardian's dedicated restricted service identity and deployment model, recorded in `OWNER_REVIEW.md` §F2 and `DECISIONS.md` §11. This does **not** select the identity mechanism for Core or Executor. Options A–D above remain design alternatives for the Core/Executor role-separation problem. In particular, neither a three-service topology nor AppContainer-based Core/Executor identities are owner-approved. The same-user attacker requirement remains unsatisfied until an OS-enforced design passes negative access and impersonation tests.


## 2026-12-12 owner-delegated prototype selection

The owner delegated selection of the safest engineering direction. The selected prototype is **Option A: distinct AppContainer identities for Core and Executor**, with Guardian retaining its separately approved restricted Windows service identity. This selection is recorded in `OWNER_REVIEW.md` §F7.

Prototype rules:
- Provision separate stable AppContainer profiles and verify their package SIDs from actual process tokens.
- Start with no optional capabilities. Add capabilities only after documenting why a role needs them and testing the resulting access.
- Guardian must bind each role to the provisioned AppContainer SID from the OS token, not to a message field, PID, executable path or shared secret.
- Test both directions of IPC authentication, endpoint ownership/ACLs, local-only behaviour, duplicate-instance handling, replay resistance and one-use action binding.
- Test process-object access, handle inheritance/duplication, injection, launch races and same-user attacker access. Distinct AppContainer SIDs alone do not prove these protections.
- Test desktop UI, browser, file selection, child-process and network compatibility. A capability or broker must not be broadened merely to make a feature work.
- If a required operation cannot run safely within the boundary, leave that operation disabled pending a reviewed alternative.

This is an engineering prototype direction only. It does not approve production deployment, a three-service topology, a generic privileged broker, service installation, real desktop automation or ERP access. The existing `tools/windows_identity_harness/appcontainer_probe.py` checks distinct AppContainer SIDs and Low integrity for harmless child processes; it does **not** currently test cross-role `OpenProcess`/handle denial, Guardian service isolation, IPC, same-user malware resistance or desktop automation compatibility.
