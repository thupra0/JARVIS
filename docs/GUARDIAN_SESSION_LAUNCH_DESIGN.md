# Guardian Session-0 to Interactive-Session Launch Design

**Status:** selected offline prototype direction; no production launch topology approved.  
**Owner authority:** `OWNER_REVIEW.md` §F2, §F7 and delegated §F8; `DECISIONS.md` §12 remains authoritative.  
**Scope:** Guardian service in Session 0; Core and Executor in the owner's interactive logon session.

## Executive result

Do **not** make the approved restricted Guardian service impersonate a desktop launcher by calling `CreateProcessW`. Windows creates that child in the calling process's security context and session. The current AppContainer launcher now rejects Session 0 before profile or process work.

The pipe implementation has a session-qualified AppContainer namespace path, and the resolver has now been corrected to always rewrite the API-returned object path to the expected Executor session. The previous code preserved the session embedded in `GetAppContainerNamedObjectPath` when that value was already `Sessions\\N`; for a Session 0 service, that could leave the pipe in Session 0. A regression test deliberately returns a Session 1 base path while requesting Session 9 and now verifies the result is Session 9. This is mocked API evidence, not proof that a real Session 0 service can connect to an interactive-session AppContainer endpoint.

**The unresolved part is process-instance authority, not merely string construction of the pipe path.** The current `GuardianExecutorPipeService.for_managed_executor()` requires a supervisor-owned `ManagedProcess` and derives the expected PID plus process-creation FILETIME from that retained process handle. A user-session bootstrap cannot simply send a PID, path, session ID or claimed role to Session 0 and have Guardian trust it. That would reopen the same-user impersonation problem.

## Verified implementation facts

1. `WindowsJobSupervisor.launch_appcontainer()` uses `CreateProcessW`, checks that its creator is in a nonzero session before profile/temp/process work, and verifies the child session before resuming the primary thread.
2. `create_guardian_named_pipe()` accepts the expected client session ID and passes it into `_qualify_appcontainer_local_pipe_name()`.
3. `_qualify_appcontainer_local_pipe_name()` resolves the AppContainer package namespace and now always calls `_bind_appcontainer_object_path_to_session()` to bind the final object path to `Sessions\\<expected-session>\\AppContainerNamedObjects\\<package-SID>\\...`, even when the API-returned base path already contains a different session segment.
4. `GuardianExecutorPipeService.serve_next_connection()` supplies the provisioned expected Executor session when creating the pipe; the service constructor and Executor pipe factory reject Session 0. Its constructor now rejects Session 0, and the `create_guardian_executor_pipe()` factory independently rejects Session 0 before creating a pipe.
5. The pipe preflight reads the actual client PID from the connected pipe, opens that process, inspects its token and creation time, reads `GetNamedPipeClientSessionId`, checks the expected session, and rechecks the pipe PID before HELLO.
6. The service composition helper currently derives its expected process instance from a retained supervisor handle. There is no approved cross-session handle-transfer or authenticated process-registration mechanism in the production service composition.

## Windows API constraints

- `CreateProcessW` creates a process in the caller's security context. It does not move a Session 0 service child into the logged-on user's interactive session.
- `WTSQueryUserToken` obtains a logged-on user's primary token, but Microsoft documents that the caller must run as **LocalSystem** and hold **SeTcbPrivilege**. That is incompatible with the owner-approved normal Guardian identity (`NT SERVICE\\JARVISGuardian`) unless the deployment model is changed.
- `CreateProcessAsUser` creates the process in the session specified by its primary token. A server can obtain a primary client token by impersonating a named-pipe client and duplicating the thread token with `DuplicateTokenEx`; this avoids `WTSQueryUserToken`. However, Microsoft documents that the client-token route requires `SeAssignPrimaryTokenPrivilege` and `SeIncreaseQuotaPrivilege`; the API reference says `SeIncreaseQuotaPrivilege` is typically required and `SeAssignPrimaryTokenPrivilege` may be required depending on token assignability. The approved virtual service account's actual token must be inspected for `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege` and `SeAssignPrimaryTokenPrivilege`; do not assume these privileges are present or add them without owner approval.
- `CreateProcessAsUser` defaults to a noninteractive window station/desktop. An interactive process requires `winsta0\\default` and appropriate window-station/desktop DACLs. This is another security-sensitive part of the design, not a checkbox.
- `CreateProcessWithTokenW` is not a substitute: Terminal Services documentation says it always creates in the caller's session, not the token's session.
- `CreateProcessAsUser` plus `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` may be a route to an AppContainer worker, but Microsoft's AppContainer sample uses `CreateProcess`; the exact combination with `CreateProcessAsUserW`, Job Object assignment and the current handle/DACL setup needs a real Windows 11 probe. Do not treat API-shape compatibility as acceptance.
- Windows services run in Session 0 and must not be made interactive to reach the desktop. The legacy interactive-service model is explicitly not recommended for new code.

Microsoft references:
- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- [WTSQueryUserToken](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken)
- [CreateProcessAsUserW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [Processes in the Client Security Context](https://learn.microsoft.com/en-us/windows/win32/secauthz/processes-in-the-client-security-context)
- [CreateProcessWithTokenW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [Launch an AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
- [Interactive Services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)
- [Session 0 service changes](https://learn.microsoft.com/en-us/windows/win32/Services/service-changes-for-windows-vista)

## Candidate launch topologies

### A. Guardian-owned launch using an impersonated interactive client token

**Selected offline prototype direction under delegated owner authority, conditional on the actual restricted service token already having the required privileges. No new privileges may be granted.** It may solve exact-process binding without a user-session broker holding authority:

1. A separate, narrowly typed launch-request pipe is accessible only to the configured owner user SID. It accepts a single operation such as `START_FIXED_EXECUTOR`; no caller-supplied executable path, command line, environment, working directory, token handle or arbitrary arguments.
2. The client connects from its interactive logon session using an impersonation-capable named-pipe security QoS. Guardian reads the actual pipe PID/session, impersonates the client, opens its thread token, duplicates a primary token, and immediately reverts to itself.
3. Guardian verifies the duplicated token's user SID equals the provisioned owner SID; token session ID equals the kernel-reported pipe session; session is active and nonzero; logon SID/session binding is expected; integrity is no higher than the approved user level; no enabled Administrators/elevated token is accepted. A same-user caller can request a fixed worker launch, but cannot select what runs.
4. Guardian creates/resolves the per-user AppContainer profile while operating in the correct user context, constructs the fixed Executor AppContainer identity with zero optional capabilities, and calls `CreateProcessAsUserW` with a fixed absolute image path and fixed arguments. Create suspended, no inherited handles across sessions, apply explicit process/thread DACLs, assign the process to the Guardian-owned Job Object before resume, and verify token SID, integrity, session, image and job membership.
5. Guardian retains the actual process and thread handles and derives the existing PID + creation FILETIME expectation from those handles. This is the key advantage: the service itself created the worker and does not trust a broker-supplied PID.
6. Rate-limit launch requests, permit only one worker per owner logon session, and fail closed on missing privileges, impersonation failure, unexpected token facts, desktop ACL failure, profile failure, AppContainer verification failure or Job Object assignment failure.

Security constraints:
- The launch request is not an authorization request. It cannot register actions, change Guardian state, approve capabilities or enable protected operations.
- The same-user attacker may ask to start the fixed Executor; that is a bounded availability concern, not permission to execute an action. Guardian still authorizes every action independently.
- Guardian must never keep impersonating the user while servicing other requests. Revert in a `finally` path and close the duplicated token after process creation.
- The service must not accept an elevated/administrator token, a different user, a Session 0 token or a caller-selected session.
- The process must be created with no inherited handles because Windows does not permit inheriting handles across sessions when using `CreateProcessAsUser` for a different session.
- The current service identity may not hold the required privileges. If absent, adding `SeImpersonatePrivilege`, `SeIncreaseQuotaPrivilege` and/or `SeAssignPrimaryTokenPrivilege` is an owner decision, not an implementation detail.
- Public documentation does not explicitly demonstrate the exact combination of `CreateProcessAsUserW`, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, Job Object assignment and this project's DACL/handle policy. A real Windows 11 acceptance probe is required before production use.

This is not yet implemented. It is the first candidate to validate because it lets Guardian retain the real process handle while avoiding LocalSystem/SeTcb and avoiding a trusted user-session broker.

### B. A user-session bootstrap launches Core and Executor

**Fallback low-privilege prototype direction if the service-token launch route is unavailable.**

- The bootstrap runs only after the owner logs into the interactive desktop.
- It uses the existing interactive-session AppContainer/Job Object launcher to start fixed Core and Executor binaries with distinct provisioned AppContainer identities and zero optional capabilities by default.
- It has no action authorization, no Guardian state authority, no credential access, and no generic command, shell, filesystem or process-proxy API.
- It must not be trusted merely because it reports a PID, executable path, package SID or session ID.
- Guardian remains the only authorization authority and must fail closed if the exact worker process instance cannot be authenticated.
- The bootstrap cannot pass a raw process handle or its own PID to Guardian and call that proof. A protected cross-session process-instance registration/handle-binding mechanism must be designed and adversarially reviewed first.

This direction avoids granting Guardian LocalSystem/SeTcb privileges, but it does **not** yet solve how Session 0 pins the exact worker created in the interactive session.

Task Scheduler may be evaluated as a logon trigger, but it is not itself a process-instance authentication mechanism. Microsoft's `IRunningTask.EnginePID` documentation describes the value as the PID of the task **engine** process; do not assume it is the PID of the executable action or use it as the Executor process handle. A protected task registration and a separately verified action-process binding would still be required ([IRunningTask.EnginePID](https://learn.microsoft.com/en-us/windows/win32/taskschd/runningtask-enginepid)).

### C. Separate privileged session-launch broker

A separate narrowly scoped privileged broker could potentially use Windows session-token APIs, but its identity, privileges, IPC, binary protection, failure model and abuse resistance are not approved. It would materially expand the trusted computing base. Do not implement or install one without a separate owner decision and security review. Guardian itself must remain under the approved restricted service identity.

## Explicit non-solutions

- Do not change Guardian to LocalSystem.
- Do not add `SeTcbPrivilege`, `SeAssignPrimaryTokenPrivilege` or `SeIncreaseQuotaPrivilege` to Guardian as a convenience.
- Do not enable `SERVICE_INTERACTIVE_PROCESS` or interact with the Session 0 desktop.
- Do not trust a broker-supplied PID, path, parent PID, role string, package SID or session ID as proof of the exact launched process.
- Do not treat the current same-session named-pipe probe as cross-session acceptance.
- Do not enable protected operations while the exact worker-instance binding is unresolved.

## Prototype acceptance sequence

1. Keep the service-side launch path absent; keep the Session 0 rejection in `WindowsJobSupervisor.launch_appcontainer()`.
2. Verify the pure session-qualified namespace transformation for a target session different from the session embedded in the API-returned base path.
3. Keep the service pipe bound to an explicit expected session and require the connected pipe's OS-reported client session to match.
4. Preserve exact PID + creation FILETIME checks wherever a trusted retained process handle exists.
5. Design and review a cross-session process-instance binding mechanism before composing a production user-session bootstrap with the Guardian service.
6. Run actual multi-session tests on Windows 11 with the real restricted service identity before calling the boundary accepted.

## Delegated F8 decision and remaining implementation gates (2026-12-14)

The following are not approved by this design note:

1. Whether to authorize a Guardian-owned client-token launch prototype: impersonate a same-user interactive pipe client, duplicate its primary token, and use `CreateProcessAsUserW` to start only a fixed AppContainer Executor. If the required privileges are absent, may the install-time maintenance process grant only the specifically required privileges to the restricted virtual service account?
2. Whether the installation-time maintenance process may register a protected Task Scheduler logon task, or whether the owner must manually start JARVIS from the desktop.
3. Which cross-session process-instance binding mechanism is acceptable against the same-user attacker.
4. Whether a per-user logon-triggered bootstrap is an acceptable fallback if Guardian cannot safely use the client-token route.
5. Whether a separate narrowly scoped privileged launcher is categorically prohibited or may be researched as a last resort.

Until these questions and the technical binding are resolved, the production launch boundary remains **BLOCKED**. This note does not change F2, F7, or any other owner decision.


## Delegated decision update — 2026-12-14

F8 is no longer an unanswered policy question. The owner delegated the choice and the selected boundary is recorded in DECISIONS.md §12.7:

- Prototype only a Guardian-owned, fixed-operation client-token launch route using CreateProcessAsUserW for provisioned AppContainer binaries.
- Do not grant SeImpersonatePrivilege, SeIncreaseQuotaPrivilege or SeAssignPrimaryTokenPrivilege. If the required privileges are not already present and enabled, fail closed and stop this route.
- Do not fall back to LocalSystem, WTSQueryUserToken, Task Scheduler, a privileged broker or a user-session bootstrap that claims process identity.
- No service install, privilege change, elevation or machine-level test is authorized here.
- The API combination, desktop ACLs and exact process-instance binding still require Windows 11 local acceptance. This document is a prototype design, not proof of a working launcher.


Any older sentence in this document describing F8 as OPEN is superseded by the 2026-12-14 delegated decision above. No service privilege grant, service installation, elevation or machine-level change is approved.
