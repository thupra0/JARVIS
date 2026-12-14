# Guardian Session-0 to Interactive-Session Launch Design

**Status:** feasibility result and prototype boundary; no production launch topology approved.  
**Owner authority:** `OWNER_REVIEW.md` §F2 and §F7; `DECISIONS.md` remains authoritative.  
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
- `CreateProcessAsUser` generally requires `SeIncreaseQuotaPrivilege` and may require `SeAssignPrimaryTokenPrivilege`. It is not a free privilege escalation path for the approved restricted service.
- Windows services run in Session 0 and must not be made interactive to reach the desktop. The legacy interactive-service model is explicitly not recommended for new code.

Microsoft references:
- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- [WTSQueryUserToken](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken)
- [CreateProcessAsUserW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [Interactive Services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)
- [Session 0 service changes](https://learn.microsoft.com/en-us/windows/win32/Services/service-changes-for-windows-vista)

## Candidate launch topologies

### A. Guardian directly launches the interactive Executor

**Rejected under the current approved service identity.** `CreateProcessW` stays in Session 0. A WTS token route requires LocalSystem plus SeTcb; CreateProcessAsUser has additional privilege requirements. Do not silently add those privileges or change Guardian to LocalSystem.

### B. A user-session bootstrap launches Core and Executor

**Safest low-privilege prototype direction, but not yet production-complete.**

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

## Owner decision gate (proposed F8; OPEN)

The following are not approved by this design note:

1. Whether to authorize a per-user logon-triggered bootstrap that starts only fixed Core/Executor AppContainer binaries.
2. Whether the installation-time maintenance process may register a protected Task Scheduler logon task, or whether the owner must manually start JARVIS from the desktop.
3. Which cross-session process-instance binding mechanism is acceptable against the same-user attacker.
4. Whether a separate narrowly scoped privileged launcher is categorically prohibited or may be researched as a last resort.

Until these questions and the technical binding are resolved, the production launch boundary remains **BLOCKED**. This note does not change F2, F7, or any other owner decision.
