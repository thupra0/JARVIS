# Windows Process Supervision Spike — Job Objects

## Status and scope

- Branch: `chatgpt-work`
- Research date: 2026-12-08
- Status: design research only; no process-control code implemented.
- Target: Windows desktop JARVIS Guardian supervising JARVIS-owned worker processes and descendants.
- This document does not choose the unresolved graceful-shutdown timeout, escalation policy, or interrupted-startup recovery procedure.

## Executive finding

Windows Job Objects are the leading built-in mechanism to contain and manage a group of JARVIS-owned processes. They can make ordinary `CreateProcess` descendants members of the same job by default, provide process accounting, and support terminating the processes associated with a job as a group.

They are **not, by themselves, proof that every possible process started on behalf of JARVIS is contained**, nor do they prove that all application resources have been released. In particular:

- Child processes created through `Win32_Process.Create` are documented as not automatically joining the parent's job.
- Breakaway flags/limits can allow descendants to leave the job.
- Assignment can fail because of existing job membership, invalid nesting, UI restrictions, session constraints or other conditions.
- Public Windows documentation does not define every outcome if the process that is creating a child is forcibly terminated while `CreateProcessW` is still in progress. A November 2026 Microsoft Q&A answer explicitly distinguishes documented normal inheritance from this undocumented interruption/race case.

Therefore the current recommendation is to prototype Job Objects as a **process-containment layer**, while keeping Guardian's worker registry, launch gate, explicit verification and failure reporting. Do not call a successful Job Object setup a complete security boundary.

## Documented Windows behaviour

### 1. Process-tree membership

Microsoft documents that after a process is associated with a job, child processes it creates through `CreateProcess` are associated with that job by default. The documented exceptions include `JOB_OBJECT_LIMIT_BREAKAWAY_OK` combined with `CREATE_BREAKAWAY_FROM_JOB`, and `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`. The exact behavioural result of a requested breakaway must be judged from the observed process and membership state; do not infer that `CreateProcess` necessarily fails when breakaway is unavailable. The plan records the affected parent/child chain rather than assuming the ambiguous wording describes only one process. Microsoft separately notes that children created through `Win32_Process.Create` are not associated by default.

Implication for JARVIS: keep breakaway disabled for the JARVIS worker job, reject/avoid breakaway creation flags, and avoid indirect process-launch mechanisms that are not covered by normal Job Object inheritance. If an allowed feature needs an out-of-process broker, service, scheduled task, WMI or another launch mechanism, that process must be handled as a separate explicitly supervised capability rather than assumed to be in the job.

### 2. Assigning a process

`AssignProcessToJobObject` associates an existing process with a job. The process handle needs `PROCESS_SET_QUOTA` and `PROCESS_TERMINATE`; the job handle needs `JOB_OBJECT_ASSIGN_PROCESS`. Assignment can fail, including when the existing job hierarchy is incompatible. Windows 8 introduced nested-job support; older Windows versions have materially different rules.

If using the post-creation assignment approach, the child must be created suspended, assigned successfully, and only then resumed. If assignment fails, never resume an uncontained child. Keep the original process/thread handles and determine whether the process is already signalled: Microsoft documents that assignment failure caused by an active-process or time limit can itself terminate the process. If it is still alive, terminate only through the original held process handle, wait on that same handle, and account for the outcome. Do not assume every assignment failure leaves a live suspended child. This sequence still needs a Windows implementation and failure-injection tests.

### 3. Job assignment during process creation

`PROC_THREAD_ATTRIBUTE_JOB_LIST` lets a process-creation attribute list specify the job handles for a child. Microsoft documents support on Windows 10 and later (and Windows Server 2016 and later). It is a candidate for avoiding a period where a child has been created but not yet assigned by a later API call.

The attribute's documented support is not a blanket guarantee for every possible crash/interruption scenario. A November 19, 2026 Microsoft Q&A thread asked about a creator dying inside `CreateProcessW`; the Microsoft External Staff moderator's response stated that the public references do not specify the outcome of a partially created child or ordering against concurrent job teardown. Treat that narrow case as **undocumented**, not as proof of either an escape or a guaranteed cleanup. A second Microsoft Q&A thread dated December 1, 2026 asked specifically about `PROC_THREAD_ATTRIBUTE_JOB_LIST`, failed creation and creator termination. A Microsoft External Staff moderator confirmed that the public documentation does not settle atomic rollback or cleanup for interrupted creation and recommended a Windows Developer Support assessment. This remains non-normative Q&A guidance; it does not establish that a child escapes, nor does it supply the missing guarantee.

### 4. Termination and last-handle behaviour

- `TerminateJobObject` terminates all processes currently associated with the job (and child jobs in a nested hierarchy). Processes cannot postpone or handle this termination.
- `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` causes associated processes to be terminated when the last handle to the job is closed.
- The last-handle rule makes handle ownership important. JARVIS must define exactly which process owns the authoritative job handle and prevent unintended handle inheritance or duplication.
- Use `bInheritHandles = FALSE` by default. When child processes genuinely need inherited handles, use an explicit handle list rather than inheriting everything.

A force-termination API is a shutdown escalation mechanism, not a graceful shutdown protocol. The owner-approved timeout/escalation policy remains open.

### 5. Accounting and notifications

`QueryInformationJobObject` can return `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION`, including `ActiveProcesses`. It can also return a process-ID list. These are useful verification inputs for the supervisor and test harness.

Job completion-port messages can be useful for observing lifecycle events, but Microsoft says delivery is not guaranteed for all messages (with documented exceptions for certain notification-limit messages). Do not treat the absence of a notification as proof that no process remains. The implementation should reconcile notifications with authoritative queries and tracked process handles.

A Toolhelp/process snapshot is also only a point-in-time discovery aid. It can miss a process created immediately after enumeration, descendants of a still-live parent, or a candidate whose parent identity cannot be established. Two stable snapshots and a zero active-process count are stability observations, not proof that every process created on behalf of JARVIS has been accounted for. A process-supervision design must retain process handles and launch/parent-lifetime evidence; where descendant completeness cannot be established, shutdown verification must remain inconclusive rather than claiming DISENGAGED.

## Candidate architecture for a later implementation

This is a recommended design direction, not an owner-approved commitment:

1. Guardian creates an unnamed Job Object with a restrictive security descriptor and the required limits configured before any worker is launched.
2. Guardian owns the authoritative job handle. No Core/Executor/AI component receives authority to close it or alter its limits.
3. All JARVIS-managed worker creation passes through one Guardian-controlled launcher. Core and external models cannot launch processes directly.
4. Prefer testing `PROC_THREAD_ATTRIBUTE_JOB_LIST` on the actual Windows target. Keep a suspended-create/assign/resume fallback only if its failure cases are fully handled and the fallback is required.
5. Do not enable either breakaway limit. Do not pass `CREATE_BREAKAWAY_FROM_JOB`.
6. Close the launch gate before shutdown begins. No new worker or child-launch request is accepted after the gate closes.
7. Ask workers to stop cooperatively using a Guardian-controlled shutdown signal. The duration and escalation behaviour must be selected by the owner before implementation.
8. If the approved escalation stage is reached, Guardian may terminate the job. The implementation must then wait for process termination evidence and reconcile the job's active-process count and tracked process handles.
9. Guardian declares shutdown complete only when every required worker/descendant is verified stopped and all separately required cleanup is verified. If any process is unknown, alive, or unverifiable, remain in DISENGAGING and report the failure.
10. Persist enough worker/shutdown state to detect interruption. Do not infer success from Guardian's own process exiting or from a job-handle close alone.

Important boundary: Job Objects supervise processes assigned to the job. They do not automatically account for arbitrary work delegated to services, brokers, scheduled tasks, WMI, already-running desktop applications, kernel drivers, or other external components. JARVIS must not imply that killing the job reverses every side effect or closes every resource that a worker may have asked another system to create.

## Windows test plan

These tests must be implemented with benign, short-lived test workers only. Do not use real user applications or destructive commands.

| Test | Setup | Required observation |
|---|---|---|
| Direct child inheritance | Launch a test worker in the job; have it create a benign child with ordinary process creation | Both processes appear in the job's accounting/process list |
| Grandchild inheritance | Worker creates child; child creates grandchild | All descendants remain in the job without breakaway |
| Parent exits first | Parent exits while its child remains alive | Child remains tracked/in the job and is terminated during job shutdown |
| Explicit breakaway attempt | Attempt a child launch with breakaway requested | Record the CreateProcess outcome; if a child is created, verify its actual job membership and track it. Do not assume CreateProcess must fail. Any confirmed process outside supervision is an escape anomaly |
| Silent breakaway absent | Verify job limits do not contain either breakaway flag | Configuration check fails the test if either flag is set |
| Group termination | Create several benign workers and call `TerminateJobObject` | Every known associated worker exits; errors are captured |
| Kill-on-last-handle-close | In an isolated test, close the final job handle | Assigned test processes terminate; no unrelated process is affected |
| Accounting reconciliation | Query accounting while workers start/exit | Active-process count and known process handles converge to the expected state |
| Assignment failure | Cause a controlled job-assignment incompatibility or invalid setup | Child is never resumed; failure is logged and handles are cleaned up |
| Launch-gate race | Race worker launch requests against shutdown gate closure | Once the gate is closed, no new launch is accepted |
| Creator interruption | Exercise termination/crash during the process-creation/assignment path | Record empirical behaviour, but do not treat a passing experiment as a documented Windows guarantee |
| External launch path | Verify the policy blocks or explicitly tracks WMI/service/scheduled-task delegation | No delegated process is silently treated as contained |
| Handle inheritance | Launch with ordinary inherited handles disabled | No unintended Guardian/job handles are inherited by the child |

The test harness must record Windows version/build and Python/runtime version. Tests must use benign, short-lived test workers only. Do not use real user applications or destructive commands. Tests must use unique, named test events or other robust synchronization rather than arbitrary sleeps wherever practical. Every test needs cleanup in a `finally` path, plus a separate recovery instruction if the test harness itself is interrupted. The test report must distinguish a confirmed survivor (FAIL) from incomplete process discovery/identity evidence (INCONCLUSIVE); a finite snapshot window cannot establish a universal absence claim.

## Red-team questions to resolve during the spike

- Can any code path bypass the Guardian launcher and call process creation directly?
- Can a worker create a process through WMI, COM, Task Scheduler, a service, or another broker?
- Are breakaway limits or flags enabled anywhere, including nested jobs?
- Can another process obtain, duplicate, inherit, or close the authoritative job handle?
- What happens if the launcher crashes before and during each native API call?
- Does an existing job imposed by the parent environment prevent assignment on the actual Windows build?
- Are job completion notifications incorrectly treated as guaranteed?
- Does a zero active-process count get checked only after the launch gate is closed and in-flight launch calls are accounted for?
- Are resources outside the job (IPC endpoints, files, audio devices, sockets, provider sessions) separately tracked and released?
- Can the shutdown supervisor itself fail, and what is the fail-closed reporting path?

## Open owner decisions — not selected here

This spike intentionally does not choose:

- Graceful-shutdown wait duration.
- Escalation timing, number of retries, or force-termination policy.
- Whether a separate watchdog process owns a second/outer Job Object handle.
- The human-led procedure after an interrupted DISENGAGING state.
- Whether the target threat model includes hostile same-user processes or only JARVIS faults and accidental failures.

These remain explicit owner/design gates. No production process-supervision code should be added until the shutdown timeout/escalation and interrupted-startup requirements are sufficiently defined.

## Sources

1. Microsoft Learn, [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) — process membership, breakaway behaviour, WMI caveat, accounting, handle close and job management.
2. Microsoft Learn, [AssignProcessToJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject) — access rights, assignment failure conditions and nested jobs.
3. Microsoft Learn, [UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) — `PROC_THREAD_ATTRIBUTE_JOB_LIST` and supported Windows versions.
4. Microsoft Learn, [JOBOBJECT_BASIC_LIMIT_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information) — breakaway and kill-on-close flags.
5. Microsoft Learn, [TerminateJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-terminatejobobject) — group termination semantics.
6. Microsoft Learn, [JOBOBJECT_BASIC_ACCOUNTING_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information) — active-process accounting.
7. Microsoft Learn Q&A, [Windows 11: Job Object inheritance when the creator terminates inside CreateProcessW](https://learn.microsoft.com/en-us/answers/questions/6076022/windows-11-job-object-inheritance-when-the-creator) (question and moderator response, 2026-11-19) — documents the limits of the public API contract for an interrupted process-creation call. This is a clarification thread, not a formal API specification.
8. Microsoft Learn Q&A, [Can CreateProcessW with PROC_THREAD_ATTRIBUTE_JOB_LIST leave a child outside its job if creation fails or the creator terminates?](https://learn.microsoft.com/en-us/answers/questions/6087634/can-createprocessw-with-proc-thread-attribute-job) (question and Microsoft External Staff moderator response, 2026-12-01) — confirms that the public documentation does not specify atomic rollback or cleanup for interrupted creation and recommends further support assessment. This is non-normative Q&A, not a formal API specification.


## Companion production acceptance contract

The companion document `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md` translates the owner-approved emergency-control decisions into proposed production requirements for launch authority, containment-before-execution, serialized launch-gate closure, handle ownership, process identity, termination verification and resource-release evidence. It is a design draft, not an approved implementation specification.

Two creator-death windows must remain distinct in all future reviews:

1. The creator dies after `CreateProcessW` returns but before a suspended child is assigned to the Job Object. The child may remain suspended and outside the job; a worker TTL cannot reclaim a process that never resumed.
2. The creator dies while still inside `CreateProcessW` / JOB_LIST setup. The public API contract reviewed for this spike does not establish a general outcome. T07-3 is record-only and finite trials cannot prove a guarantee.

The contract and the harness plan both require incomplete process-creation/descendant evidence to remain INCONCLUSIVE. Neither a zero Job Object count nor a finite process snapshot is sufficient to declare Guardian DISENGAGED. No production process-control implementation is authorized or present.
