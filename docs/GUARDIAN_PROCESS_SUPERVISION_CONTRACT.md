# JARVIS — Guardian Process-Supervision Contract (Design Draft)

- Branch: `chatgpt-work`
- Date: 2026-12-08
- Status: **design contract / review draft; standalone reference adapter exists but is not production implementation**
- Depends on: `ARCHITECTURE.md`, `DECISIONS.md`, `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`, and the Windows Job Object harness plan on `claude-work`.
- Scope: define the safety properties a future Guardian process supervisor must satisfy, and the evidence required before it may report shutdown complete.
- Explicitly out of scope: choosing shutdown timeouts, escalation timing, confirmation UI, persistence format, recovery UX, or approving/running the Windows harness.

## 1. Purpose

This document translates the owner-approved emergency-control decisions into a process-supervision contract. It is intended to prevent a future implementation from treating "asked Windows to terminate a process" as equivalent to "proved the process tree is gone."

The contract separates four things:

1. **Authorization** — who may request or approve an operation.
2. **Launch containment** — whether every Guardian-created process is placed under the intended supervision before it can execute.
3. **Termination** — whether the supervisor has requested shutdown/termination.
4. **Verification** — whether the supervisor has enough trustworthy evidence to report the required processes have actually stopped.

A successful API return, an empty PID snapshot, a worker exit marker, or a timeout expiring is not by itself proof of complete shutdown.

## 2. Authority and trust boundaries

### 2.1 Guardian is the authority

- Guardian owns emergency state and the process-supervision policy.
- Core, Executor, workers and external AI providers are not authorities for process membership, authorization or shutdown completion.
- A worker may report its own progress, but that report is advisory and untrusted.
- Executor must obtain fresh authorization directly from Guardian before each protected action. A Core-supplied approval or cached authorization is not a substitute.
- Emergency activation must remain available if Core or an external AI provider is unresponsive.

### 2.2 Process roles

| Role | Trust level | Permitted responsibility |
|---|---|---|
| Guardian controller | Trusted policy authority, subject to its own implementation correctness | Owns the launch gate, process registry, Job Object handle, shutdown state and final verdict |
| Core | Untrusted with respect to policy decisions | Conversation, voice and AI-provider integration; requests actions |
| Executor | Constrained action process | Performs only individually authorized actions; requests worker launches through Guardian |
| Worker / descendant | Untrusted observation source | Performs bounded assigned work; may emit diagnostic markers but cannot authorize itself |
| Cleanup/recovery utility | Separate privileged safety-sensitive tool | May inspect candidate records; must refuse ambiguous identity and cannot broaden its scope |

### 2.3 No authority by journal

A journal is evidence storage, not an authority source. Data written by Core, Executor, a worker, or a process outside Guardian's protected in-memory registry must never be sufficient by itself to authorize termination of a PID. Persisted records can be stale, truncated, replayed, malformed or inconsistent with current process identity.

## 3. Required invariants

The following are design requirements, not claims that the current code satisfies them. The standalone adapter in `guardian/windows_job.py` covers only a subset of the launch/handle mechanics; it is not integrated into GuardianController and does not satisfy the full evidence, creator-death or descendant-accounting contract.

### I-01 — No uncontained execution

A newly created worker must not execute application code until Guardian has confirmed that the process belongs to the intended supervision boundary. If the selected Windows launch mechanism cannot establish that ordering, the mechanism is not acceptable for production.

### I-02 — One launch authority

Every process launch on behalf of JARVIS must pass through one Guardian-controlled launch path. Direct child creation by Core/Executor, shell-mediated launches, WMI process creation and undocumented helper paths are prohibited unless separately designed, explicitly tracked and proven to meet the same containment contract.

### I-03 — Serialized launch gate

The launch gate and shutdown transition must be serialized by the Guardian controller. Once shutdown closes the gate:
- no new launch request is accepted;
- launch requests already accepted must reach a recorded terminal outcome;
- every process created by an accepted request must be accounted for;
- no worker may retain an untracked ability to create descendants.

A boolean flag read independently by multiple threads is not enough. The implementation must use a synchronization primitive/serialized controller operation and test its race behaviour.

### I-04 — Containment before resume

For suspended creation, the child remains suspended until assignment succeeds and membership is independently confirmed using the original process handle. On any failure, the child is never resumed. Its state must be established through the original handle; assignment failure may already have caused termination under documented limit conditions.

### I-05 — No breakaway by default

Production jobs must not enable breakaway or silent-breakaway limits. JARVIS launch code must not request `CREATE_BREAKAWAY_FROM_JOB`. Any intentional exception requires a separate threat analysis and owner decision.

### I-06 — Handle ownership is explicit

- Guardian retains the original process handle for each tracked process until the required stopped predicate is satisfied.
- The Job Object handle has a single, documented owner and is not inherited or duplicated into workers.
- A handle is never closed and later reacquired by PID for the purpose of identity-sensitive termination.
- All Win32 handles have one owner, one close path and explicit error handling.
- The implementation must distinguish a process handle becoming signalled from a successful resource-release or application-level cleanup claim.

### I-07 — Evidence must be complete enough

A process is not considered stopped merely because it is absent from one Toolhelp snapshot, a PID list, a marker file, or a job accounting query. The supervisor must reconcile:
- controller-owned launch requests and in-flight launch state;
- retained process handles and wait results;
- Job Object accounting where available;
- independently discovered descendants and their identity/lifetime;
- any process-creation routes that bypass ordinary inherited Job Object membership.

If descendant completeness cannot be established, the verdict is **INCONCLUSIVE**, not PASS.

### I-08 — Fail closed on uncertainty

Missing handles, ambiguous identity, malformed or stale records, incomplete enumeration, inaccessible process state, controller crash in a critical window, or unresolved launch-in-flight status must never be converted into a successful shutdown verdict.

### I-09 — DISENGAGED is a verified claim

Guardian may declare DISENGAGED only after the approved shutdown contract is satisfied for every required process and resource. If any required process remains alive or its termination is unverified, Guardian remains DISENGAGING and records/surfaces the failure according to the still-open owner-approved reporting design.

### I-10 — No false resource-release claim

Process termination and resource release are distinct. The process supervisor can provide evidence about process handles and job membership; it cannot, by itself, prove that every external service, device, file lock, remote session or kernel resource has been released. Each required resource needs its own owner and verification method.

## 4. Launch protocol contract

The following is an abstract sequence. It does not choose between `CREATE_SUSPENDED` + assignment and `PROC_THREAD_ATTRIBUTE_JOB_LIST`; that choice remains blocked on the harness evidence and owner review.

1. Guardian checks that the runtime is in a state that permits the requested action.
2. Guardian checks authorization and validates a bounded launch specification (executable, arguments, working directory, environment, limits and run identifier).
3. Guardian registers the launch request as accepted and in-flight in controller-owned state.
4. Guardian invokes the selected process-creation method using an explicit executable path and no shell.
5. Before the worker can execute, Guardian must establish Job Object membership and retain the original process/thread handles.
6. Guardian records immutable process identity from the retained handle (including creation time and image path where available) and associates it with the accepted launch request.
7. Guardian independently verifies membership.
8. Only after the required checks succeed may Guardian resume a suspended worker or otherwise permit it to execute.
9. Guardian marks the launch request complete and keeps the process handle in the registry until the stopped predicate is satisfied.

Any error before step 8 leaves the worker unresumed. Guardian must determine whether the process is already signalled; if it remains alive, cleanup must use the original verified handle. If its state cannot be established, record INCONCLUSIVE and keep the runtime fail-closed.

### 4.1 Critical unresolved creation window

With `CREATE_SUSPENDED`, a process object exists between `CreateProcessW` returning and successful Job Object assignment. If Guardian dies in that interval, the suspended child may remain outside the Job Object and cannot run its own TTL because it has not been resumed. A controller-side `finally` block does not protect against process termination, power loss or forced kill.

This is a **production-blocking gap**, not something this document assumes away. The future design must either:
- demonstrate a launch primitive that atomically establishes the required job membership for the supported Windows versions; or
- provide a separately owned, independently surviving recovery mechanism with verified identity and bounded scope; or
- reject the launch design as insufficient.

The harness plan includes empirical investigation, but a finite test cannot prove undocumented atomicity. If the API contract and test evidence do not support a defensible guarantee, the production design must retain the limitation and must not claim crash-safe containment.

### 4.2 Creator termination inside process creation

The separate case where the creator is terminated while inside `CreateProcessW` is also unresolved by the public contract reviewed so far. It must not be conflated with the deterministic gap after `CreateProcessW` returns. For `PROC_THREAD_ATTRIBUTE_JOB_LIST`, do not assume that a child is either always created-and-assigned or always absent when the creator dies during the call. The harness plan's T07-3 is explicitly record-only: it can collect observations but cannot establish a general guarantee. If the supported Windows API contract and available evidence cannot bound this case sufficiently, the production launch method must be rejected or retain an explicit operational limitation; a finite number of clean trials is not proof. A December 1, 2026 Microsoft Q&A response from a Microsoft External Staff moderator likewise states that the public documentation does not specify atomic rollback or cleanup for interrupted creation and recommends further Windows Developer Support assessment. This is a non-normative clarification, not an API contract or proof that an escape occurs; see the research spike's source list.

## 5. Shutdown protocol contract

This section defines ordering only; it deliberately does not set timeouts or escalation policy.

1. Guardian receives a valid human-approved DISENGAGE confirmation through the Guardian-controlled path.
2. Guardian serializes the transition into DISENGAGING and closes the launch gate.
3. Guardian rejects all new protected actions and new worker launches.
4. Guardian drains or cancels queued requests according to the separately approved queue policy; every accepted in-flight launch is reconciled.
5. Guardian requests cooperative shutdown from tracked components where that mechanism is approved.
6. Guardian applies only the separately approved escalation policy. This document does not authorize a particular timeout or force-termination sequence.
7. Guardian terminates the Job Object only when the approved shutdown policy requires it.
8. Guardian verifies all tracked process handles are signalled, reconciles job accounting and descendant discovery, and checks that no accepted launch remains unresolved.
9. Guardian verifies non-process resources through their own subsystem-specific acknowledgements.
10. Only when every required predicate is satisfied may Guardian persist and report DISENGAGED.

If any required predicate cannot be established, Guardian remains DISENGAGING. It must not infer success from elapsed time, a zero process count alone, a missing marker, or an empty process snapshot.

## 6. Process identity and cleanup contract

### 6.1 Identity

A process candidate must be identified through a retained process handle opened/validated before any destructive action. The implementation should capture, where available:
- process creation time from the process handle;
- image path queried through that same handle;
- process ID as a locator/diagnostic field, never as sole identity;
- parent process identity backed by a retained parent handle where the relationship is material;
- the Guardian launch-request/run identifier and the controller-owned registry entry.

PID and command-line matching alone are never sufficient identity.

### 6.2 Cleanup rules

- Dry-run is the default.
- Destructive cleanup is out of scope for the production controller contract unless separately designed and approved.
- An ambiguous candidate is refused; there is no PID/name/command-line fallback.
- No blanket non-interactive approval flag may authorize cleanup of multiple candidates.
- A cleanup utility must not terminate processes merely because their journal entry claims they belong to JARVIS.
- A candidate whose identity cannot be proven remains untouched and is reported as unresolved.

Interactive confirmation is an operator-safety measure, not a security boundary against a hostile same-user process that can manipulate the same session or user-writable files.

## 7. Evidence model and verdicts

| Evidence | What it can establish | What it cannot establish alone |
|---|---|---|
| Original process handle is signalled | That specific process object has terminated | That all descendants or resources are gone |
| Job active-process accounting is zero | No active process is currently counted in that job at query time | That no process escaped, no creation is in flight, or no future child can appear |
| Job PID list is empty | Snapshot of members reported by that query | Complete ancestry/descendant discovery |
| Toolhelp/process snapshot | Point-in-time discovery leads | Race-free completeness |
| Worker marker | Worker reached a reporting point | Truth after crash, malicious/stale state, or termination |
| Versioned journal | Recorded controller events and identities | Truth unless validated against live retained handles |
| Closed and drained launch gate | No new accepted launches and no known in-flight accepted launch | No descendants if workers retain independent spawn paths |
| Reconciled controller registry + held handles | State of known accepted launches and tracked processes | Unknown out-of-band launch routes |
| Subsystem-specific resource acknowledgement | The named subsystem reports its resource is released | Unrelated processes/resources |

### 7.1 Verdict definitions

- **PASS:** all required conditions for the specific test/operation are established with authoritative evidence; no required identity, launch or resource state is ambiguous.
- **FAIL:** evidence confirms a required invariant was violated (for example, a confirmed worker ran outside the required job, a confirmed required process survived the required termination condition, or a protected action was accepted after the gate closed).
- **INCONCLUSIVE:** the test/operation cannot establish the necessary facts (for example, incomplete descendant accounting, inaccessible handles, ambiguous identity, unresolved creation race or incomplete enumeration).
- **ERROR:** the harness/controller implementation itself failed unexpectedly; this is not a pass.
- **SKIPPED:** an explicit precondition is absent or the test is not approved; skipped tests provide no positive evidence.

A record-only race experiment may report observations/anomalies but cannot produce a security PASS or establish a production guarantee.

## 8. Minimum acceptance criteria before production use

No production process supervisor may be approved until all applicable items are satisfied:

- [ ] Every process-creation route used by JARVIS is inventoried; unmediated routes are prohibited or separately brought under the contract.
- [ ] The selected launch method establishes containment before execution for every supported Windows version.
- [ ] Both creator-death windows are addressed separately: (a) after process creation returns but before assignment, and (b) while the creator is still inside `CreateProcessW`/JOB_LIST setup. A documented, tested mechanism must cover the supported case or the unresolved window explicitly blocks the design.
- [ ] The launch gate is serialized with process creation; accepted in-flight requests are reconciled at shutdown.
- [ ] Job Object configuration disables breakaway and silent breakaway.
- [ ] Job/process handle ownership, inheritance and close semantics are tested.
- [ ] Identity-sensitive termination uses the same retained handle validated before termination; no PID reopen race.
- [ ] The verifier distinguishes confirmed survivors (FAIL) from incomplete evidence (INCONCLUSIVE).
- [ ] The verifier does not rely on finite snapshots or repeated zero samples as exhaustive descendant proof.
- [ ] Controller crash, forced termination and interrupted shutdown are covered by an independently reviewed recovery design.
- [ ] Process termination and non-process resource release have separate verification mechanisms.
- [ ] Tests run on every Windows version claimed as supported, with exact build and SDK recorded.
- [ ] An independent security review examines the implementation and test evidence before any operational desktop automation is enabled.
- [ ] Owner explicitly approves the production design and its residual risks.

## 9. Known limitations and explicit non-claims

- A Windows Job Object is a process-management mechanism, not a complete sandbox.
- The harness plan is a bounded benign experiment, not proof against hostile same-user code.
- Job Object inheritance does not cover every possible process-creation API or external service.
- A process snapshot is not an exhaustive process-tree oracle.
- A successful `TerminateJobObject` call is a request/result from an API, not by itself proof that every relevant process and resource is gone.
- The creator-death behaviour inside `CreateProcessW`, JOB_LIST minimum access mask and multi-job rollback details remain uncertain unless authoritative documentation and reproducible evidence settle them.
- This contract does not define the owner-open graceful timeout, escalation, confirmation, persistence or recovery decisions.

## 10. Relationship to existing project documents

- `DECISIONS.md` remains the authority for owner-approved emergency-control behaviour.
- `ARCHITECTURE.md` remains the high-level component architecture.
- `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md` remains the research summary of Windows mechanisms and limitations.
- `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md` on `claude-work` remains the detailed experimental plan.
- This document translates those inputs into production acceptance requirements; it does not replace the test plan or authorize implementation.
- Any conflict must be resolved in favour of owner-approved `DECISIONS.md`; this draft must be revised rather than silently changing an approved decision.

## 11. Review status

- Static design draft prepared on `chatgpt-work`; a bounded WindowsJobSupervisor reference adapter now implements Job Object drain verification, but it is not integrated into GuardianController or a production service loop.
- Not yet reviewed by the owner or an independently assigned reviewer.
- Hosted Windows Server harness evidence exists for a benign parent with four inherited child processes; owner Windows 11 acceptance remains open.
- The process-creation/assignment crash window in §4.1 remains an explicit blocker.


## 12. Implementation checkpoint — Job Object descendant drain

**Implemented on the isolated Guardian hardening branch; hosted Windows CI evidence recorded 2026-12-14.**

The supervisor now exposes `terminate_all()` / `terminate_all_and_verify()` with a strict success condition:

1. Latch the supervisor into shutdown-only mode so no new process can be launched or resumed.
2. Call `TerminateJobObject` and wait on every retained direct process handle, plus explicitly terminate/wait any failed-launch process not assigned to the job.
3. Capture each direct process exit code and close retained process handles and thread handles. This releases the supervisor's process-object references before the job accounting check.
4. Call `QueryInformationJobObject(JobObjectBasicAccountingInformation)` and require `ActiveProcesses == 0` before the single bounded deadline expires.
5. Return `False` on timeout or unresolved handle cleanup; raise on native API/accounting failures. No API failure, timeout, or nonzero active count is converted to success.

Exit codes are retained in a bounded in-memory cache so callers can still query `wait()` after the underlying process handles have been released. The public `terminate_all()` entry point delegates to the verified-drain path; callers must not use a direct-process-only wait as proof of descendant termination.

**Hosted evidence:** mocked ownership/failure-path tests and a real Windows harness launched a harmless parent process with four inherited child processes, verified each child was in the Job Object, terminated the job, and observed `ActiveProcesses == 0`. The same harness verified the parent exit code through the cached result. Python 3.11–3.15 CI passed all 17 jobs in run [49300840050](https://github.com/thupra0/JARVIS/actions/runs/49300840050); the Python 3.15 matrix jobs also passed repository-wide compilation and the full test suite.

**Scope limits:** Job Object accounting covers only processes actually associated with that Job Object. It does not prove coverage of processes created through APIs that do not inherit job membership, external services, non-process resources, or the unresolved creator-death window inside `CreateProcessW`/JOB_LIST setup. It is not a complete shutdown evidence provider and is not wired into GuardianController. Guardian must remain DISENGAGING if process-creation coverage or resource-release evidence is incomplete.

Authoritative API references:
- [QueryInformationJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-queryinformationjobobject)
- [JOBOBJECT_BASIC_ACCOUNTING_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information)
- [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
- [TerminateJobObject](https://learn.microsoft.com/en-us/windows/desktop/api/jobapi2/nf-jobapi2-terminatejobobject)


## 13. Real AppContainer Guardian pipe integration checkpoint

A standard-user hosted Windows harness now launches a separate Python Executor inside a disposable AppContainer and exercises the real repository components across a process boundary:

- `GuardianExecutorPipeService` creates the local named pipe.
- The server authenticates the actual AppContainer peer process identity (PID, creation FILETIME, user SID, session and package SID).
- The client completes the authenticated bootstrap/READY/ACCEPTED session handshake.
- `GuardianActionGateway` authorizes and starts one synthetic READ_ONLY operation.
- `GuardianBoundExecutor` invokes exactly one bounded in-memory handler and reports completion.
- The same channel then attempts unknown operation authorization, execute without a capability, replay of the consumed capability, and completion without a started action. All four are denied; no additional handler invocation occurs.
- On disconnect, pending grants and in-flight action state are empty.

Hosted run [49306808895](https://github.com/thupra0/JARVIS/actions/runs/49306808895) passed 17/17 jobs and includes this standard-user AppContainer integration probe.

**Identity caveat:** the test server is a standard-user process, not the installed restricted Guardian service. The harness patches the server-side current-service-identity check and uses a client connector that binds the pipe to the expected server PID and same user SID but intentionally skips service-SID verification. The server-side AppContainer peer verification and authenticated IPC handshake are real. The controller/repository fixture is in-memory and the handler is a synthetic bounded read-only fixture.

This demonstrates the tested process/pipe/gateway flow; it does not validate `NT SERVICE\\JARVISGuardian`, service-object DACLs, Session 0 to interactive-session IPC, production persistence, or real side effects. Those remain explicit acceptance gates.


## 2026-12-14 — Extended same-user IPC red-team passed

The real AppContainer pipe E2E now also proves:
- [x] Same-user endpoint squatting: an attacker creates the exact pipe name first; Guardian's first-instance pipe creation fails closed before any authenticated session.
- [x] Same-package process impersonation: a second AppContainer process has the same user SID, package SID and session as the provisioned Executor but a different PID and creation FILETIME. Guardian rejects its HELLO before session bootstrap.
- [x] One-use capability replay while the original action is already in-flight is denied.
- [x] Replay after completion remains denied; execute without a grant and forged completion without a started action remain denied.
- [x] Only the single authorized read-only handler invocation occurs; pending grants and in-flight action state are empty after disconnect.

Latest PR-head run [49309691999](https://github.com/thupra0/JARVIS/actions/runs/49309691999) passed **17/17 jobs**. This remains a hosted standard-user harness with service-SID verification deliberately substituted; it is not SCM service or owner Windows 11 acceptance.


## 14. Generic launch path moved to creation-time Job Object assignment — 2026-12-14

The standalone reference adapter's generic launch() path previously created a suspended process, returned from CreateProcessW, and only then called AssignProcessToJobObject. That left a deterministic interval in which the newly created process existed outside the Job Object if the Guardian creator died before assignment. The AppContainer path already used PROC_THREAD_ATTRIBUTE_JOB_LIST; the generic path now uses the same creation-time membership mechanism.

- [x] Build a one-entry PROC_THREAD_ATTRIBUTE_JOB_LIST for the supervisor-owned Job Object.
- [x] Create the child suspended with EXTENDED_STARTUPINFO_PRESENT and the JOB_LIST attribute.
- [x] Register the original process and thread handles in supervisor-owned registries before any resume.
- [x] Verify membership with IsProcessInJob using the original retained process handle before resume.
- [x] Route resume/membership failures through retained-handle cleanup; unresolved termination or handle close remains in pending_cleanup and is surfaced as an error.
- [x] Add mocked regression coverage asserting the JOB_LIST attribute, exact Job Object handle, extended startup structure, membership check and registry-before-resume ordering.
- [x] Update the Windows failure-path harness to inject a creation-time membership-verification failure rather than a post-creation assignment failure.

**Important remaining limit:** this removes the known deterministic post-return/pre-assignment gap for the generic path. It does not prove what happens if the creator is terminated while CreateProcessW itself is in progress with PROC_THREAD_ATTRIBUTE_JOB_LIST. The Windows API contract/recovery question in §4.2 remains unresolved; a finite set of clean race trials cannot establish atomic rollback. This reference adapter is still not wired into GuardianController or a real restricted SCM service, and does not provide complete process-creation coverage or non-process resource evidence. No production readiness claim follows from this change.


### Validation update — hosted Windows run 49327878641

The final PR-head workflow run 49327878641 completed **17/17 jobs successfully**. Each of the 15 Python matrix jobs (3.11–3.15, three repetitions each) passed the focused Guardian smoke, repository-wide compile, full unit suite, real Windows Job Object supervisor adapter, Windows supervisor failure-path harness, AppContainer identity/process-object probes and AppContainer launch/DACL probe. Python 3.15 run 1/3 explicitly reported 132 focused smoke tests and 777 full-suite tests; the native supervisor adapter reported Job Object ActiveProcesses=0 and the failure-path harness passed.

This hosted evidence validates the updated reference path on Windows Server runners. It does not settle the creator-death-while-inside-CreateProcessW/JOB_LIST API-contract case, prove the production restricted service identity, or replace owner Windows 11 acceptance.


### Microsoft API source review for JOB_LIST — 2026-12-14

- Microsoft Learn documents PROC_THREAD_ATTRIBUTE_JOB_LIST as an ordered list of Job Object handles assigned to the child, supported on Windows 10+ / Windows Server 2016+, and requires the attribute storage to remain valid until the attribute list is deleted: [UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
- Raymond Chen's Microsoft engineering article explains that JOB_LIST assignment occurs before the initial thread is allowed to run, removing the ordinary execute-before-assignment race: [A more direct and mistake-free way of creating a process in a job object](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812).
- The public CreateProcessW / UpdateProcThreadAttribute API references do not specify all-or-nothing rollback if the creating process is terminated while CreateProcessW is still in progress. A recent Microsoft Q&A answer likewise notes that it could not find a documented guarantee for that interruption case: [JOB_LIST creator-termination contract discussion](https://learn.microsoft.com/en-us/answers/questions/6066036/documented-job-list-guarantees-when-the-createproc).

Therefore the current adapter correctly uses JOB_LIST and keeps the attribute backing memory alive through CreateProcessW, but the in-call creator-termination outcome remains an explicit unresolved contract question. Do not claim the entire creator-death threat is closed.
