# JARVIS — Windows Job Object Test Harness Plan

- Branch: `claude-work` (initial author: Claude; follow-up red-team revisions: ChatGPT, based on the owner-supplied Gemini review)
- Date: 2026-12-08
- Owner-approved planning defaults (2026-12-08): harness folder `spikes/windows_job_object/`; runtime results outside Git under `%LOCALAPPDATA%`; base Python interpreter by default; standard library only; Windows 11 as the initial support target. These approvals do **not** authorize implementation or execution.
- Execution boundary: no harness stage, optional/race test, or local process experiment is approved by this planning decision. Each stage/test still requires its own explicit approval where stated below.
- Type: **planning document only.** No harness code exists. Nothing in this document has been executed.
- Sources read (read-only, from `origin/chatgpt-work` at `fd17ae3`, a branch that is still changing): `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`, `SECURITY_REVIEW.md`, `TASK_BOARD.md`.
- Serves: Milestone 1D, "Evaluate Windows Job Objects and termination verification", and security-review gate RT-05.
- Not decided here: graceful-shutdown timeout, escalation policy, persistence, authentication, recovery, or any FREEZE/DISENGAGE semantics.

**Authoring limits.** This revision was prepared without access to the owner's Windows machine; no harness code was implemented or executed. API contracts were checked against the live Microsoft Learn references on 2026-12-08. The PROC_THREAD_ATTRIBUTE_JOB_LIST value was cross-checked against Windows SDK WinBase.h enum/macro definitions available in a public SDK-header mirror; the exact header-derived expression is shown below. Microsoft-hosted win32metadata also exposes generated WinSDK headers, but the owner's installed SDK must still be checked in T00-3 before implementation. No public Microsoft contract was found for the minimum access mask of JOB_LIST handles. All code remains illustrative pseudocode.

## 0. How to read this document

Every technical claim carries one or more evidence tags:

| Tag | Meaning |
| --- | --- |
| **[D]** | Documented Windows behaviour: stated on a Microsoft page I read, or in a source cited by the spike document. |
| **[A]** | Assumption or design choice of this plan. It is not a Windows fact. |
| **[V]** | Needs experimental verification on the owner's real Windows machine before anything relies on it. |

Two tags together, such as **[D][V]**, mean "documented, but this exact use must still be confirmed".

Rules for reading results later:

- A PASS on a **[D]** expectation means "this machine behaved as documented in this trial". It is not a security guarantee.
- A clean outcome on a **record-only** experiment (including T07-1 and T07-3) means only that no anomaly was observed in the recorded trials/window. It is not a PASS gate and does not prove the behaviour is impossible.
- Pseudocode and snippets are illustrative and untested. They show intended structure, not working code.
- Harness time limits in this document are placeholders that stop a hung test. They are **not** shutdown timeouts and must not be read as a recommendation for the owner's open timeout decision.

### Key concerns at a glance

1. **Virtual-environment interpreter [V].** The project runs under a virtual environment. I believe the Windows venv `python.exe` is a launcher that starts the base interpreter as a child process, and it may interact with Job Objects. I could not verify this or find authoritative documentation. It could add a process layer or change job membership, so the harness records it and compares both interpreters (§4.2, T07-4).
2. **Breakaway denial is not confirmed by the page I read.** The Job Objects page documents that breakaway needs `JOB_OBJECT_LIMIT_BREAKAWAY_OK` plus `CREATE_BREAKAWAY_FROM_JOB`, but it does not say `CreateProcess` fails otherwise. The plan therefore judges the test by outcome ("no process runs outside the job"), not by a specific error (§8, D1).
3. **A failed assignment can already have killed the child [D].** `AssignProcessToJobObject` is documented to terminate the process when an active-process or time limit is the cause. The failure path must tolerate an already-dead child (§7).
4. **Two different creator-death windows.** Death *between* `CreateProcessW` returning and assignment is under the harness's control, so it can be tested deterministically (T05-6). Death *inside* `CreateProcessW` is undocumented by Microsoft, so it can only be sampled statistically (T07-3).
5. **A zero active-process count is not proof by itself.** Verification needs the job count, the PID list, held process handles, a closed launch gate and a stable result (§9).
6. **Antivirus interference is possible.** Suspended-process creation and process-spawn bursts can look suspicious to security software. The harness must never disable Windows protections (`PROJECT_RULES.md`, Security).

## 1. Purpose and scope

### 1.1 Purpose

Produce evidence, on the owner's actual Windows laptop, about how Job Objects behave for deliberately harmless dummy processes. That evidence lets the owner and ChatGPT decide the later Guardian supervision design from facts instead of assumptions. The harness answers the open questions in the spike document and the red-team questions in `SECURITY_REVIEW.md`.

### 1.2 In scope

- A small, isolated, stdlib-only Python harness (`ctypes` for Win32 calls) that creates dummy processes and Job Objects, then observes and records what Windows does.
- Both launch methods named in the spike document: create-suspended / assign / resume, and `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
- Inheritance, group termination, kill-on-close, assignment-failure handling, breakaway prevention, termination verification and cleanup.
- A traceable mapping from every row of the spike document's Windows test table to a test ID (§1.4).

### 1.3 Out of scope

- Any production Guardian, Executor or Core code. The harness imports nothing from `guardian/`, and nothing imports the harness.
- Choosing shutdown timeouts, escalation, retries, persistence, authentication or recovery behaviour.
- Terminating or touching any process the harness did not create itself.
- Proving that a real unkillable or protected process is handled. Harmless dummies cannot safely produce that condition (§14, U8).
- Any claim that Job Objects are a complete security boundary. The spike document already says they are not.

### 1.4 Traceability to the spike document's test table

| Spike-document row | Harness test |
| --- | --- |
| Direct child inheritance | T03-1 |
| Grandchild inheritance | T03-2 |
| Ambient parent job | T00-4 |
| Assignment versus job termination | T04-6 |
| Cleanup identity refusal | T05-8 |
| Runner killed during cleanup | T07-5 |
| Parent exits first | T03-3 |
| Explicit breakaway attempt | T06-2, with detector-validity control T06-3 |
| Silent breakaway absent | T06-1, control T06-4 |
| Group termination | T04-1 |
| Kill-on-last-handle-close | T04-2, T04-4 |
| Accounting reconciliation | T04-3 |
| Assignment failure | T05-1 to T05-5 |
| Launch-gate race | T07-2 |
| Creator interruption | T05-6 (between create and assign), T07-3 (inside `CreateProcessW`) |
| External launch path | T06-5 (optional) |
| Handle inheritance | T04-2, T04-4, T04-5 (optional) |

## 2. Proposed directory and file structure

Everything the future harness adds would live in one folder that is neither production code (`guardian/`) nor auto-discovered test code (`tests/`, which `python -m unittest discover -s tests` runs on every machine). This plan, by itself, adds only this document.

```text
spikes/windows_job_object/
├── README.md                      # how to run, safety warnings, manual recovery steps
├── run_harness.py                 # CLI: --list, --stage N, --test ID; cleanup is dry-run by default and per-candidate confirmation only
├── cleanup_orphans.py             # journal-driven, identity-verified cleanup (dry run by default)
├── harness/
│   ├── __init__.py
│   ├── winapi.py                  # ctypes declarations only: structs, constants, prototypes
│   ├── handles.py                 # OwnedHandle: single-owner wrapper, safe double-close
│   ├── job.py                     # Job: create, configure, query, terminate, close
│   ├── launcher.py                # launch method A, launch method B, failure containment
│   ├── observers.py               # authoritative and corroborating observers (§9)
│   ├── env_report.py              # Windows build, Python, elevation, existing-job status
│   ├── journal.py                 # pure logic: run id, journal entries, identity records
│   ├── gate.py                    # pure logic: LaunchGate (harness-internal only)
│   └── results.py                 # pure logic: result model, JSON and Markdown report
├── workers/
│   └── dummy_worker.py            # stdlib only; the only program the harness launches
├── stages/
│   └── stage0_environment.py … stage7_races.py   # one module per stage; functions are tests
└── selftests/                     # pure-logic tests; runnable on any OS, including Linux
    ├── test_gate.py
    ├── test_journal_identity.py
    └── test_results.py
```

Run-time output goes **outside** the repository: `%LOCALAPPDATA%\JarvisJobHarness\<run-id>\` holding `journal.jsonl`, `markers\`, `report.json` and `report.md` **[A]**. This avoids `.gitignore` changes and accidental commits of machine-specific data. Whether results should ever be committed is an owner decision (§15, O2).

The pure-logic modules (`journal`, `gate`, `results`) and `selftests/` have no Windows dependency, so the part of the harness that decides pass/fail can be unit-tested on any operating system. Only `winapi`, `handles`, `job`, `launcher`, `observers` and `env_report` need Windows.

## 3. Minimal test-harness architecture

### 3.1 Processes

| Process | Role | Notes |
| --- | --- | --- |
| Controller | The harness itself: creates jobs, launches workers, observes, decides results | Trusted. Owns the authoritative job handle. Runs as a normal user, never elevated **[A]**. |
| Dummy worker | Benign process under test | Stdlib only, bounded lifetime, no network, writes only its own marker files. |
| Canary | A dummy that is deliberately **outside** every job | Must survive every termination test, proving termination is scoped **[A]**. |
| Launcher subprocess | Used only by T05-6 and T07-3 | A separate process the driver may kill mid-launch to simulate creator death. |

### 3.2 Layers

1. **Pure logic** (`journal`, `gate`, `results`): no OS calls; unit-tested anywhere.
2. **Windows layer** (`winapi`, `handles`, `job`, `launcher`, `observers`): thin `ctypes` wrappers; each function checks its result and raises with the Windows error code.
3. **Stages**: test functions that compose the layers and return a result with raw observations.
4. **Worker**: the dummy program, kept trivially small so that anything surprising is the operating system's behaviour, not the worker's.

### 3.3 Handle ownership

Handle mistakes are the most likely source of silent errors, so each handle has exactly one owner.

| Handle | Owner | Closed by | Must never |
| --- | --- | --- | --- |
| Job handle | Controller only for ordinary tests | `Job.close()` or the stage's `finally` | Never inherit into a dummy worker. T04-5 is the explicit negative control; T07-3 may transfer one specifically duplicated handle only to its launcher subprocess through an explicit handle list, with separately documented ownership/lifetime |
| Process handle from `CreateProcessW` | Launcher, then the controller's tracked-worker record | After the worker is verified stopped, in `finally` | Be closed before verification finishes (it prevents PID reuse confusion) |
| Primary-thread handle | Launcher | Immediately after resume, or inside failure containment | Outlive the launch call |
| Handles opened for descendants | `observers` | At the end of the test | Request more than `SYNCHRONIZE` and `PROCESS_QUERY_LIMITED_INFORMATION` (the cleanup tool is the only exception) |
| Attribute list and job-handle array (method B) | Launcher | `DeleteProcThreadAttributeList` in `finally` | Be garbage-collected before `CreateProcessW` returns |

`OwnedHandle` sets its value to `None` on close, so a second `close()` is a no-op. Closing a stale handle value twice can close an unrelated handle that Windows has reused for something else **[A]**.

### 3.4 Design rules

1. Declare `argtypes` and `restype` for every `ctypes` function. The default return type truncates 64-bit handles to 32 bits, which silently corrupts them **[A]**.
2. Load `kernel32` with `use_last_error=True` and call `ctypes.get_last_error()` immediately after a failing call **[A]**.
3. Launch with `bInheritHandles = FALSE` by default. The only exceptions are the explicitly scoped handle-transfer tests T04-5, T07-3 and T07-5. Each must use `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `bInheritHandles = TRUE`, and only the exact inheritable handles required for that test **[D]**. No ambient handle inheritance is permitted; the Job Object handle must never be included in T07-5's list.
4. Never use a shell or `cmd.exe`. Pass an explicit application path, and pass the command line in a **mutable** buffer because `CreateProcessW` may modify it **[D][V]**.
5. Never resume a child until its job membership is confirmed (§4.4).
6. Never terminate by process name. Terminate only handles the harness created or identities it journaled (§10).
7. Every wait has a deadline and every test has a deadline. The raw observations are stored first; the PASS/FAIL result is computed from them afterwards.
8. All time limits are harness-internal and exist only to stop a hung test.

### 3.5 Result model

Each test returns one of: `PASS`, `FAIL`, `INCONCLUSIVE` (the environment or an assumption blocked the check), `SKIPPED` (precondition absent, such as Windows older than 10 for method B) or `ERROR` (a bug in the harness). Each result carries the test ID, an evidence class (`documented-expectation` or `record-only`), raw observations, timings, and the environment record from T00-1. `ERROR` and `INCONCLUSIVE` are never counted as passes.

## 4. Launching harmless dummy parent and child processes

### 4.1 The dummy worker

`workers/dummy_worker.py` is a few dozen lines of standard-library Python. Command line contract **[A]**:

```text
<python.exe> dummy_worker.py --run-id <hex> --role <role> --ttl <seconds> --marker-dir <dir>
                             [--depth N] [--fanout K] [--max-descendants M]
```

| Role | Behaviour |
| --- | --- |
| `sleeper` | Blocks until its time-to-live expires. Used as a hung worker too: it ignores everything except termination. |
| `spawner` | Starts `--fanout` children (each a `spawner` with `depth - 1`, or `sleeper` at depth 0) using ordinary process creation. |
| `parent-exits` | Starts one `sleeper` child, waits for that child's start marker, then exits immediately. |
| `breakaway-attempt` | Tries to start one `sleeper` with `CREATE_BREAKAWAY_FROM_JOB`; records the outcome. |
| `storm` | Starts up to `--max-descendants` `sleeper` children as fast as possible, bounded. |

Common behaviour, with no exceptions:

- **First action:** atomically write a start marker (write to a temporary file, then `os.replace`) containing PID, parent PID, process creation time, and whether `IsProcessInJob(self, NULL)` returned true.
- **Hard time-to-live:** exit with a distinctive code when the deadline passes, using a monotonic clock. This is the backstop for every other safeguard.
- **Bounded:** refuse to exceed `--max-descendants` and `--depth` limits; no unbounded loops.
- **Harmless:** no network, no registry, no shell, no writes outside its own marker directory.
- **Identifiable:** the run ID is on its command line, so a human can recognise a leftover in Task Manager.

Dummy→controller signalling uses atomic marker files plus bounded polling **[A]**. The spike document suggests named events where practical. Events are better for "release now" signals, but no test here needs the controller to signal a worker, so marker files avoid an extra moving part (§14, D7).

### 4.2 Which interpreter launches the dummies

I believe the Windows venv `python.exe` may be a redirector that starts the base interpreter as a child process, and that it may create or use a Job Object itself **[V]**. If that is true, a worker launched through it has an extra process layer, and the controller itself might already be inside a job when started from a venv.

Plan **[A]**:

- Record `sys.executable`, `sys.base_prefix`, whether the controller is already in a job, and the controller's observable ambient-job context (T00-1 and T00-4).
- By default launch dummies with the base interpreter, located through `sys.base_exec_prefix`. The dummy needs only the standard library, so the venv is unnecessary.
- Compare both interpreters in T07-4 so the owner learns whether launching through the venv changes membership, tree shape or termination.

### 4.3 Creation flags (assumptions)

| Flag | Use | Tag |
| --- | --- | --- |
| `CREATE_SUSPENDED` | Method A only | [D] |
| `EXTENDED_STARTUPINFO_PRESENT` | Method B only, to pass the `STARTUPINFOEX` attribute list | [D] |
| `CREATE_NO_WINDOW` | Avoid console windows and shared-console Ctrl+C reaching dummies | [A][V] |
| `CREATE_BREAKAWAY_FROM_JOB` | **Never** used by the controller; used only inside the `breakaway-attempt` worker | [D] |

### 4.4 Launch method A: create suspended, assign, then resume

```python
# ILLUSTRATIVE — NOT RUN, NOT TESTED. Shows the intended ordering and failure path.
def launch_suspended_then_assign(job, argv, journal):
    proc = create_process(argv, suspended=True, inherit_handles=False)   # hProcess, hThread, pid
    journal.record_created(proc.pid, creation_time(proc.h_process), image_path(proc.h_process))
    try:
        job.assign(proc.h_process)                      # AssignProcessToJobObject
        if not job.contains(proc.h_process):            # IsProcessInJob(process, job)
            raise ContainmentError("assigned but membership not confirmed")
    except BaseException as exc:
        outcome = contain_failure(proc)                 # §7.2: never resume; terminate; reap; close
        journal.record_failure(proc.pid, outcome, exc)
        raise
    resume(proc.h_thread)                               # reached only when containment is confirmed
    proc.h_thread.close()
    return proc                                         # h_process stays owned until verified stopped
```

Points the real implementation must handle:

- The journal entry is written **before** assignment so that a controller death in the gap leaves a recoverable record (§7.4).
- The child must stay suspended until membership is confirmed **[D]** (the spike document states this sequence; this plan tests it).
- The worker's first-instruction self-report of "in a job" is a corroborating check, but is only meaningful when the controller itself is not already in a job (T00-1 records this).

### 4.5 Launch method B: `PROC_THREAD_ATTRIBUTE_JOB_LIST`

Microsoft documents this attribute as "a pointer to a list of job handles to be assigned to the child process, in the order specified", supported on Windows 10 and later **[D]**. The Learn page describes the ordered list and supported OS versions, but does not state a minimum access mask for the job handles or fully specify multi-job failure/rollback behaviour **[V]**. Do not infer the JOB_OBJECT_ASSIGN_PROCESS requirement for AssignProcessToJobObject applies to JOB_LIST. Microsoft documents that CreateJobObjectW(NULL, NULL) returns JOB_OBJECT_ALL_ACCESS; that is sufficient with respect to the documented job access-right set, but does not guarantee process creation will succeed for other reasons. The minimum access mask for JOB_LIST remains undocumented.

Intended steps (pseudocode, not code):

```text
1. size = InitializeProcThreadAttributeList(NULL, 1, 0)      # first call reports the buffer size
2. buffer = allocate(size); InitializeProcThreadAttributeList(buffer, 1, 0)
3. jobs = array of ONE job handle (keep this array alive until CreateProcessW returns)
4. UpdateProcThreadAttribute(buffer, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs, sizeof(jobs))
5. STARTUPINFOEXW.lpAttributeList = buffer
6. CreateProcessW(..., EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, ..., bInheritHandles=FALSE)
7. finally: DeleteProcThreadAttributeList(buffer)
```

- Header cross-check: ProcThreadAttributeJobList is enum value 13; ProcThreadAttributeValue(Number, Thread, Input, Additive) combines the low 16-bit number with PROC_THREAD_ATTRIBUTE_INPUT (0x00020000), while thread/additive are false. Therefore PROC_THREAD_ATTRIBUTE_JOB_LIST = 13 | 0x00020000 = 0x0002000D. The header expression, rather than a remembered literal, is the source of the value. T00-3 must still compare the exact installed SDK headers on the owner's machine.
- Use exactly one job in the first harness. Multiple-job ordering, partial assignment, and rollback are not sufficiently specified here; do not infer atomicity.
- Method B is skipped on Windows older than 10 **[D]**.

### 4.6 The journal

The journal is **untrusted recovery input**, not an authority to terminate a process. A journal row can nominate a candidate for inspection, but it cannot by itself prove parentage, process identity, or membership in this run. Validate the entire file against a strict versioned schema before considering any row: reject unknown schema versions, wrong field types, negative or out-of-range timestamps, malformed run IDs, duplicate or conflicting identities, impossible timestamp ordering, truncated final records, and inconsistent parent references. Never repair malformed records by guessing. A valid row is still only a claim that must be checked against live kernel observations through a single retained process handle (§10.3).

Retain each directly created parent process handle for as long as any child relationship or cleanup decision depends on it. Derive parent creation time from that handle and record its signalled/exit observation while the handle is still held. A PID plus an exit-marker timestamp is not an adequate substitute. If the parent handle was not retained, parent identity/lifetime is ambiguous, or the handle cannot be queried, do not classify a candidate as a confirmed descendant; return INCONCLUSIVE.

On creation the launcher appends one JSON line: run ID, PID, parent PID, parent creation time when known, process creation time (the exact Windows FILETIME integer), image path, role, method and a wall-clock timestamp. The creation time makes the identity unique even if Windows reuses the PID **[A]**. When the controller still holds the parent process handle, it records the parent's exit time after that handle signals; a durable exit marker may corroborate it but is not trusted alone. If a parent exit time or parent identity cannot be established, the dead-parent sweep must leave related candidates unclassified and return INCONCLUSIVE. The journal exists so that cleanup after a crash can prove a process is the harness's own before touching it (§10).

## 5. Testing Job Object assignment and child inheritance

All ordinary tests use a job configured with kill-on-close **on**, both breakaway flags **off**, and an active-process limit high enough not to interfere with the declared worker count **[A]**. The deliberately tight active-process limit is enabled only inside T05-4. Its exact behaviour when exceeded remains **[V]**, so workers also enforce their own descendant/depth caps.

| ID | What it checks | Procedure | Evidence |
| --- | --- | --- | --- |
| T02-1 | Job configuration round trip | Create the job, set limits, query them back. Assert kill-on-close is set and both breakaway flags are clear. | documented-expectation |
| T02-2 | Method A, one worker | Launch a `sleeper` by §4.4. Observe membership by every observer in §9. | documented-expectation |
| T02-3 | Method B, one worker | Same through §4.5. Worker's first-instruction self-report should be "in a job". | documented-expectation [D][V] |
| T02-4 | Method parity | A and B give the same observed membership and accounting. | record-only |
| T03-1 | Direct child | `spawner` depth 1, fanout 1. Both processes are members. | documented-expectation |
| T03-2 | Grandchild | `spawner` depth 2. All three are members. | documented-expectation |
| T03-3 | Parent exits first | `parent-exits`. After the parent's handle signals, the child is still a member and still counted. | documented-expectation |
| T03-4 | Several siblings | `spawner` fanout 4. All are members; peak count stays within the cap. | documented-expectation |

Inheritance is documented as the default for ordinary `CreateProcess` children **[D]**. The worker spawns children with `subprocess.Popen` (ordinary `CreateProcess`), because that is the path the Guardian design depends on. Python's `subprocess` module is deliberately used inside the dummy but **not** by the controller launcher, because I could not confirm that it can pass the job-list attribute **[V]**.

## 6. Testing termination of assigned processes

The termination exit code is chosen so that "killed by the harness" is distinguishable from a natural exit. I believe `TerminateJobObject` applies the supplied exit code to every process it ends, but I did not re-read that page **[D][V]**; T04-1 confirms it.

| ID | What it checks | Procedure | Evidence |
| --- | --- | --- | --- |
| T04-1 | Group termination | Start a tree of about six processes plus a canary outside the job. Call `TerminateJobObject` with the distinctive code. Verify by §9. | documented-expectation |
| T04-2 | Kill-on-close | Before closing, open an observer handle for every PID in the job list. Close the controller's only job handle. Verify by process handles (the job can no longer be queried). | documented-expectation |
| T04-3 | Accounting convergence | Sample the active count and PID list every ~50 ms while workers start and exit. Record the time series; the final state must match the known tree. | documented-expectation; transient mismatches recorded only |
| T04-4 | Kill-on-close with a deep tree | T04-2 with depth-3 descendants. Passing is indirect evidence that no handle leaked into a worker. | documented-expectation |
| T04-5 | Negative control, **optional** | Deliberately pass an inheritable job handle to one child by explicit handle list, then close the controller's handle. Expect workers to survive until their time-to-live. This demonstrates the leak hazard. | record-only [V] |
| T04-6 (new) | Assignment racing job termination | Race `AssignProcessToJobObject` against `TerminateJobObject` with only a suspended dummy; capture API result and handle state. Never resume unless membership is confirmed; account for and reap every child. | Record-only; INCONCLUSIVE if ordering/identity is ambiguous; any resumed uncontained child or unaccounted survivor is FAIL |

Notes:

- Every termination test also asserts that the **canary survives**, proving termination is scoped to the job.
- The hung-worker case (`sleeper` that ignores everything) is covered by T04-1, because job termination cannot be handled or postponed by the process **[D]**.
- The exit code produced by kill-on-close is recorded but not asserted; I do not know whether it matches the `TerminateJobObject` code **[V]**.

**T04-6 — assignment versus job termination (new; owner approval required).** Use a single suspended dummy and a job whose handle is held by the test controller. Coordinate two controller threads so one attempts `AssignProcessToJobObject` while the other calls `TerminateJobObject`. Capture both API return values and `GetLastError` immediately, retain the original process handle, and query membership only while the relevant handles remain valid. The child is never resumed unless assignment succeeded and membership is independently confirmed. If the job is already terminating, assignment may fail; do not assume which operation wins without observing it. Reap the child through the original process handle if it remains alive, otherwise record the signalled state. Any ambiguous ordering, inaccessible identity, or incomplete wait is INCONCLUSIVE. This test characterizes an API race; it does not define Guardian shutdown policy.

## 7. Testing assignment failure safely

The goal is to prove that **a child whose assignment fails is never resumed, is cleaned up, and leaves no handle or process behind.** Every injection below is deterministic and uses only harness-made dummies.

### 7.1 Controlled failure injections

| ID | Injection | Why it is safe | Documented expectation | Tag |
| --- | --- | --- | --- | --- |
| T05-1 | Pass a closed (or invalid) job handle to the assignment step. | Nothing is assigned; the child is still suspended. | The call fails. The exact error code is not stated on the page I read. | [V] |
| T05-2 | Duplicate the job handle with only query access, then try to assign. | Same. | The job handle "must have the JOB_OBJECT_ASSIGN_PROCESS access right", so assignment is denied; `ERROR_ACCESS_DENIED` is the likely code. | [D][V] |
| T05-3 | Incompatible job: put dummy P in job J1, put a different dummy Q in job J2, then try to assign P to J2. | P stays contained in J1. | If a process is already in a job, the target "must be empty or it must be in the hierarchy of nested jobs to which the process already belongs". J2 is non-empty and unrelated, so it should fail. | [D][V] |
| T05-4 | Active-process limit: set the limit to 1, contain one worker, then try to assign a second suspended child. | The system, not the harness, is documented to remove the second child. | "AssignProcessToJobObject fails, and the specified process is terminated." | [D][V] |
| T05-5 | Method B with a reduced-access job handle (exploratory only; no assumed minimum access mask). | Record whether attribute-list construction and process creation succeed; if a child exists, identify and clean up only through verified handles. | **Record-only; never a PASS/FAIL gate for the JOB_LIST access contract.** No minimum mask is documented. Any ambiguous child-discovery, creation, or membership result is INCONCLUSIVE. | [V] |

T05-3 must make J2 non-empty. An **empty** J2 may be accepted as a nested job rather than rejected **[D]** ("must be empty or ... in the hierarchy"), which would test nesting, not failure. T05-7 covers that case separately.

### 7.2 The failure contract

When assignment fails, the launcher must, in this order:

1. **Never call ResumeThread on this failure path.** The launcher's control flow must make ResumeThread reachable only after assignment and membership verification have succeeded. The process/thread handles and an explicit journal state (created_suspended, assignment_failed, termination_requested, reaped) record the path taken.
2. Do **not** call SuspendThread as a diagnostic. SuspendThread changes the suspend count itself, so using it to inspect state can leave a live thread suspended an extra time. A worker start marker is corroborating evidence only; its absence does not prove that the thread never ran. If the launcher's control-flow/journal evidence is incomplete (for example, a crash at an ambiguous point), classify the claim never resumed as INCONCLUSIVE, not PASS.
3. Terminate that single child through the original process handle returned by CreateProcessW, unless that handle is already signalled. Do not close and reopen by PID.
4. Wait for that same handle to signal, with a deadline; read the exit code only after checking the wait result.
5. Close the thread and process handles exactly once, after required observations.
6. Journal the failure and outcome, then raise a structured error to the stage.
7. If any step fails (termination denied, wait times out, or identity cannot be established), mark the entry uncontained_orphan or identity_unverified, report it loudly, and do not claim success. The cleanup tool may act only under §10.3's same-handle identity and confirmation rules.

### 7.3 The system may already have killed the child

For the active-process-limit and exhausted-time-limit cases the documentation says the system terminates the process when assignment fails **[D]**. The spike document's rule ("the child must remain suspended and be explicitly terminated") does not mention this (§14, D3). The harness must therefore treat "already terminated" as a valid, expected terminal state and record which side ended the process.

### 7.4 Creator death between creation and assignment

T05-6 is deterministic. A launcher subprocess supports a test hook, `--pause-after-create`: it creates the suspended worker, writes the journal entry, signals "created", then waits before assigning. The driver kills the launcher at that moment. Then:

- The worker is expected to exist, remain suspended, and be **not in any job** (`IsProcessInJob(process, NULL)` is false); these are observations to verify, not assumptions to use if the launcher was interrupted.
- The journal contains it, so `cleanup_orphans.py` in dry-run mode lists the candidate and its complete identity (§10.3).
- Cleanup must display the exact candidate identity and require explicit per-candidate confirmation; a blanket `--yes` flag is not sufficient (§10.3). It terminates only through the same held process handle used for identity verification.

This tests the harness's own recovery path **by construction**; it is not a claim about Windows. A suspended orphan never starts its time-to-live clock, so the journal and cleanup tool are the only way to reclaim it.

### 7.5 Optional: nesting characterisation (T05-7)

Assign suspended P to J1, then to an **empty** J2. Expect success with J2 becoming a nested job under J1, and `TerminateJobObject(J1)` ending P **[D][V]** (nested jobs exist since Windows 8). Record-only; it informs the design question about a watchdog's second job handle, which this plan does not decide.

### 7.6 New identity-refusal test (T05-8)

T05-8 feeds the cleanup verifier deliberately stale or conflicting journal candidates: (a) same PID but changed creation FILETIME (PID reuse simulation), (b) matching creation time but different image path, (c) parent PID reused with a different parent creation time, (d) missing/invalid parent exit evidence, (e) ambiguous DOS/NT path representation, and (f) duplicate/conflicting journal rows. Expected outcome: refuse before `TerminateProcess`; canary and unrelated processes remain untouched. Assert that the exact single handle used for identity validation is also used for any permitted termination. This is a negative-control safety test; it does not prove the cleanup tool can discover every orphan.

## 8. Testing that breakaway is prevented

### 8.1 Configuration check (T06-1)

Query the limits of the production-style job and assert that neither `JOB_OBJECT_LIMIT_BREAKAWAY_OK` (`0x800`) nor `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` (`0x1000`) is set, and that kill-on-close (`0x2000`) is set. The flag meanings and values are documented by Microsoft Learn and cross-checked against SDK-header definitions; T00-3 must still compare the installed local SDK header before implementation **[D][V]**. The function that builds the flag word is pure Python, so a Linux self-test can prove it never sets a breakaway bit unless called with `control=True`, which only controls T06-3 and T06-4 use.

### 8.2 Behavioural check (T06-2)

The `breakaway-attempt` worker runs inside the job and tries to start a harmless `sleeper` with `CREATE_BREAKAWAY_FROM_JOB`:

```python
# ILLUSTRATIVE — NOT RUN, NOT TESTED. Runs inside the worker, role "breakaway-attempt".
CREATE_BREAKAWAY_FROM_JOB = 0x01000000        # checked against Microsoft Learn / WinBase.h; recheck local SDK in T00-3
ok = CreateProcessW(app, cmd_buffer, None, None, False,
                    CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW,
                    None, None, byref(startup), byref(info))
record_marker({"created": bool(ok), "last_error": get_last_error(),
               "pid": info.dwProcessId if ok else None})
```

Pass rule (outcome-based, because the Learn page does not state that creation fails **[V]**, §14 D1):

- **PASS** if a process was created and its identity is independently established and `IsProcessInJob(it, job)` is true; or the worker's single permitted creation attempt is known to have completed with a failed `CreateProcessW` result, the worker then exits normally with its expected completion code, and no child handle/identity was transferred. The latter is a bounded test of this controlled worker path, not proof about arbitrary descendant discovery.
- **INCONCLUSIVE** if the worker is interrupted before its creation attempt is known to have completed, the completion result is missing/ambiguous, the child identity cannot be established, or the process/job accounting needed for the check is unavailable. A process snapshot alone cannot establish that no child was created.
- **FAIL** if a confirmed process exists and is **not** in the job. Terminate it through the separately approved identity-verified cleanup path and report it prominently.

The worker's own report is not sufficient by itself. For a reported child, the controller must establish identity through a retained handle and query membership; the job PID list is corroborating accounting. For a reported failed creation, require the controlled worker's completed one-attempt protocol and normal signalled exit; a missing marker or empty snapshot is never enough. The sweep is a discovery aid only (§13.2).

### 8.3 Detector-validity control (T06-3)

A test that cannot fail proves nothing. Use a **separate control job** with `JOB_OBJECT_LIMIT_BREAKAWAY_OK` set and run the same worker. Expect that some process in the flagged launch chain ends up **outside** the job **[D][V]**. If the control shows no escape, the result is `INCONCLUSIVE` and any T06-2 PASS is downgraded as untrustworthy.

The Learn page's wording about which process the flag applies to is ambiguous ("the parent process was created with the CREATE_BREAKAWAY_FROM_JOB flag"), so this test records exactly which processes escape and asserts nothing about which beforehand (§14, D2). Any escapee is terminated by journal-verified cleanup, with the worker time-to-live as backstop.

### 8.4 Silent breakaway control (T06-4)

Same idea with a control job that sets `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`. An ordinary child should then be outside the job **[D]**. It validates the detector for the second flag. Control jobs are test-only and are never reused for containment tests.

### 8.5 Optional: external launch path (T06-5)

The documentation says processes created through `Win32_Process.Create` are **not** associated with the job **[D]**. Optional characterisation: a worker inside the job asks WMI (through a short PowerShell command) to start a harmless `sleeper`. Expect that process outside the job. The purpose is to confirm that the harness **reports it as uncontained**, not to contain it. It uses a known escape route, so it needs the owner's approval (§15, O4).

Services, scheduled tasks and COM brokers are **not** tested; they are not feasible to exercise harmlessly in a first harness and remain open red-team questions in the spike document.

## 9. Verifying termination with authoritative Windows information

### 9.1 Observers

| Observer | Windows facility | Proves | Does not prove | Authority |
| --- | --- | --- | --- | --- |
| Job active count | `QueryInformationJobObject`, `JobObjectBasicAccountingInformation` (`ActiveProcesses`) | How many processes are currently associated with the job **[D]** | Anything about processes outside the job | Primary |
| Job process-ID list | `QueryInformationJobObject`, `JobObjectBasicProcessIdList` | Which PIDs are members now **[D]** | Same | Primary |
| Held process handle | `WaitForSingleObject(handle, 0)` is signalled, plus `GetExitCodeProcess` | That specific process object has terminated, and its exit code | Other processes | Primary |
| Membership | `IsProcessInJob(process, job)` | That a process is or is not in that job | Termination | Primary for escape detection |
| Child-of-dead-parent sweep | Toolhelp snapshot parent PID, plus creation and exit times | Independent discovery of children that never appeared in the job | Identity by name alone | Corroborating |
| Worker markers | Files written by the worker | What an **untrusted** worker reports | Anything on its own | Corroborating |
| Completion-port messages | Optional | Lifecycle events | **Not guaranteed to be delivered [D]**, so absence proves nothing | Informational |

Cautions:

- The buffer for the PID list must be large enough; a too-small buffer returns `ERROR_MORE_DATA`, so retry with a larger one **[A][V]**.
- For every process created directly by the harness, retain the original hProcess from CreateProcessW through identity checks and termination verification. Derive PID, creation time and image path from that same handle.
- For a descendant first discovered by PID, call OpenProcess once with the rights needed for observation and (only if cleanup may be authorised) termination. Validate creation time and image path through that exact handle, retain it, and call TerminateProcess through that same still-open handle. Never validate a PID, close the handle, then reopen or terminate by PID. This closes the PID-reuse/TOCTOU gap.
- If the handle cannot be opened with the required rights, identity queries fail, creation time/image path are unavailable or disagree, or the candidate changes/disappears during validation, refuse termination and report identity_unverified / INCONCLUSIVE. Never fall back to process-name matching or a second PID lookup.
- An exit code of 259 (STILL_ACTIVE) is ambiguous with a real exit code 259, so always pair GetExitCodeProcess with the wait result.
- After kill-on-close, the job can no longer be queried because the controller closed its only handle. That test must be verified by process handles and the sweep only (§14, D6).

### 9.2 When is a job "stopped"?

For a child-of-dead-parent candidate, the parent PID alone is never sufficient. Match the candidate's creation time to the recorded parent lifetime and validate the candidate's own creation time and image path through its single held process handle. If the parent's creation/exit interval cannot be established from the retained parent handle or a durable controller observation, the candidate is unclassified and the complete sweep cannot pass.

All of these must hold, or the result is not a PASS. A zero job count and two stable samples are insufficient if descendant accounting is incomplete:

1. The harness launch gate is closed and in-flight launches are drained. It must reject every later launch request, and every request accepted before closure must have a final recorded outcome. A closed gate alone does not prove a running worker cannot create descendants.
2. Active count is 0 and the PID list is empty (when the job is queryable).
3. Every tracked and opened process handle is signalled.
4. Every directly created process is accounted for by a retained process handle and validated identity record. Descendants discovered after creation must also be resolved to one retained handle and validated identity. The Toolhelp/process snapshot and dead-parent sweep are **discovery aids only**, not an exhaustive process-creation audit: snapshots are point-in-time and can miss a process created immediately after enumeration, a descendant of a still-live parent, or a process whose ancestry cannot be established. They may not convert absence from one snapshot into proof that no descendant exists. If the harness lacks complete creation/launch evidence for any process tree under test, if a live parent's descendants are not fully accounted for, if a candidate cannot be correlated to a retained parent handle and lifetime, or if enumeration is partial/ambiguous, the result is INCONCLUSIVE. Any confirmed surviving process is FAIL.
5. The same predicate holds on **two consecutive samples** separated by a settle interval. This is a stability check only; it does not prove that no future process can appear. The report must state the observation window and source of launch-completeness evidence.

A sweep is complete only for identities the harness can positively account for; it is not proof that a point-in-time OS snapshot enumerated every process that could have been created. For each discovered candidate, correlate the parent PID with a retained parent handle and observed lifetime; candidate creation time must fall after parent creation and no later than observed parent exit. Open each candidate once, verify creation time and image path through that same handle, retain it, and classify it as alive or signalled. Do not classify a child of a still-live parent as an orphan merely because a snapshot shows a parent PID. If parentage or identity cannot be established, it is unclassified. An inaccessible candidate, failed snapshot, malformed journal, partial enumeration, or missing parent-handle evidence makes the sweep incomplete and overall result INCONCLUSIVE. Do not infer absence from a missing marker or a single PID-list sample. Repeat the sweep as part of both stable samples, but repeated snapshots do not cure the completeness limitation.

A stable zero in a finite window still cannot prove that nothing will ever appear later. The report states the window used.

For a PASS, the verifier also needs an explicit `creation_coverage_complete` fact computed from **controller-owned state**, not copied from the untrusted journal or worker markers. It may be true only when every process-creation route used by that test is controlled, the launch gate is closed, all accepted launch requests have final outcomes, every expected child identity is recorded in the controller's own registry and backed by a retained handle, and no still-live worker can create an unaccounted descendant. A process snapshot, journal field, or worker-supplied Boolean cannot set this flag. If the stage cannot establish these conditions, the verifier returns INCONCLUSIVE even if the job count is zero and two snapshots are stable. Race tests that intentionally make creation/discovery ambiguous (including T07-1) are record-only and do not use this predicate to claim containment.

```python
# ILLUSTRATIVE — NOT RUN, NOT TESTED. The sweep is part of the predicate, not a later advisory check.
def verify_stopped(job, tracked, journal, launch_gate, deadline_s, settle_s):
    end = time.monotonic() + deadline_s
    stable = 0
    last = None
    while True:
        gate_drained = launch_gate.is_closed_and_drained()
        coverage_complete = stage.compute_creation_coverage_from_controller_state(launch_gate, tracked)
        job_queryable = job.queryable
        acct = job.active_count() if job_queryable else None
        pids = job.member_pids() if job_queryable else None
        alive = [p for p in tracked if not p.is_signalled()]
        sweep = journal_and_dead_parent_sweep(journal, tracked)
        # sweep.complete is false if enumeration or any candidate identity check is incomplete.
        clean = (gate_drained and coverage_complete and job_queryable
                 and acct == 0 and pids == [] and not alive and sweep.complete
                 and not sweep.alive_handles and not sweep.unclassified)
        sample = (gate_drained, coverage_complete, job_queryable, acct,
                  tuple(pids) if pids is not None else None,
                  tuple(p.identity for p in alive), tuple(sweep.candidate_identities),
                  sweep.complete, tuple(sweep.alive_handles), tuple(sweep.unclassified))
        stable = stable + 1 if clean and sample == last else (1 if clean else 0)
        last = sample
        if stable >= 2:
            return Evidence(converged=True, active=acct, pids=pids,
                            alive=alive, sweep=sweep, job_queryable=True,
                            coverage_complete=True, complete=True)
        if time.monotonic() >= end:
            confirmed_alive = bool(alive or (pids is not None and pids)
                                   or (acct is not None and acct != 0) or sweep.alive_handles)
            status = "FAIL" if confirmed_alive else "INCONCLUSIVE"
            return Evidence(converged=False, status=status, active=acct, pids=pids,
                            alive=alive, sweep=sweep, job_queryable=job_queryable,
                            coverage_complete=coverage_complete)
        time.sleep(settle_s)
```

The measured time to converge is **recorded, not judged**. It must not be turned into a timeout recommendation.

## 10. Cleanup and timeout safeguards

### 10.1 Layers of defence

| # | Safeguard | Covers | Does not cover |
| --- | --- | --- | --- |
| 1 | Worker hard time-to-live | Any worker that ever ran, even if the controller dies | A suspended orphan that never ran |
| 2 | Kill-on-close **on by default** for every job | Controller death: contained workers die when the last handle closes **[D]** | Tests that deliberately turn it off (controls, T04-5) |
| 3 | Per-test `finally` | Terminate the job, verify, close handles | Controller death |
| 4 | Per-test and per-run deadlines; abort the stage on the first `ERROR` | Hung tests | |
| 5 | `atexit`, `SIGINT` and `SIGBREAK` handlers that run layer 3 for every open job | Orderly interruption | Hard kill, power loss |
| 6 | Journal plus `cleanup_orphans.py` | Suspended or uncontained orphans | Anything not journaled |
| 7 | Caps: at most 12 concurrent dummies per test and about 60 per run (T07-3 excepted), plus the job active-process limit as backstop | Runaway spawning | |
| 8 | Preconditions: refuse to run on non-Windows or when elevated; print what will be created. Destructive cleanup remains dry-run unless each candidate is individually confirmed as specified in §10.3 | Accidents | |
| 9 | Manual recovery instructions in the README (§10.4) | Everything else | |

### 10.2 Placeholder values

| Value | Placeholder | Note |
| --- | --- | --- |
| Worker time-to-live | 45 s | Long enough for any test; short enough that leftovers vanish quickly |
| Per-test deadline | 30 s | Stops a hung test |
| Reap deadline after termination | 5 s | Time to see handles signal |
| Poll / settle interval | 50 ms / 1 s | |

These are **[A]**: values chosen only to bound a hung harness. They are not the owner's graceful-shutdown timeout or escalation policy, and none of the results may be used to select one.

### 10.3 The cleanup tool

`cleanup_orphans.py --run-id <id>` is dry-run by default. It must not offer a blanket --yes bypass. Its dry run displays, for every proposed candidate, the run ID, PID, exact creation FILETIME, full image path, journal role, parent identity, and the specific reason the candidate is believed to be an orphan. It also lists every refused/ambiguous candidate and why it was refused.

For each candidate selected for cleanup, the tool must:

1. Open the process once with the minimum rights needed for identity verification, synchronization and termination (`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE`). Microsoft documents QUERY_LIMITED_INFORMATION for GetProcessTimes / QueryFullProcessImageName, PROCESS_TERMINATE for TerminateProcess, and SYNCHRONIZE for waiting on process termination.
2. Query creation time and full image path through that same handle and compare them to the journal. Also validate the recorded parent/child relationship where applicable.
3. Keep that exact handle open and, only after a human has reviewed the displayed identity and explicitly confirms that candidate, call TerminateProcess through the same handle; wait and verify through that same handle.
4. Refuse to act if opening, identity queries, parent relation, rights, or wait/termination verification are unavailable or ambiguous. Never close and reopen by PID; never fall back to image-name matching.

Confirmation is per candidate: display the complete identity first, then require the operator to type a candidate-specific phrase containing the PID and creation FILETIME (for example TERMINATE <pid> <creation-filetime>). No global --yes, generic --force, or non-interactive destructive mode is allowed. If there is no interactive console, remain dry-run and report confirmation_unavailable. The journal is untrusted input: malformed, duplicate, stale, or conflicting entries are refused. Path comparison must use a documented normalization policy and must not guess between DOS, NT (`\\??\\`), device, case, reparse-point, or symbolic-link representations. If the live path cannot be compared unambiguously with the recorded path, refuse termination. The journal schema must be versioned with strict field types/ranges. Self-tests cover malformed/truncated JSONL, wrong types, duplicate/conflicting rows, changed creation time, changed image path, path-normalization ambiguity, PID reuse, parent mismatch, missing parent lifetime, unknown PID, incomplete enumeration, and confirmation refusal.

### 10.4 Manual recovery if the harness itself dies

Dummy workers exit by themselves at their time-to-live. For anything left over, in this order:

1. Wait about a minute.
2. Run `python cleanup_orphans.py --run-id <id>` (dry run), inspect each full candidate identity and refusal reason, then confirm each exact candidate interactively by typing its displayed PID plus creation FILETIME. There is no blanket confirmation flag. Run IDs are the folder names under `%LOCALAPPDATA%\JarvisJobHarness\`.
3. If the cleanup tool cannot establish identity unambiguously, **do not terminate anything through Task Manager or by process name/command line**. Save other work and use a normal Windows restart as the last-resort cleanup for a known suspended test orphan. Never broaden cleanup to an unverified PID.

## 11. Expected results and failure conditions

Common assertions for every test that uses a job: **A1** the canary outside the job is still alive; **A2** after the test, no journaled process is alive; **A3** raw observations were stored before the result was computed. A failed A1 or A2 fails the test.

| ID | Expected | FAIL if | INCONCLUSIVE / SKIPPED if |
| --- | --- | --- | --- |
| T00-1 | Environment record complete (Windows build, Python, bitness, venv, elevation, controller-in-job) | Not Windows, or elevated (the run aborts) | |
| T00-4 (new) | Ambient parent-job detection: compare a controller started outside a known parent job with one started inside it; record membership and observable limits | A claimed no-parent-job result contradicts a known controlled setup | INCONCLUSIVE if parent-job context/limits cannot be established; context test, not a Guardian guarantee |
| T00-2 | `ctypes` struct sizes match the documented layout (my calculation: 144 and 48 bytes on 64-bit) | A size differs (harness bug; abort the stage) | |
| T00-3 | Manual: every numeric constant the harness uses (job-list attribute, limit flags, creation flags, information classes) matches the SDK header text | Any mismatch | Header not available to check |
| T01-1 | Worker writes its start marker, then exits with its time-to-live code | No marker, or it outlives time-to-live plus grace | |
| T01-2 | Dry-run lists the expected candidate and refuses every stale/mismatched identity | Wrong candidate listed as eligible or any mismatch accepted | No interactive confirmation or destructive cleanup stage has been separately approved |
| T02-1 | Limits round-trip; kill-on-close set; both breakaway flags clear | Any flag wrong | |
| T02-2 | Worker is a member by every primary observer; active count 1 | Not a member; or worker ran before assignment | |
| T02-3 | As T02-2, with membership from creation | Not a member; or creation fails with a valid handle | `SKIPPED` below Windows 10; `INCONCLUSIVE` on `ERROR_INVALID_PARAMETER` (constant or struct suspect) |
| T02-4 | Methods agree | They disagree | |
| T03-1 | Worker and child both members; active count 2 | A process missing from the job | |
| T03-2 | All three members | Any outside the job | |
| T03-3 | After the parent exits, child is a member and counted; termination ends it | Child outside the job or untracked | |
| T03-4 | All four siblings members; peak within cap | Any outside the job | |
| T04-1 | All job members end with the harness exit code; converged; canary alive | A member survives, or the canary dies | |
| T04-2 | All workers signalled after the last handle closes; canary alive | A worker survives | |
| T04-3 | Time series converges to the known tree; stable zero at the end; accounting queries remain available until the verification sample completes | Final state differs from the known tree | Any unavailable/failed accounting or PID-list query before the required verification is INCONCLUSIVE, never treated as zero; transient count mismatches are only recorded |
| T04-4 | As T04-2 with a depth-3 tree | A descendant survives | |
| T04-5 (optional) | Workers survive until time-to-live because a child holds the job handle | Workers die immediately (the hazard is not reproduced) | Owner has not approved |
| T04-6 (new) | Every assignment/termination outcome is classified; no child is resumed without confirmed membership and every child is reaped | A child is resumed uncontained or a confirmed survivor remains | INCONCLUSIVE if API ordering or child identity cannot be established |
| T05-1 | Assignment fails; child never resumed; reaped; no leftover | Child ran, or leftover remains | |
| T05-2 | Same, with an access-denied style error | Child ran, or leftover remains | |
| T05-3 | Assignment to J2 fails; P stays in J1 and never ran | P ran, or joined J2 | |
| T05-4 | Assignment fails; the second child is ended by the system or the harness; never ran | Child ran | |
| T05-5 | Exploratory reduced-access JOB_LIST probe; no assumed minimum mask | A confirmed child is outside the requested job | INCONCLUSIVE if creation outcome or sweep cannot establish child existence/membership |
| T05-6 | Orphan exists, uncontained; cleanup lists and ends exactly it | Cleanup touches anything else | |
| T05-8 (new) | Every stale/mismatched identity candidate is refused before termination; canary and unrelated processes survive | Any mismatched candidate is terminated or any unrelated process is touched | INCONCLUSIVE if same-handle identity evidence cannot be established |
| T05-7 (optional) | Nested assignment succeeds; terminating J1 ends P | | Record-only |
| T06-1 | Breakaway bits clear; builder never sets them without `control=True` | A bit set | |
| T06-2 | Creation fails, or every created process is in the job | A created process is outside the job | |
| T06-3 | Some process in the flagged chain escapes | | `INCONCLUSIVE` if no escape is seen (detector unproven) |
| T06-4 | Ordinary child is outside the silent-breakaway control job | | `INCONCLUSIVE` if not |
| T06-5 (optional) | WMI-created process is outside the job and the harness reports it uncontained | The harness reports it as contained | Owner has not approved |
| T07-1 (record-only) | Record launch-gate/drain observations, accepted-launch outcomes, tracked handles, job count/PID list, discovered descendants and observation window | Any confirmed surviving/escaped descendant is recorded as a security-relevant anomaly and blocks a containment claim | INCONCLUSIVE if descendant accounting, snapshot completeness, live-parent tracking, or launch-in-flight status is ambiguous. A clean trial is not PASS and is not a termination-proof gate |
| T07-2 | No launch accepted after the gate closes; launches accepted before are all members | A launch is accepted after closure, or an accepted launch is untracked | |
| T07-3 (optional) | Counts of outcome classes recorded; no child outside the job | Any confirmed child outside the job is recorded as an anomaly and blocks a containment claim | Record-only; a clean run is **not** a guarantee. Use an unnamed job and transfer a specifically duplicated/inherited handle through a tightly scoped handle list; do not use a named job as the sharing shortcut. If safe unnamed-handle transfer cannot be implemented and verified, SKIP. Named jobs introduce namespace, session, collision, and stale-object ambiguity |
| T07-4 | Both interpreters recorded; differences reported | | Record-only |
| T07-5 (optional) | Recovery after runner killed during cleanup touches only this run's dummies; canary survives | Unrelated process touched or confirmed dummy survives | INCONCLUSIVE if recovery evidence is incomplete; owner approval required |
| T07-5 (new, optional) | Kill the launcher/controller subprocess during its own cleanup `finally` path; verify kill-on-close/TTL and recovery reclaim only this run's dummies, while the canary survives | Any canary/unrelated process is touched, or a confirmed dummy survives the recovery window | INCONCLUSIVE if job-handle lifetime, process identity, or complete cleanup evidence cannot be established; owner approval required |

## 12. Staged implementation and Windows verification checklist

**Owner-approval gate — this plan is not authorization to implement or run the harness.** The owner must first approve the harness folder, result-storage location, interpreter policy, and Windows version scope. The owner must then explicitly approve each implementation/run stage and its exact tests. Stage 0 is limited to environment/header inspection and local structure checks. Stage 1 introduces bounded dummy-process creation, so it requires its own explicit approval. Stage 2 onward creates jobs/processes, assigns or terminates processes, injects failures, or kills a runner; each such stage requires separate explicit approval and a reviewed recovery plan. Optional/race tests require separate approval even if an earlier stage was approved. A clean plan review or Gemini's APPROVE WITH CONDITIONS verdict is not owner authorization.

Each stage ends with a short report that states the Windows build, which tests ran, and the actual results. Nothing proceeds to the next stage past an `ERROR`.

**Before any stage (on the Windows laptop)**

- [ ] Run as a normal user, not elevated, from a plain PowerShell or `cmd` window first. IDE-embedded terminals and some task runners place processes inside their own jobs (§14, U2).
- [ ] Do not disable or exclude anything in Windows security. If it blocks the harness, record the exact message and stop (§14, U9).
- [ ] Note the process list before and after each stage (`tasklist`) to confirm nothing is left behind.

**Stage 0 — Environment and sanity (no harness job, no dummy)**

- [ ] Implement `env_report`, struct-size checks, constant printing.
- [ ] Windows: run T00-1 to T00-3; check every printed constant against the SDK header text and record the controller's ambient parent-job status. T00-4 is deferred until the basic Job Object wrapper exists.
- Done when the environment record exists and every layout check passes.

**Stage 1 — Dummy worker, journal and cleanup tool (no job)**

- [ ] Implement `dummy_worker.py`, `journal`, `cleanup_orphans.py`.
- [ ] Linux or Windows: run the pure self-tests. Windows: run T01-1 and T01-2.
- Done when dry-run discovery and identity-refusal self-tests pass. Actual process termination/reclamation is deferred to a separately owner-approved stage; Stage 1 must not terminate a process.

**Stage 2 — Job wrapper and the two launch methods**

- [ ] Implement `handles`, `job`, `launcher`, `observers`.
- [ ] Windows: T02-1 to T02-4, then T00-4 using a controlled wrapper job to compare ambient parent-job contexts.
- Done when one worker is verifiably contained by each method, with a clean exit.

**Stage 3 — Inheritance**

- [ ] Windows: T03-1 to T03-4.
- Done when children and grandchildren are observed as members, with the parent-exits-first case recorded.

**Stage 4 — Termination**

- [ ] Windows: T04-1 to T04-4 (T04-5 and T04-6 only after explicit owner approval).
- Done when group termination and kill-on-close are verified by the observers in §9, with the canary alive.

**Stage 5 — Assignment failure**

- [ ] Windows: T05-1 to T05-6 and T05-8 (T05-7 optional).
- Done when each failed assignment path that created a child proves the child was never resumed (otherwise INCONCLUSIVE), the child is reaped, and the complete identity sweep is clean; the JOB_LIST reduced-access probe has no assumed access-mask outcome.

**Stage 6 — Breakaway**

- [ ] Windows: T06-1 to T06-4 (T06-5 only if approved).
- Done when the controls prove the escape detector works, so that T06-2's result is trustworthy.

**Stage 7 — Races and comparisons**

- [ ] Windows: T07-1, T07-2, T07-4 (T07-3 and T07-5 only after explicit owner approval).
- Done when each selected test has a result with trial counts and every confirmed survivor is accounted for. T07-1 remains record-only and cannot gate a containment or DISENGAGED claim; any incomplete discovery is recorded as INCONCLUSIVE.

**Stage 8 — Review**

- [ ] Compile one report from all stages; list every `INCONCLUSIVE`, `SKIPPED` and record-only result separately from the PASSes.
- [ ] ChatGPT reviews this plan and the report; the owner decides what, if anything, moves toward Guardian design.

## 13. Process-creation races and hazards

### 13.1 Hazard register

| # | Hazard | Mitigation in this plan | Test |
| --- | --- | --- | --- |
| H1 | Gap between `CreateProcessW` returning and assignment (method A) | Child created suspended; journaled before assignment; never resumed until membership confirmed | T02-2, T05-6 |
| H2 | Creator dies **inside** `CreateProcessW`: outcome undocumented by Microsoft | Cannot be fixed by the harness; sampled statistically and recorded | T07-3 |
| H3 | Creator dies between create and assign | Journal plus identity-verified cleanup | T05-6 |
| H4 | Descendant creation races `TerminateJobObject`; assignment fails if the job or a parent job is terminating **[D]** | Bounded storm trials with stable-zero check and sweep | T07-1 |
| H5 | PID reuse | Hold handles; compare creation time; sweep requires creation before the parent's exit time | §9.1, T07-1 |
| H6 | Job handle leaks into a worker, defeating kill-on-close | `bInheritHandles = FALSE`; non-inheritable job handle; kill-on-close test is the detector | T04-2, T04-4, T04-5 |
| H7 | 64-bit handle truncation in `ctypes` | Rule 1 in §3.4; struct-size checks | T00-2 |
| H8 | Double-close of a handle value | `OwnedHandle` single owner | selftests |
| H9 | System terminates the child on assignment failure **[D]** | "Already terminated" accepted as terminal | T05-4 |
| H10 | `ctypes` object freed before `CreateProcessW` returns (attribute list, job-handle array) | Keep references; delete in `finally` | T02-3 |
| H11 | False assurance from a zero count | §9.2 rules; gate first | T07-1, T07-2 |
| H12 | Escape routes outside the job (WMI, services, tasks, COM) **[D]** | Characterise one route; report others as open | T06-5 |
| H13 | Virtual-environment launcher layer **[V]** | Record and compare interpreters | T07-4 |
| H14 | Security software reacts to suspended starts or spawn bursts | Preconditions; caps; never disable protections | all |
| H15 | The controller itself is already inside a job (IDE, CI, task runner) | Record at start; mark self-reports informational; compare | T00-1 |
| H16 | Ctrl+C in a shared console reaches workers | `CREATE_NO_WINDOW` **[A][V]**; verify | Stage 2 |

### 13.2 Race and comparison tests

**T07-1 — spawn storm versus `TerminateJobObject` (record-only; not a termination-proof gate).** A `storm` worker starts descendants as fast as it can, within `--max-descendants`. The controller terminates the job after a varying delay, over about 20 trials. Record launch-gate/drain state, process handles, job accounting, discovered descendants and the observation window. Any confirmed survivor or escaped child is a security-relevant anomaly and blocks a containment claim; incomplete identity/descendant evidence is INCONCLUSIVE. Even if every trial appears clean, the result remains record-only: approximately 20 trials and finite process snapshots cannot prove that all descendants were discovered or that the race is impossible. Do not use T07-1 alone as evidence that Guardian can safely declare DISENGAGED.

**T07-2 — launch-gate logic.** A harness-internal gate (not a Guardian design) shows how "no new launch after closure" can be tested:

```python
# ILLUSTRATIVE — NOT RUN, NOT TESTED. Pure logic; the harness uses it, Guardian is not designed here.
class LaunchGate:
    def __init__(self):
        self._cond = threading.Condition()
        self._closed = False
        self._in_flight = 0

    def enter(self):                       # called before every launch
        with self._cond:
            if self._closed:
                raise GateClosed()
            self._in_flight += 1

    def leave(self):                       # called after the launch call finishes, success or not
        with self._cond:
            self._in_flight -= 1
            self._cond.notify_all()

    def close_and_drain(self, timeout):    # returns False if launches are still in flight
        with self._cond:
            self._closed = True
            return self._cond.wait_for(lambda: self._in_flight == 0, timeout)
```

First run with a fake launcher on any OS: many threads call `enter` while the main thread closes the gate, and the test asserts that nothing is accepted afterwards. On Windows, repeat with the real launcher and confirm every accepted launch appears in the job and no launch appears after closure.

**T07-3 — creator interruption (record-only, owner approval needed).** A driver repeatedly starts a launcher subprocess and kills it after a randomly chosen delay around the measured launch duration, for both methods (about 200 trials each). The experiment must use an **unnamed** job. If the launcher needs access to the same job, the driver may transfer only a specifically duplicated inheritable job handle through a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with `bInheritHandles = TRUE`, plus only the exact IPC handles required; ownership/lifetime must be explicit. The job must not be opened by a predictable name. If that transfer cannot be implemented and verified safely, skip T07-3 rather than introducing a named-object namespace/collision surface. Each trial's child is classified as: none; in the job; outside the job (**the anomaly**); or in the job but never resumed (method A). After `CreateProcessW` returns, the launcher sends its local child-process handle value plus identity metadata over the IPC channel and keeps that handle open. The driver uses its retained process handle for the launcher (returned by `CreateProcessW`) as the source process handle and `GetCurrentProcess()` as the target in `DuplicateHandle`, creating a driver-local duplicate limited to `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`. The driver acknowledges the transfer before the launcher may close its source handle or the next injected interruption point occurs. The driver validates and retains that handle. If the creator is killed before it can transfer a handle, the trial is INCONCLUSIVE unless the child is independently identified and opened once with validated identity; a process snapshot alone cannot turn absence into evidence. The job process list and retained process handles are primary observations; the dead-parent snapshot is only a discovery aid and cannot prove exhaustive absence. A clean run proves nothing beyond "no anomaly in N trials", and the report says so. The Microsoft thread on this topic scoped its question to an outer job, `CREATE_SUSPENDED` and AppContainer attributes; this experiment does not use AppContainer, so it does not answer that exact scenario (§14, D5).

**T07-4 — interpreter comparison.** Run T03-1 and T04-1 using the venv `python.exe` and the base interpreter. Record process-tree shape, membership, exit codes, and whether the controller or any launcher sits inside a job.

**T07-5 — runner killed during cleanup (optional; owner approval required).** Use a separate driver that does not own or duplicate the test job handle. The driver starts the runner with an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing only the required IPC handles; `bInheritHandles = TRUE` is used only for this allow-listed transfer. When the runner launches each worker and the canary, it keeps the returned process handle open and sends that handle's runner-local value plus identity metadata over the IPC channel. The driver uses its retained process handle for the runner (returned by `CreateProcessW`) as `hSourceProcessHandle` in `DuplicateHandle`, and `GetCurrentProcess()` as the target, to duplicate each worker/canary handle into itself with only `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`. The driver validates the duplicated handles against the records and acknowledges each transfer; the runner keeps each source handle open until acknowledgement. This avoids giving the runner `PROCESS_DUP_HANDLE` access to the driver process. The Job Object handle is never duplicated or transferred to the driver, because that would invalidate the last-handle-close condition. The runner creates the unnamed job, starts only bounded dummy workers, begins its ordinary cleanup path, and is forcibly terminated by the driver at a controlled point inside that cleanup path. The driver verifies through its retained process handles that kill-on-close and worker TTL reclaim the dummies, and that the canary survives. Only if a candidate remains alive may the identity-verified cleanup tool be considered, under its separate confirmation rules. If safe handle duplication/transfer, identity validation, or the complete worker-handle set cannot be established, record INCONCLUSIVE (or SKIPPED before starting) and do not broaden cleanup.

## 14. Discrepancies, assumptions and unresolved questions

### 14.1 Discrepancies and gaps found in the existing documents

| # | Finding | Effect on this plan |
| --- | --- | --- |
| D1 | The original spike wording said an explicit breakaway attempt is "rejected or child creation fails", which overclaimed the documented result. | Resolved in `chatgpt-work:docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md` (commit `9bab985`): record the `CreateProcess` result and, if a child exists, verify actual membership; do not assume creation must fail. The harness plan uses the same outcome-based rule (§8.2). |
| D2 | The page's wording about which process a breakaway flag applies to is ambiguous ("the parent process was created with the CREATE_BREAKAWAY_FROM_JOB flag"). | T06-3 records which processes escape instead of assuming (§8.3). |
| D3 | The original spike failure rule omitted documented cases where assignment failure itself terminates the process (active-process or exhausted time limit), and where assignment fails while the job or a parent job is terminating. | Resolved in `chatgpt-work:docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md` (commit `d88e82f`): inspect the original process handle and accept an already-signalled child as terminal; never resume an uncontained child. The harness plan covers both cases in §7.2–§7.3. |
| D4 | The PROC_THREAD_ATTRIBUTE_JOB_LIST Learn page does not publish a minimum job-handle access mask or full multi-job failure/rollback semantics. The Windows SDK header expression yields value 0x0002000D (ProcThreadAttributeJobList=13, input bit 0x00020000). AssignProcessToJobObject separately requires JOB_OBJECT_ASSIGN_PROCESS; do not transfer that contract to JOB_LIST. | Header-derived value recorded; owner must compare installed SDK headers in T00-3; use one job only and classify reduced-access probes as exploratory/INCONCLUSIVE. |
| D5 | The cited Microsoft Q&A thread exists (opened 2026-11-19 by Peter Geyer; answered by a Microsoft External Staff moderator; closed 2026-11-26 without a Windows-engineering answer). It calls the creator-dies-inside-`CreateProcessW` outcome "undocumented" and does not call it evidence of escape. Its scenario also used AppContainer attributes. | T07-3 cannot answer the exact scenario (§13.2). |
| D6 | The spike document's kill-on-close test cannot be verified by job accounting, because the controller has closed the only handle. | Verification uses process handles and the sweep (§9.1). |
| D7 | The spike document prefers named events over sleeps. This plan uses atomic marker files plus bounded polling for worker-to-controller signals. Negative assertions ("nothing started") are inherently time-bounded. | Documented choice; paired with positive state evidence wherever possible. |
| D8 | `SECURITY_REVIEW.md` RT-05 lists "hung workers" and "failed termination". Harmless dummies cannot produce a genuinely unkillable process. | Hung workers are covered (T04-1). Failed-termination reporting is covered only by a fake observer in the self-tests. Real unkillable-process behaviour stays unverified (U8). |

### 14.2 Assumptions that need confirmation

- Python 3.13 on a 64-bit Windows 11 machine, standard library only, no `pywin32` or `psutil` **[A]**. Windows 11 is the owner's approved initial target; the exact build still must be recorded in T00-1.
- The controller runs un-elevated; Job Objects need no administrator rights for this use **[A][V]**.
- `CreateJobObject` with a null security descriptor gives a non-inheritable handle **[A]** (I believe this is documented on the `CreateJobObjectW` page, which I did not read).
- `CREATE_NO_WINDOW` does not change job behaviour and does prevent shared-console Ctrl+C reaching workers **[A][V]**.
- The SuspendThread diagnostic has been removed: it mutates the suspend count and is not a safe observational probe. Never-resumed status is established from the launcher's control flow and explicit state journal; otherwise report INCONCLUSIVE.

### 14.3 Unresolved technical questions

| # | Question |
| --- | --- |
| U1 | Does the venv `python.exe` launcher add a process layer and/or use its own Job Object? |
| U2 | What happens when the harness itself starts inside an existing job (IDE terminal, CI, Task Scheduler) on this Windows build? |
| U3 | What are the real constant, access rights and multi-job rules for the job-list attribute? |
| U4 | Which exact error codes result from T05-1, T05-2, T05-3 and T06-2? |
| U5 | Does kill-on-close give processes the same exit code as `TerminateJobObject`? |
| U6 | What does `TerminateJobObject` do to a descendant created while termination is in progress (T07-1)? |
| U7 | How does the active-process limit behave for ordinary child creation inside a worker, as a runaway backstop? |
| U8 | How does a truly unkillable or protected process behave? (Not testable here.) |
| U9 | Does Windows Defender or other security software interfere with suspended starts or spawn bursts? |
| U10 | Which exact Windows 11 build is on the owner's machine? Method B needs Windows 10 or later, but the approved initial project target is Windows 11 only. |

## 15. Owner decisions and execution approvals

These decisions concern only the test-harness plan. They do not decide Guardian shutdown timeouts, escalation, persistence, authentication or recovery.

| # | Decision | Owner decision / status |
| --- | --- | --- |
| O1 | Harness folder | **APPROVED:** `spikes/windows_job_object/`, outside production `guardian/` and normal `tests/` discovery. |
| O2 | Runtime result storage | **APPROVED:** `%LOCALAPPDATA%\\JarvisJobHarness\\<run-id>\\` outside Git. A reviewed human-written summary may be committed later if useful; raw machine-specific results stay outside the repository. |
| O3 | Default Python interpreter | **APPROVED:** base Python by default; compare the venv interpreter only in T07-4, which remains gated by stage approval. |
| O4 | Optional/race tests (T04-5, T04-6, T05-7, T06-5, T07-3, T07-5) | **NOT APPROVED:** none is pre-approved. Each requires separate explicit owner approval after prerequisites and a bounded recovery plan are reviewed. Stop if security software alerts. |
| O5 | Third-party dependencies | **APPROVED:** standard library only; do not add `psutil` or another third-party dependency. |
| O6 | Initial Windows support target | **APPROVED:** Windows 11 only initially. Record the exact build in T00-1; do not claim Windows 10 support. |
| O7 | Update the spike document for discrepancies D1–D4 | **RESOLVED:** shared claims that could mislead implementation were corrected in the spike (D1 and D3); remaining unknowns and evidence limitations are preserved explicitly. |
| O8 | Approval to execute harness stages or local process experiments | **NOT GRANTED:** approval of these planning defaults does not authorize Stage 0, Stage 1, any later stage, or any process experiment. Obtain explicit approval for each stage as specified in §12. |

**Current authorization boundary:** this document remains a plan only. No harness code, test process, Job Object, cleanup action, or Windows experiment is authorized or has been run by this approval.

## 16. Gemini independent red-team review — 2026-12-08

The owner supplied an independent Gemini review of this plan revision. Gemini did not run the harness, modify repository files, or perform Windows experiments. Its verdict was **APPROVE WITH CONDITIONS**. The following corrections are incorporated; they do not constitute implementation approval:

- A Toolhelp/dead-parent snapshot is now explicitly a discovery aid, not proof of exhaustive process creation. A point-in-time snapshot cannot prove absence of a just-created child, a descendant of a still-live parent, or an unclassifiable process. Missing launch/parent evidence forces INCONCLUSIVE; two stable zero samples are stability evidence only.
- Retain parent process handles while dependent child relationships are evaluated. Derive parent identity/lifetime from those handles; PID and journal exit markers alone are insufficient.
- Journal rows are untrusted nominations, not authority to terminate. Strict versioned schema validation, same-handle identity validation/termination, explicit path-normalization refusal, and per-candidate interactive confirmation are required.
- T05-5 remains exploratory/record-only; no JOB_LIST minimum access mask, multi-job rollback guarantee, or creator-death guarantee is invented.
- T00-4 characterizes ambient parent jobs. Ordinary tests use a sufficiently high process cap; the tight cap is confined to T05-4.
- T04-6 (assignment versus job termination), T05-8 (stale/mismatched cleanup identity refusal), and T07-5 (runner killed during cleanup) are added as owner-gated tests. T07-3 no longer uses a named Job Object; if safe unnamed-handle transfer cannot be implemented, skip it.
- T07-1 cannot pass solely on stable zero samples. Incomplete descendant accounting is INCONCLUSIVE; confirmed survivors/escapes are FAIL. T07-3 remains empirical record-only and cannot establish a guarantee.

Same-user/session limitation: per-candidate interactive confirmation is an operator-safety measure, not a kernel security boundary against a hostile same-user process that can manipulate the interactive session or user-writable files. This harness is for bounded benign testing, not hostile same-user containment.

## 17. Sources and provenance

Primary Microsoft documentation checked live on 2026-12-08:

1. Microsoft Learn, [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects): default inheritance; breakaway and silent-breakaway limits; Win32_Process.Create caveat; kill-on-close and last handle; nested jobs since Windows 8; completion-port messages not guaranteed.
2. Microsoft Learn, [AssignProcessToJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject): job handle requires JOB_OBJECT_ASSIGN_PROCESS; process handle requires PROCESS_SET_QUOTA | PROCESS_TERMINATE; nested-job rule; active-process and time-limit failures that terminate the process; failure while a job is terminating.
3. Microsoft Learn, [Job Object Security and Access Rights](https://learn.microsoft.com/en-us/windows/desktop/ProcThread/job-object-security-and-access-rights): CreateJobObject returns JOB_OBJECT_ALL_ACCESS; enumerates job-specific access rights and their associated APIs.
4. Microsoft Learn, [CreateJobObjectW](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-createjobobjectw): creation API and returned handle access.
5. Microsoft Learn, [UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute): JOB_LIST is a pointer to ordered job handles; Windows 10+/Server 2016+ support; attribute storage lifetime; no minimum access mask stated.
6. Microsoft Learn, [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw): STARTUPINFOEX / extended startup info usage, writable command-line buffer, returned process/thread handles.
7. Microsoft SDK header cross-check: Windows SDK 10.0.10240.0 um/WinBase.h (public mirror, not Microsoft-hosted), showing ProcThreadAttributeJobList = 13, PROC_THREAD_ATTRIBUTE_INPUT = 0x00020000, and ProcThreadAttributeValue; expression evaluates to 0x0002000D. The same WinBase.h header family defines CREATE_SUSPENDED (0x00000004), EXTENDED_STARTUPINFO_PRESENT (0x00080000), CREATE_BREAKAWAY_FROM_JOB (0x01000000), and CREATE_NO_WINDOW (0x08000000). Cross-check source: https://github.com/tpn/winsdk-10/blob/master/Include/10.0.10240.0/um/WinBase.h. Microsoft-hosted generated WinSDK headers: https://github.com/microsoft/win32metadata (generation/WinSDK/RecompiledIdlHeaders and Partitions/Threading); compare the actual installed SDK header during T00-3.
8. Microsoft Learn, [JOBOBJECT_BASIC_LIMIT_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information): documented numeric values for BREAKAWAY_OK (0x00000800), SILENT_BREAKAWAY_OK (0x00001000), and KILL_ON_JOB_CLOSE (0x00002000).
9. Microsoft Learn, [Process Creation Flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags): documented values and semantics for CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, CREATE_BREAKAWAY_FROM_JOB, and CREATE_NO_WINDOW.
10. Microsoft Learn, [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights), [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes), [QueryFullProcessImageName](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamea), and [TerminateProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess): process-handle rights used for identity verification, waiting, and termination.
11. Microsoft Q&A, [JOB_LIST access-right question](https://learn.microsoft.com/en-us/answers/questions/6066476/what-job-object-access-rights-are-required-for-pro): the question documents the missing public contract; it is not treated as a specification or authoritative API answer.
12. Repository inputs read from the earlier handoff: docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md, SECURITY_REVIEW.md, and TASK_BOARD.md. The chatgpt-work branch has continued changing; this document does not claim those refs are current.
13. Microsoft Learn, [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle), [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights), and [Process Creation / Handle Inheritance](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-processes): required PROCESS_DUP_HANDLE rights on source/target process handles; process-handle SYNCHRONIZE and PROCESS_QUERY_LIMITED_INFORMATION rights; and the requirement to use an explicit handle list when a child needs selected inherited handles.

Still to be checked against the owner's installed SDK before implementation: exact local header version and macro expansion for PROC_THREAD_ATTRIBUTE_JOB_LIST, plus all other constants/structure layouts printed by T00-3. The public SDK-header mirror is a cross-check, not a substitute for the local installed header. JOB_LIST minimum access mask and multi-job rollback remain undocumented by the cited Learn contract.
