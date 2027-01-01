# JARVIS — Windows 11 Acceptance-Test Plan

**Status:** preparation only; no Windows 11 machine was available to execute this plan during this session.  
**Target:** owner's Windows 11 laptop, standard-user session, exact build recorded before testing.  
**Budget:** ₹0.  
**Authority:** `PROJECT_RULES.md`, `DECISIONS.md` §§8–11 and `OWNER_REVIEW.md` §§A/F2/F7.

## 1. What can and cannot be tested right now

This plan does not claim Windows 11 local evidence. A local run must be performed on the owner's actual Windows 11 host when available, subject to the separate stage-specific approvals below.

The existing GitHub Actions workflow runs on GitHub-hosted `windows-latest` runners. Those are hosted Windows runner images, not the owner's Windows 11 installation. The new read-only inventory step records the actual product/build and runner image so CI results cannot be mislabeled as Windows 11 evidence.

**Current remote work:** prepare a reproducible acceptance plan and make CI disclose its exact Windows environment. Once a Windows 11 host is available, the approved disposable probes can be run there under the stage boundaries below.

**Not authorized or attempted:** production Guardian service installation, elevation, system-wide security changes, service DACL changes, real Session 0 service IPC, real user data, real ERP/browser actions, or protected action enablement.

## 2. Approval boundaries

### 2.1 Already-approved prototype scope

`OWNER_REVIEW.md` §F7 authorizes offline design, harmless disposable probes and synthetic tests of distinct Core/Executor AppContainer identities. The first prototype direction is separate AppContainer package SIDs with zero optional capabilities by default. This is not production deployment approval.

### 2.2 Separate Job Object stage gates

`DECISIONS.md` §8 and `OWNER_REVIEW.md` §A are stricter for local process-supervision experiments:

- Stage 0: read-only environment/build/SDK-header inspection and structure checks. A local-machine run still needs explicit approval.
- Stage 1: bounded dummy worker/journal/dry-run cleanup discovery; creates harmless dummy processes but must not terminate them. Separate approval required.
- Stage 2: creates Job Objects and launches/assigns processes using candidate methods. Separate approval required.
- Stages 3–6: inheritance, termination, assignment-failure injection and breakaway tests. Each stage requires separate approval.
- Stage 7: race/interpreter comparisons. Each optional/race test requires separate approval.
- Stage 8: report/review only.

The owner's broad request to pursue Windows 11 testing does not erase these stage-specific gates. Do not run a gated local stage merely because a prior stage passed.

### 2.3 Service boundary gates

F2 approves the Guardian service identity/deployment model, not installation or a completed service implementation. F7 does not authorize service installation or elevation. K1–K3 therefore remain blocked from real service validation until the owner separately approves the exact service experiment and its cleanup/recovery procedure.

## 3. Evidence labels

Every result must use one of these labels:

- **WIN11-LOCAL:** executed on the owner's actual Windows 11 laptop; include product, edition, build, UBR, Python version/bitness, session ID and standard-user context.
- **HOSTED-WINDOWS-CI:** executed on GitHub-hosted Windows; include the inventory report. Never call this Windows 11 unless the report explicitly identifies Windows 11.
- **STATIC:** source inspection only.
- **SYNTHETIC:** deterministic test with fake identities/data and no real OS security boundary.
- **BLOCKED:** not run because the required host, approval, service identity, or safe cleanup evidence was unavailable.

A passing test proves only its stated assertion. It does not prove complete process containment, same-user malware resistance, or production readiness.

## 4. Preflight: read-only host inventory

Run from the repository root in a normal, non-elevated PowerShell session:

```powershell
python --version
python -c "import os,struct,sys; print('Python bits:', struct.calcsize('P')*8); print('Executable:', os.path.basename(sys.executable))"
python -B -m tools.windows_identity_harness.windows_environment_report
```

Expected evidence:
- Windows product name, edition, installation type, display version, build and UBR.
- Python version, executable and bitness.
- Current process session ID.
- GitHub runner metadata, if present.

The inventory script reads the Windows version registry key and asks Windows for the current process session ID. It reports only the Python executable basename, never the full user-profile path. It does not create processes, services, AppContainer profiles, pipes, Job Objects, files, registry values, or security-policy changes.

Stop if the host is not Windows 11 for a WIN11-LOCAL run. Do not infer the Windows version from the build number alone.

## 5. AppContainer prototype tests

These are prototype acceptance checks, not a production deployment. Use a normal standard-user account; do not elevate to make a failed access check pass. Use only harmless system binaries and disposable test data.

| ID | Test | Existing code / evidence | Acceptance condition | Current status |
|---|---|---|---|---|
| AC-01 | Distinct Core and Executor AppContainer SIDs and Low integrity | `tools/windows_identity_harness/appcontainer_probe.py` | Different package SIDs; both token integrity RIDs equal Low (0x1000) | Existing hosted probe; local Win11 evidence pending |
| AC-02 | Same-user standard-token process cannot obtain sensitive process/thread rights | `tools/windows_identity_harness/appcontainer_access_probe.py` | Each requested sensitive right is denied; SeDebugPrivilege is disabled or absent; no ambiguous error counted as denial | Existing hosted probe; local Win11 evidence pending |
| AC-03 | Integrated Executor AppContainer pipe peer binds to exact process instance | `guardian_appcontainer_launch_probe.py` plus native C helper | Authenticated peer PID and creation FILETIME match the retained process handle; unauthenticated same-user attempt rejected before session/key establishment | Existing hosted probe; local Win11 evidence pending |
| AC-04 | AppContainer worker launch context | `guardian/windows_job.py` and identity probe | Record TokenUser SID, package SID, integrity, session ID and desktop/window-station access; never treat AppContainer SID as a user/session switch | Partial existing evidence; actual service-to-user launch remains blocked |
| AC-05 | Python runtime in AppContainer | New test required | Minimal interpreter starts with no optional capabilities and can import only required standard-library modules; failures are recorded without adding broad capabilities | Not implemented / not run |
| AC-06 | UI automation boundary | New harmless test-window probe required | Record what AppContainer can/cannot inspect or control; separately test Medium-integrity synthetic actuator against the test window; no real desktop application | Not implemented / not run |

**Important existing limitation:** `appcontainer_probe.py` creates or derives named profiles `JARVIS.Core.IdentityProbe` and `JARVIS.Executor.IdentityProbe`; it intentionally does not delete them. Treat these as persistent test profiles on a local machine and record their presence. Do not delete profiles as cleanup unless the owner explicitly approves that separate action and confirms no other test depends on them.

The integrated launch probe also creates Job Objects and processes. On the owner's laptop, that portion is subject to the separate §8 Stage 2 approval. Do not run it locally until that stage is explicitly approved. The existing hosted CI invocation is not evidence of a local Windows 11 run.

## 6. Guardian service / Session 0 experiments

These are the decisive K1–K3 production-boundary questions, but they are **not part of the currently authorized local prototype run**:

- **K1 launch:** prove the actual interactive-session Executor launch mechanism. The current `WindowsJobSupervisor.launch_appcontainer()` uses `CreateProcessW` and same-TokenUser identity; do not reuse it unchanged from a Session 0 service as a desktop launcher.
- **K2 server authentication:** determine whether the proposed AppContainer client can obtain the minimum process/token query rights needed to authenticate the actual restricted Guardian service. Do not broaden service/process DACLs just to make the test pass.
- **K3 named pipe:** prove pipe creation, namespace, DACL and client connection across Session 0 and the intended interactive session, including locked/logged-off/multiple-session cases.

A valid K1–K3 test needs the actual restricted service identity and Session 0 boundary. A same-session process, a fake service SID, a mocked process/token API, or a GitHub-hosted same-session runner is not a substitute. No production service installation or elevation is authorized by this plan.

Before any such experiment, prepare a separate owner-review packet with: exact service configuration, exact disposable test binary, security descriptors, expected token/session values, cleanup commands, recovery path if the service fails to stop, and a no-real-actions guarantee.

## 7. Job Object / process-supervision tests

The current hosted workflow already runs:
- `tools.windows_job_harness.test_supervisor_adapter`
- `tools.windows_job_harness.test_supervisor_failure_paths`
- AppContainer process-object and integrated launch probes.

For the owner's laptop, use the stage-by-stage approval matrix in §2.2. Never run all stages as one opaque script. Every test must use benign workers, unique run identifiers, bounded timeouts, retained process handles, a finally cleanup path, and a written recovery procedure. A finite race run is observational evidence only, not proof of an undocumented Windows API guarantee.

The production contract still requires creator-death handling, complete descendant accounting, external process-creation route analysis, handle theft/duplication analysis and independently verified shutdown evidence. A passing Job Object test does not close those gaps.

## 8. Persistence / crash-recovery synthetic tests

Use a temporary directory created specifically for the test, synthetic state only, and a disposable SQLite database. Never point the test at the live JARVIS state database or user files.

Required cases:
- interrupted transaction before commit;
- interrupted transaction after commit but before caller acknowledgement;
- malformed/truncated database;
- stale backup restored over a newer revision;
- authenticated-record modification;
- missing/rotated/lost test key;
- DISENGAGING persisted then restarted;
- DISENGAGED terminal record;
- disk-full/permission-denied simulation using bounded synthetic files or mocks.

Expected behaviour is fail-closed; do not claim anti-rollback until a trusted monotonic source and protected key custody are demonstrated. Any process-kill or OS-level fault injection must follow its own applicable stage approval.

## 9. Human-presence UI candidate

`WTSSendMessage` remains an unselected candidate, not an approved T1 mechanism. Do not wire it into authorization yet.

A future harmless test should record dialog session, owner process, integrity level, button result, timeout, lock-screen behaviour, logged-off behaviour, multiple-session targeting and resistance to a Medium-integrity synthetic overlay/input attempt. A button result alone does not prove that the human saw the correct action details. Do not collect recovery passwords in Core or HUD.

## 10. Commands currently suitable for hosted CI

The current `.github/workflows/guardian-policy-tests.yml` already runs the unit suite, integration smoke test, Windows Job Object harnesses, AppContainer identity probes, process-object access probe and integrated AppContainer/pipe probe on `windows-latest`.

The new inventory job added alongside this plan records whether that runner is Windows Server or Windows 11. Hosted Windows results are useful regression evidence, but they do not validate the owner's Windows 11 build, an installed Guardian service, or cross-session service IPC.

## 11. Result template

For each executed test, record:

- Test ID and exact command.
- Evidence label (WIN11-LOCAL / HOSTED-WINDOWS-CI / STATIC / SYNTHETIC / BLOCKED).
- Repository branch and full commit SHA.
- Windows product/edition/build/UBR and SDK/toolchain.
- Python version, architecture and process session ID.
- Standard-user or elevated context (elevation must not be used unless separately approved).
- Expected result and observed result.
- Exact Win32 error/HRESULT on failure.
- Process IDs only as diagnostics; identity must use retained handles and creation time.
- Cleanup result and any remaining profile/temp artefacts.
- PASS / FAIL / INCONCLUSIVE / BLOCKED verdict with limitations.

## 12. Hosted CI result — 2026-12-12

GitHub Actions run **48982255282** completed with **13/13 jobs successful**:
- 1 read-only host-inventory job.
- 12 full Windows matrix jobs: Python 3.11, 3.12, 3.13 and 3.14, each repeated three times.
- The full suite reported **693 tests per matrix job** (8,316 full-suite test executions across the 12 jobs).
- The focused Guardian smoke test reported 129 tests per job.
- The real Windows Job Object supervisor adapter test passed in the matrix jobs.
- The Job Object failure-path test ran 6 tests per job.
- The AppContainer identity and integrated launch probes passed in the matrix jobs. Logs show distinct Core/Executor identities, Low integrity, sensitive process/thread rights denied to the tested same-user standard-token and same-package AppContainer peers, three sequential same-user pipe attempts rejected before HELLO, and a legitimate AppContainer pipe peer matching PID + creation FILETIME + session.

### Exact hosted environment

The inventory job identified:
- Product: **Windows Server 2025 Datacenter**
- Build: **10.0.26100**, UBR **33828**
- Display version: **24H2**
- Runner image: **windows-2025-vs2026**, image version **20261207.335.1**
- Python: **3.13.17, 64-bit**
- Inventory process session ID: **2**

This is **HOSTED-WINDOWS-CI**, not Windows 11. The runner image and its OS build are now explicitly recorded so the hosted results cannot be passed off as owner-laptop acceptance.

Run link: https://github.com/thupra0/JARVIS/actions/runs/48982255282

## 13. Current verdict

**Windows 11 local acceptance: NOT RUN — no owner-machine acceptance evidence has been submitted.**

**Hosted Windows CI: PASS — 13/13 jobs, on Windows Server 2025 Datacenter.** This is useful prototype/regression evidence, not Windows 11 local acceptance.

**Production Guardian service / Session 0 IPC:** BLOCKED pending a separate, narrowly scoped and explicitly approved experiment.

**Protected operations:** remain disabled.
