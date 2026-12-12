# Guardian HUD Health & Security Scan — Deferred Feature Specification

- Status: **OWNER-REQUESTED; DEFERRED**
- Requested: 2026-12-12
- Implementation gate: **Do not begin until Core and Executor foundations exist and their interfaces/build identities are stable.**
- Authority: `DECISIONS.md` §11 and `ARCHITECTURE.md` §10.

## 1. User experience

The future JARVIS HUD should include a clearly labelled control:

**Ask Guardian to scan**

The owner explicitly starts a scan and can see its progress and final report. The control is a request to Guardian, not a direct command to Core or Executor. It must remain unavailable or clearly disabled while Guardian is FROZEN, DISENGAGING, DISENGAGED, unavailable, or unable to establish a trustworthy scan context. A future policy may permit a narrowly read-only diagnostic while FROZEN, but that requires a separate design decision and must never reopen the action gate.

## 2. Intended coverage

The scan pipeline should be designed around evidence available from the actual implementation. Candidate coverage includes:

1. **Source and static analysis:** suspicious constructs, unsafe process/network/dynamic-code paths, forbidden imports or APIs, insecure defaults, and violations of the documented Core/Executor boundaries.
2. **Dependencies and configuration:** known vulnerable or unexpected dependencies, dependency pinning/integrity, unsafe configuration, excessive permissions and exposed debug interfaces.
3. **Build and file integrity:** compare installed files and manifests against an approved build identity or trusted release manifest; flag unexpected modifications, missing files and mismatched hashes.
4. **Runtime health:** process liveness, expected executable identity, service/worker relationships, resource bounds, crash loops and unexpected child processes where trustworthy evidence is available.
5. **Isolation and access boundaries:** expected Windows identities, AppContainer/package SIDs, integrity levels, service SID, process access controls, IPC endpoint ACLs and other implemented OS-enforced controls.
6. **Behaviour and policy indicators:** actions or requests outside the approved operation policy, unexpected persistence/startup changes, suspicious configuration drift and observable policy violations.

Do not claim every category is supported until its evidence source and test method are implemented. Static scanning cannot establish runtime behaviour; runtime monitoring cannot prove source is benign.

## 3. Security architecture

- Guardian authenticates the HUD request, checks state and policy, fixes the scan target/scope, and records the request.
- Guardian launches or delegates to a dedicated scanner worker with a narrowly scoped, read-only view of the target artifacts and bounded CPU, memory, time and output.
- The scanner worker is not Guardian and receives no action authorization, write access to Core/Executor, arbitrary process-control rights, secrets, or general-purpose command capability.
- Do not load, import, execute, or dynamically evaluate scanned Core/Executor code as part of analysis.
- Guardian validates the scanner's identity and binds its report to the exact scan ID, component identities, build/source hashes, policy version and time window.
- Scanner output is untrusted input. Guardian validates its schema, bounds, provenance and completeness before displaying or persisting it.
- If scanner isolation, target identity, coverage or report integrity cannot be established, report **INCONCLUSIVE**, not PASS.

## 4. Report format

Every report should include:

- Scan ID and start/end timestamps.
- Exact Core and Executor build IDs, source revision and/or file-manifest hashes.
- Scanner version and policy/rule-set version.
- Scope requested, scope actually inspected and exclusions.
- Coverage status: COMPLETE, PARTIAL or INCONCLUSIVE.
- Findings with severity, affected component/file/process, evidence, confidence and recommended investigation.
- Checks that passed, failed, were skipped or could not be verified.
- Explicit limitations and whether a rescan is required.
- A local audit reference that contains no passwords, tokens, cookies, raw confirmation secrets or unnecessary private document content.

A "no findings" result means only that the enabled checks did not report an issue in the inspected scope. It is not a malware-free guarantee, vulnerability-free certification or substitute for independent security review.

## 5. Remediation boundary

The scan is read-only. It must not automatically:

- Modify or delete source or installed files.
- Quarantine files.
- Terminate Core, Executor or other processes.
- Change permissions, service configuration, startup entries or firewall rules.
- Install, uninstall or update software.
- Execute a suspicious file to "see what it does".

Any remediation must be a separate workflow with a concrete proposed change, impact preview, explicit owner approval, Guardian authorization, rollback plan where feasible and audit record. Destructive or containment actions require their own policy and emergency-state analysis.

## 6. Emergency-state interaction

- The scan must never delay FREEZE or DISENGAGE.
- FREEZE closes the protected action gate regardless of scan state. The scanner must stop or transition to a documented safe read-only shutdown behaviour; its result may be marked incomplete.
- DISENGAGE must stop the scan worker as part of tracked worker shutdown and must not declare completion until its termination is verified.
- A scan result cannot authorize resumption from FROZEN.
- The scanner cannot change Guardian state or policy.

## 7. Deferred implementation sequence

Do not implement this feature now. After Core and Executor exist:

1. Freeze the component boundaries and define signed/versioned build identities or trusted local manifests.
2. Define the exact checks, evidence sources, false-positive handling and coverage claims.
3. Threat-model the HUD request path, scanner worker, report parser and result storage.
4. Prototype the scanner in a synthetic fixture-only environment with no side effects.
5. Red-team same-user interference, forged reports, stale manifests, scanner compromise, resource exhaustion and incomplete coverage.
6. Add the HUD control only after the request/authentication path and report rendering are reviewed.
7. Keep remediation separate and disabled until separately designed and approved.

## 8. Acceptance criteria

The feature is not complete until:

- Only the owner-facing HUD request can initiate an approved scan; Core/Executor cannot silently trigger privileged scanning or choose arbitrary targets.
- Scanner execution is read-only, isolated, resource-bounded and independently identified.
- Results are bound to exact target and scanner identities and validated before display.
- Partial or uncertain coverage is visibly INCONCLUSIVE.
- Forged, replayed, malformed, oversized and stale reports fail closed.
- FREEZE/DISENGAGE safely stop or account for the scanner.
- No scan path can modify targets, authorize actions, bypass Guardian or silently remediate.
- Tests include clean fixtures, known-bad synthetic fixtures, tampered files, missing files, dependency/configuration anomalies, scanner failure, forged results and same-user attack attempts.

## 9. Non-goals

- A promise to detect every malicious program, backdoor, vulnerability or zero-day.
- A replacement for Windows Defender/endpoint protection, code review, dependency advisories or independent penetration testing.
- A self-healing or autonomous cleanup system.
- A claim that "no findings" means Core or Executor is safe.
