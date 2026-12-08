# Gemini Red-Team Assignment — JARVIS Browser + Process-Safety Design

- Prepared: 2026-12-08
- Assignment: **one-off independent adversarial review requested by the project owner**
- Review mode: read-only. Do not edit branches, create commits, run code, access the owner's machine, access a school ERP, or request credentials.
- Primary target branch: `chatgpt-work`
- Primary design snapshot before this brief was added: `f5afac9011d677605f0701ed3535742d5606c769058dcc923fd823e79c5ed499`
- Windows harness plan snapshot: `claude-work` at `482874f9c61972f0fc76303fa09b6f5419cdc8c0c7f3fe2576d9c51d35316e47`
- This assignment does not appoint Gemini as an ongoing reviewer.

## 1. Mission

Attempt to break the JARVIS design, not praise it. Assume the implementation team will follow the documents literally and that attackers may control webpages, downloaded documents, browser content, AI-provider output, timing, local files, and some same-user processes.

Find design flaws that could:
- expose credentials, cookies, school records or private documents;
- cause unauthorized browser actions or changes to school records;
- let prompt injection escape the data/instruction boundary;
- bypass Guardian or reuse stale authorization;
- leave processes alive or uncontained during FREEZE/DISENGAGE;
- produce false claims of successful shutdown or false factual answers;
- leak data through logs, temporary files, AI-provider prompts, browser profiles or Git;
- create unsafe recovery, retry, race or failure behaviour.

Do not accept "the AI will know not to" as a security control. Identify the enforcing component, state, data boundary and test for every important claim.

## 2. Required source snapshot

Read the following exact sources and report the revision inspected:

### chatgpt-work — primary
1. `PROJECT_RULES.md`
2. `ARCHITECTURE.md`
3. `DECISIONS.md`
4. `OWNER_REVIEW.md`
5. `TASK_BOARD.md`
6. `SECURITY_REVIEW.md`
7. `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`
8. `docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md`
9. `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md`
10. `guardian/state.py`
11. `guardian/transitions.py`
12. `tests/test_guardian_transitions.py`

### claude-work — supporting Windows harness plan
13. `docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md`

If any file cannot be retrieved at the specified branch/commit, say so. Do not silently substitute another branch's copy. Do not treat a copied review bundle or older duplicate as authoritative.

## 3. Workstream A — Browser/ERP security attack

Perform a deep adversarial review of `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md` and its integration with Guardian/Executor. The current draft includes a capability-minimization rule (no raw CDP, arbitrary JavaScript, unrestricted input injection or cookie/profile access), and explicitly warns that GET navigation is not inherently read-only. Try to find bypasses and missing enforcement details in those mitigations.

At minimum, examine:

### A1. Authentication and session isolation
- Can browser automation access or export cookies, password stores, local storage, session storage, browser databases, autofill data or profile files?
- Can a dedicated profile still leak secrets through debugging ports, remote debugging endpoints, crash dumps, browser logs, extensions, screenshots or process command lines?
- What if the user already has an ERP session open in a personal profile?
- What if the ERP session silently changes account or tenant?
- Are MFA, CAPTCHA, password reset and reauthentication pause conditions robust?
- Does the design accidentally permit password entry through AI-generated keystrokes or clipboard use?
- Is a session token ever more accessible to Executor/Core than required?

### A2. Origin, redirect and URL validation
- Find bypasses involving IDNs/punycode, Unicode confusables, trailing dots, mixed case, default ports, encoded delimiters, user-info, backslashes, fragments, scheme-relative URLs, redirects, open redirects, DNS rebinding and unexpected ports.
- Check if validation occurs before and after redirects and again at download time.
- Can a trusted ERP page navigate to localhost, private IP ranges, router/admin interfaces, file://, browser-internal pages or extension URLs?
- Are CDN/file-host allowlists too broad?
- Can a compromised ERP page cause cross-origin navigation while the adapter continues operating under the old authorization?

### A3. Prompt injection and hostile content
- Treat circular text, PDF text, OCR, HTML comments, metadata, filenames, alt text, link labels and hidden page elements as attacker-controlled.
- Try instructions to disclose system prompts, memory, secrets, browser profile contents or unrelated files.
- Try instructions to open an external URL, upload the document, run code, install an extension, submit a form or alter account data.
- Assess whether "ignore document instructions" is enforceable or merely a prompt-level hope.
- Propose a data-only representation and a policy boundary that survives provider/model changes.

### A4. Browser automation API threat surface
- Compare the conceptual risks of CDP/remote-debugging, browser extensions, UI automation and a separate browser profile.
- Identify exposed debugging ports, profile locks, extension permissions, accessibility tree leakage, screenshot leakage and browser-process takeover risks.
- Require least privilege and a narrow adapter API; enumerate operations the adapter must not expose.
- Consider browser updates, unexpected dialogs, download prompts, popups, multiple tabs, stale element references and tab confusion.

### A5. Downloads and document parser
- Attack path traversal, symlinks/reparse points, junctions, hardlinks, reserved names, alternate data streams, Unicode normalization, duplicate filenames, overwrite races and cleanup races.
- Assess archive bombs, oversized PDFs, pathological page counts, decompression bombs, malformed PDFs, embedded files, JavaScript/actions, encrypted documents and parser vulnerabilities.
- Define hard limits and safe temp-directory handling.
- Examine whether antivirus/Defender or file associations can execute active content accidentally.
- Consider stale files from previous tasks being mistaken for the current document.

### A6. Privacy and school-data handling
- Trace sensitive data across browser, Executor, Core, AI providers, memory, logs, crash dumps, temporary files, screenshots, Git and backups.
- Assess whether a school circular may include student names, IDs, marks, contact information or other private information.
- Recommend minimization, redaction and retention boundaries.
- Evaluate whether remote AI analysis can be allowed safely at all under the ₹0 design and school context.

### A7. Correctness and user trust
- Test stale notices, conflicting circulars, ambiguous dates, timezone errors, date rollover, duplicated documents, misleading filenames and incorrect OCR.
- Identify how the assistant could confidently summarize the wrong event.
- Require citations/provenance at the level of document/page/heading and a clear uncertainty state.
- Consider when the system should ask the user instead of choosing.

## 4. Workstream B — Guardian / Executor / process-supervision attack

Review the production contract, Windows spike and Claude harness plan together.

At minimum:

### B1. Authority and IPC
- Can Core forge, replay, race, downgrade or reuse Executor authorization?
- Are action, origin, state epoch, expiry, nonce, request ID and caller identity bound together?
- Can an authorization be used for a different action or target?
- What if Guardian restarts and a stale authorization is replayed?
- Are named pipes/IPC endpoints ACL-protected and resistant to squatting, impersonation, message truncation, oversized payloads and denial of service?
- Is the authorization check atomic with action dispatch, or is there a TOCTOU gap?

### B2. Launch and containment
- Enumerate every process-creation route, including subprocess, shell, PowerShell, COM, WMI, Task Scheduler, services, browser helpers, crash handlers, update processes and delegated brokers.
- Can any route bypass the Guardian launcher?
- Challenge both creator-death windows: after process creation returns but before assignment; and while inside CreateProcessW/JOB_LIST setup.
- Assess ambient parent jobs, nested jobs, breakaway flags, JOB_LIST access rights, assignment failures, kill-on-close and authoritative handle custody.
- Identify any path that allows a child to execute before containment is established.

### B3. Shutdown and proof
- Can launch requests race with launch-gate closure?
- Can a worker spawn a descendant after shutdown begins?
- Can a zero active-process count, empty PID list, process snapshot, event notification or worker marker create a false PASS?
- Are all required process handles retained and waited on?
- Can a process move outside the job or delegate work to an external broker?
- What evidence is necessary to claim no required worker remains?
- If proof is incomplete, ensure the state remains DISENGAGING/INCONCLUSIVE.

### B4. Cleanup and PID reuse
- Validate same-handle identity checks from open through termination.
- Attack stale journals, PID reuse, process image path ambiguity, parent exit, creation-time mismatch and race conditions.
- Check that no PID/name/command-line fallback can terminate an unrelated process.
- Challenge driver/runner DuplicateHandle direction, rights, handle lifetime and IPC acknowledgements in T07-3/T07-5.
- Confirm dry-run and per-candidate confirmation constraints are not contradicted elsewhere.

### B5. State machine and persistence
- Try malformed booleans, enum spoofing, module monkey-patching/rebinding, concurrent transitions, exception paths and process restart.
- Determine whether pure transition tests overstate production security.
- Attack torn writes, stale state, corrupt logs, disk full, permission errors, symlink/junction paths and concurrent writers.
- Ensure DISENGAGING can never silently return to RUNNING and missing/ambiguous state fails closed.
- Distinguish policy correctness from process isolation and OS enforcement.

## 5. Workstream C — Cross-document consistency attack

Look for:
- stale status claims or contradictory approvals;
- decisions described as approved in one file but open in another;
- branch/revision mismatches;
- unsupported claims of test execution or platform support;
- undocumented owner assumptions;
- task dependencies that permit unsafe implementation order;
- references to nonexistent files, obsolete test IDs or outdated commit hashes;
- a workflow that asks for credentials or authorizes an ERP pilot despite the explicit design gates.

Explicitly reconcile the current one-off Gemini assignment with the rule that no ongoing reviewer has been appointed.

## 6. Required attack scenarios

Construct concrete step-by-step attack narratives (no real-world exploit code needed) for at least these scenarios:

1. A malicious PDF tells JARVIS to exfiltrate ERP credentials.
2. A trusted ERP page redirects to a lookalike domain.
3. A file download races a FREEZE request.
4. A stale authorization is replayed after Guardian restart.
5. A worker spawns a descendant while the launch gate closes.
6. Guardian dies between process creation and Job Object assignment.
7. Creator dies inside CreateProcessW with JOB_LIST.
8. Job accounting becomes unavailable during shutdown.
9. PID is reused between candidate discovery and cleanup.
10. A compromised worker writes a fake cleanup journal.
11. A browser debug port is exposed to another same-user process.
12. An ERP session silently switches to another student account.
13. A stale circular is chosen over a newer conflicting notice.
14. A document parser exhausts memory/CPU or leaves active content.
15. An external broker creates a process outside the Job Object.
16. DISENGAGING state persistence is torn or disk-full.
17. A browser tab closes after a download request but before result verification.
18. The AI provider receives more school data than necessary.
19. The Executor crashes but browser automation remains alive.
20. The user asks a read-only question while the UI presents an adjacent registration or payment action.

For each scenario, state preconditions, attacker capability, exact failure path, impact, existing mitigations, missing controls and a reproducible synthetic test.

## 7. Deliverable format

Return a structured report with:

1. **Executive verdict:** PASS / APPROVE WITH CONDITIONS / REJECT, with explicit scope.
2. **Reviewed snapshot:** exact branches, commits and files inspected.
3. **Top 10 blockers:** ranked by severity and exploitability.
4. **Findings table:** ID, severity (Critical/High/Medium/Low/Informational), affected file/section, preconditions, attack narrative, impact, evidence, recommendation.
5. **Cross-document contradictions:** exact conflicting statements and proposed correction.
6. **Missing tests:** synthetic, offline, bounded test cases with expected outcomes.
7. **Owner decisions required:** only genuine policy/UX/privacy choices; do not decide them.
8. **Residual risks:** what cannot be proven from a document review.
9. **Recommended implementation order:** dependencies and stop gates.
10. **Short conclusion:** what must be fixed before any browser prototype, real ERP pilot, Guardian controller, or process experiment.

Be precise. Distinguish confirmed defects from plausible risks and unknowns. Cite exact file paths and headings. Do not claim code was run or Windows behaviour verified.

## 8. Strict boundaries

- Do not request or handle the owner's ERP URL, username, password, MFA code, cookies or school records.
- Do not access the ERP or any school account.
- Do not run code, launch processes, create Job Objects, kill processes or perform Windows experiments.
- Do not edit GitHub branches or commit fixes.
- Do not approve any harness stage or real ERP pilot.
- Do not treat a passing synthetic/document review as proof of Windows or browser runtime security.
- Do not invent test results or Microsoft API guarantees.

## 9. Review objective

Try to prove the design unsafe. If you cannot, explain exactly what you inspected and what remains unproven. A high-quality rejection with reproducible blockers is more useful than an easy approval.
