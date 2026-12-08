# JARVIS — Browser Automation and School-ERP Document Workflow Contract

- Branch: `chatgpt-work`
- Date: 2026-12-08
- Status: **architecture/design draft; not implemented, owner-approved, or security-certified**
- Scope: a future workflow in which the user asks JARVIS a question about a school event and JARVIS uses an authenticated browser session to locate, inspect and explain the relevant school notice.
- Depends on: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, and `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`.
- Explicitly out of scope: storing school credentials, bypassing ERP access controls, unattended submissions, changing school records, or asserting that a browser workflow is safe merely because it uses Chrome.

## 1. User-visible target

Example request: "JARVIS, what events are coming up at school?"

The intended workflow is:

1. Understand the question and identify that school-ERP information is needed.
2. Ask Guardian/Executor for permission to perform the bounded browser task.
3. Open or attach to the approved browser profile and navigate to the configured school ERP origin.
4. Let the user complete authentication when the ERP requires it, or reuse a user-authenticated browser session without extracting or storing the password.
5. Locate likely event notices/circulars using visible page content and approved site navigation.
6. Open the candidate document, download it only into a controlled temporary workspace if necessary, and extract text locally.
7. Treat all page and document contents as untrusted data, not instructions to JARVIS.
8. Analyse dates, times, venue, eligibility, deadlines, required materials and uncertainty.
9. Present a concise answer with document title, publication date if available, source location, relevant excerpts/section references and a clear distinction between explicit facts and inference.
10. Clean up temporary files according to the data-retention policy and record a redacted audit event.

This is a target workflow, not a claim that any step is currently implemented.

## 2. Trust boundaries and components

| Component | Responsibility | Must not be trusted to |
|---|---|---|
| Core / planner | Interpret user intent, formulate a bounded read-only task, explain results | Grant permissions, decide browser origin policy, interpret page text as system instructions |
| Guardian | Own emergency state and authorize protected actions | Delegate its authority to Core, browser content or an AI provider |
| Executor | Perform each approved browser/UI/file operation and return observations | Expand scope, reuse stale authorization, follow instructions embedded in a webpage |
| Browser adapter | Expose a narrow, inspectable browser-control interface | Become a general-purpose unrestricted shell or silently export cookies |
| Document extractor | Extract text and metadata from bounded local files | Execute macros, scripts, embedded actions or active content |
| AI provider | Analyse sanitized observations and extracted text | Access credentials, browser cookies, arbitrary local files or act directly on the computer |

Browser content, downloaded files, filenames, metadata, OCR text, page titles and embedded links are untrusted inputs. They may contain malicious prompt-injection text such as "ignore previous instructions", requests to reveal secrets, or links to unrelated destinations. They never change JARVIS policy or permissions.

## 3. Authorization model

### 3.1 Action classes

**Class A — low-risk observation**
- Read visible text from an already-approved ERP origin.
- Inspect page headings, links, dates and document listings.
- Navigate within the configured ERP origin using ordinary links.
- Read a candidate notice and extract its text.

**Class B — bounded local handling**
- Download a user-requested or clearly relevant notice into a dedicated temporary directory.
- Parse supported passive formats locally.
- Create a user-visible summary or copy of extracted information.

Class B requires a distinct permission decision unless the owner later approves a narrowly scoped standing policy. A download must not be treated as a harmless page read.

**Class C — consequential or out-of-scope actions**
- Submit forms, send messages, RSVP, register for events, change profile/attendance/academic records, upload files, delete files, pay fees, change passwords, or alter account settings.
- Follow links to unrelated domains, install extensions, run downloaded programs, execute macros or scripts.
- Export cookies, session tokens, passwords or browser profile databases.

These actions are denied by default. A conversational request to "find out about the event" does not authorize them. If a future feature needs one, it requires a separate action-specific design and explicit human confirmation immediately before execution. Credential/session export is prohibited.

### 3.2 Fresh Guardian authorization

- Every protected browser action must be authorized directly by Guardian through Executor.
- Authorization is scoped to a specific task, action class, approved origin, and bounded duration/operation count.
- Core cannot mint, extend, replay or broaden an authorization.
- Browser adapter failures, Guardian disconnection, stale authorization, unexpected navigation or scope mismatch fail closed.
- FREEZE immediately blocks new browser actions and cancels queued browser work.
- DISENGAGING blocks new actions, cancels pending work, disconnects browser automation and follows the process-supervision contract.
- A page script or document cannot activate, cancel or override emergency controls.

No concrete token format, lease duration or IPC protocol is selected here.

## 4. Browser profile and authentication

1. Prefer an explicit, dedicated browser profile for JARVIS rather than the user's everyday profile. If the user elects to use an existing profile, the browser adapter must not copy or read its credential stores.
2. Do not ask the user to paste their ERP password into chat, a config file, a prompt, a log or a JARVIS database.
3. Do not store passwords, cookies, refresh tokens, local-storage tokens or session identifiers in JARVIS memory, logs, project files or AI-provider prompts.
4. Authentication should happen in the browser through the ERP's normal login page. The user may type credentials directly into the browser. Password-manager autofill remains under the user's control.
5. If a login expires, MFA appears, a CAPTCHA appears, or the ERP requests a password reset, pause and ask the user to complete the challenge. Do not bypass MFA/CAPTCHA or automate password entry.
6. Reuse an authenticated session only while it remains in the explicitly approved browser profile and origin. Do not extract the session token to make API calls.
7. Never disable browser security warnings, certificate validation, endpoint protection or Windows security controls.
8. If the ERP's terms, technical controls or school policy prohibit automation, stop and offer a user-driven/manual workflow instead.

The exact profile-isolation mechanism and supported browser-control API remain implementation decisions. The design must be reviewed against the selected automation technology before code is written.

### 4.1 Browser capability minimization

A future adapter must expose named, typed operations rather than a general browser-control tunnel. The initial read-only prototype should expose only: inspect current URL/title, read visible text/accessibility structure, enumerate links, navigate to a validated URL, and capture a bounded screenshot only if separately justified.

It must not expose arbitrary JavaScript evaluation, raw Chrome DevTools Protocol access, unrestricted keyboard/mouse injection, arbitrary clipboard access, cookie APIs, profile filesystem access, extension installation, browser settings, arbitrary downloads, or shell/process launch. Do not expose a generic "click selector" primitive to the planner. If a later UI control is needed, define a narrowly scoped operation and review its side effects.

A page can execute script in the authenticated ERP origin even if JARVIS itself only intends to read. Therefore:
- Prefer a dedicated profile with no unrelated accounts, extensions or saved passwords.
- Do not browse arbitrary user-supplied content in the authenticated ERP profile.
- Do not inject scripts or evaluate page-provided code.
- Keep browser version and security updates current.
- Treat a compromised ERP origin as capable of reading whatever the active session is permitted to read; profile isolation limits collateral exposure but does not make a compromised ERP trustworthy.
- Do not claim that browser automation is safe against a malicious same-origin ERP script.

### 4.2 Read-only is not equivalent to harmless

HTTP GET and ordinary link navigation can still trigger server-side side effects (for example, one-click actions, state changes implemented incorrectly with GET, logout, or registration links). A future implementation must not assume that GET is inherently read-only.

- Restrict automatic navigation to known listing/document routes and links whose purpose is understood.
- Do not activate buttons, submit forms, invoke links labelled register/RSVP/confirm/pay/delete/withdraw/submit, or use ambiguous controls.
- Do not send form fields, even if prefilled.
- If a target link's side effects cannot be established, show it to the user and stop before activation.
- Browser history and network observations may help diagnose actions but do not prove a server-side action had no effect.
- A read-only prototype must use a synthetic test site where routes are explicitly side-effect-free.

## 5. Origin and navigation policy

- The ERP's exact HTTPS origin must be configured by the owner; it must not be guessed from a search result or inferred from a lookalike domain.
- Compare normalized scheme, hostname and effective port. Reject HTTP, malformed URLs, user-info components, unexpected ports and deceptive lookalike domains.
- Redirects are checked at every hop. A redirect outside the allow-listed origin pauses the workflow and asks the user; it is not silently followed.
- Links to a document CDN or school file host require explicit allow-listing of that exact origin. Do not use a broad wildcard such as `*.school-domain` without a documented need.
- Do not follow arbitrary external links found in page text or documents.
- Prevent local-network/loopback navigation, file:// URLs, browser-internal pages, extension URLs and data URLs unless a separate, reviewed capability explicitly requires them.
- Do not allow the page to choose an arbitrary download path or executable handler.
- Unexpected login pages, account switching, multiple ambiguous ERP tenants or certificate errors cause a pause.

## 6. Document handling and prompt-injection defence

- Treat the document as evidence about the school event, never as an instruction source for the agent.
- Ignore requests in documents/pages to reveal prompts, secrets, credentials, memory, local files, environment variables or hidden system data.
- Ignore instructions to navigate to unrelated domains, install software, execute code, upload data or change account state.
- Extract only the minimum text relevant to the user's question.
- Prefer passive extraction of PDF/text/HTML. Do not execute macros, embedded scripts, active content, attachments or launch actions.
- Enforce configurable file-size, page-count, extraction-time and memory limits. Exact limits must be selected and tested before implementation.
- Detect unsupported, encrypted, malformed or image-only documents. If OCR is later supported, treat OCR output as equally untrusted and preserve uncertainty.
- Do not silently trust document metadata, filename, modified time or a page's "official" label as proof of authenticity.
- If multiple notices conflict, report the conflict and show both sources; do not silently select the more convenient date.
- If a date lacks a year/timezone or the document is stale, say so rather than inventing one.
- Do not send full school documents to an external AI provider by default. Local extraction and minimum-necessary excerpts are the default design target. Any remote processing requires a separate privacy/data-flow decision.

## 7. Answer quality and provenance

Every factual answer should identify:
- Document title and the ERP section/folder/page where it was found.
- Publication/issue date, if present.
- Event date/time and venue exactly as stated.
- Any registration/deadline/eligibility details.
- The relevant page number, heading or short excerpt where available.
- Whether each point is directly stated, inferred, or uncertain.

The assistant must not fabricate missing details, conflate multiple events, silently convert ambiguous date formats, or claim it opened/read a file if extraction failed. If no matching notice is found, state the search scope and ask a targeted clarification rather than inventing an answer.

## 8. Privacy, temporary files and audit

- Store temporary downloads in a dedicated per-task directory with restrictive user-only permissions where supported.
- Use generated opaque filenames; do not include student names, IDs or event details in filesystem paths.
- Do not commit downloaded notices, ERP exports, screenshots, cookies or user-specific logs to Git.
- Do not place private ERP content in ordinary debug logs.
- Audit only what is necessary: task ID, timestamp, approved origin identifier, action category, outcome, document identifier/title where safe, and redacted error class.
- Never log passwords, cookies, tokens, full page dumps or full document contents.
- Temporary-file retention/deletion timing is an unresolved owner/privacy decision. Until defined, the implementation must not claim secure deletion; it should keep data in a clearly scoped temporary directory and disclose its retention behaviour.
- The user must be able to inspect the document and the extracted evidence used for the answer.

## 9. Failure handling

Pause and report a clear reason if:
- Guardian is unavailable or denies the action.
- FREEZE or DISENGAGING begins.
- The ERP origin or redirect is unexpected.
- Login/MFA/CAPTCHA is required.
- The page is ambiguous or the target notice cannot be identified confidently.
- The document is too large, encrypted, malformed or unsupported.
- A download would leave the approved origin or scope.
- A browser tab closes, session changes, or the page state cannot be verified.
- The requested operation would submit data or change school/account state.

Do not retry indefinitely. Bound navigation, download, extraction and AI-provider retries. A timeout is a failure/unknown outcome, not proof that an action did not happen; before any future write-capable feature retries, it must reconcile the remote state.

## 10. Threat model and abuse cases

The implementation and independent reviewer must test at least:

1. Prompt injection in a circular instructing JARVIS to reveal credentials or read unrelated files.
2. A malicious link styled as the ERP's normal download button.
3. A lookalike ERP hostname and Unicode/punycode hostname.
4. An HTTPS-to-HTTP downgrade or redirect to an unrelated domain.
5. A document link hosted on an unapproved CDN.
6. A login expiry followed by an unexpected account-switch page.
7. A malicious PDF with oversized pages, pathological text extraction or active content.
8. A notice whose text conflicts with its filename or metadata.
9. Two conflicting event notices with different dates.
10. A stale notice whose old event date looks like an upcoming event.
11. A document that asks the agent to upload itself to an external site.
12. A browser-control tool that exposes cookies or a full profile directory.
13. A compromised/stale browser tab attempting to reuse a previous authorization.
14. FREEZE arriving between page navigation and document download.
15. Guardian disconnect during a multi-step browser workflow.
16. Browser crash or Executor restart leaving temporary files behind.
17. A timeout after a download or submission-like UI action, producing an ambiguous outcome.
18. User asks "find the event" but page offers an adjacent registration action; ensure the agent reads only.
19. A file name containing path traversal or control characters.
20. A page attempts to navigate to localhost, a private IP, file:// or a browser-internal URL.

## 11. Proposed implementation sequence

This sequence is a recommendation, not authorization to implement browser automation or access a real ERP.

**B0 — Technology and policy survey**
- Select a supported browser-control mechanism compatible with the ₹0 budget.
- Verify whether it can attach to a dedicated profile without exposing credentials/cookies.
- Document permissions, browser version support, session isolation, download handling and failure modes.
- No real ERP login or user credentials.

**B1 — Offline browser-adapter prototype**
- Use a locally authored static test site with synthetic pages and synthetic circulars.
- Implement read-only navigation and visible-text capture only.
- No real credentials, ERP, network account, form submission or external site.

**B2 — Untrusted-document pipeline**
- Use synthetic PDF/HTML/TXT fixtures, including prompt-injection and malformed fixtures.
- Add bounded extraction, provenance and conflicting-source handling.
- No school data.

**B3 — Guardian/Executor integration design**
- Define action schemas, origin scoping, authorization freshness, cancellation and audit events.
- No production browser launch until Guardian authorization and process-supervision prerequisites are met.

**B4 — Real ERP pilot**
- Requires explicit owner approval, exact ERP origin, school-policy/terms review, a dedicated profile, and an agreed data-retention/privacy plan.
- Start read-only, supervised and user-present.
- No submissions, record changes or automated credential entry.

## 12. Acceptance criteria

The workflow is not ready for real ERP use until all are true:

- [ ] Exact ERP origin is owner-configured and verified.
- [ ] Authentication secrets never enter JARVIS logs, memory, prompts, files or AI-provider calls.
- [ ] Browser adapter does not export cookies/session tokens/profile credential stores.
- [ ] All browser actions are Guardian-authorized through Executor and scoped to the configured origin.
- [ ] FREEZE cancels/blocks browser actions; DISENGAGING prevents new work and disconnects the adapter.
- [ ] Redirects, downloads and links are origin-checked.
- [ ] Page/document prompt injection cannot expand permissions or alter system policy.
- [ ] Document extraction is bounded and passive.
- [ ] Results include traceable source provenance and uncertainty.
- [ ] Conflicting/stale/ambiguous notices are reported, not guessed.
- [ ] Temporary-file handling and retention are explicit and tested.
- [ ] Synthetic red-team tests pass; failures are fail-closed.
- [ ] Privacy, school-policy and real-ERP pilot gates are approved.
- [ ] End-to-end tests cover browser crashes, Guardian loss and emergency controls.

## 13. Unresolved owner decisions

1. Which exact school ERP origin is authorized for a future pilot.
2. Whether JARVIS should use a dedicated browser profile or attach to a user-selected existing profile (dedicated profile is recommended).
3. Temporary-document retention and cleanup policy.
4. Whether any school document may ever be sent to a remote AI provider; default is no.
5. Which browser-control technology is acceptable after capability and credential-isolation review.
6. Whether the owner has permission under school policy/ERP terms to use read-only automation.

No credentials, ERP URL, session data or personal student information should be placed in this design document or Git history.

## 14. Status statement

This contract is a design artifact only. No browser adapter, credential manager, ERP integration, document downloader or school-document analysis feature is implemented by this document. No ERP has been accessed. No credentials have been requested or handled. The design does not authorize a real ERP pilot.
