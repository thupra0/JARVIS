# Claude Review — AppContainer Feasibility for the Guardian/Core/Executor Model

- Reviewer: Claude (Sonnet 5.5). Date: 2026-12-12. Status: **read-only review, unverified on Windows.**
- Task: `docs/CLAUDE_TASK_APPCONTAINER_FEASIBILITY.md`. Nothing here changes owner decisions; `OWNER_REVIEW.md` §F2 remains OPEN.
- Evidence tags: **[R]** verified repository fact · **[MS]** stated on a Microsoft page I retrieved (linked) · **[I]** my inference, not documented · **[?]** unanswered, needs a prototype or owner decision.
- Microsoft pages were read through a summarising fetch tool, so quoted wording should be re-checked by ChatGPT before it is relied on. Pages I could not retrieve are listed in the footer; claims that depend on them are tagged [I] or [?].

## 0. Bottom line

1. AppContainer gives **confinement** (least privilege for a compromised Core) but not **role authentication** against same-user malware. The package SID is derivable from a name and the launch API has no documented elevation requirement, so "this peer holds the Core SID" does not mean "this peer is the real Core".
2. The only identities same-user code is unlikely to forge are **service SIDs**, and services live in session 0, which cannot drive the user's desktop. Desktop automation therefore needs a user-session process whose identity is forgeable. This tension is the core blocker and neither current document resolves it.
3. The repository's own documents disagree about the direction (§1.4). **Recommendation: REVISE, then split into narrower spikes** (§6). Do not proceed to a combined prototype.

## 1. Threat boundary

### 1.1 What each mechanism does

| Mechanism | Protects | Does not protect |
|---|---|---|
| **Restricted service identity** (`NT SERVICE\JARVISGuardian`, `SERVICE_SID_TYPE_RESTRICTED`) | [MS] The service SID, World, the service logon SID and S-1-5-33 go on the token's restricted SID list ([SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info)). [R] `guardian/windows_identity.py` can verify `TokenUser == service SID` in `verify_named_pipe_service_client`. [I] User-mode same-user code cannot forge a service token, and the process's default DACL comes from the creator's token ([MS](https://learn.microsoft.com/en-us/windows/desktop/ProcThread/process-security-and-access-rights)), so same-user `OpenProcess` on Guardian is probably denied. | Local admin, kernel compromise and arbitrary code inside Guardian (out of scope per `DECISIONS.md` §9). [?] Whether a same-user process is actually denied `PROCESS_VM_WRITE`, `PROCESS_CREATE_THREAD` and `PROCESS_DUP_HANDLE` is untested. |
| **Distinct AppContainer SIDs** (Core, Executor) | [MS] Access is the intersection of what user/group SIDs and AppContainer SIDs grant, and an AppContainer must be explicitly granted access ([Launch an AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)). [MS] Isolated named-object namespace ([Sharing named objects](https://learn.microsoft.com/en-us/windows/apps/develop/communication/sharing-named-objects)). [MS] Low-IL processes cannot access an AppContainer process ([MIC](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)). [R] The probe `tools/windows_identity_harness/appcontainer_probe.py` asserts distinct package SIDs and Low integrity (RID 0x1000) for two profiles. | **Role authentication.** [MS] The SID is derived from a name by [`DeriveAppContainerSidFromAppContainerName`](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deriveappcontainersidfromappcontainername) (Windows 8+; privilege requirement "not stated"). [R] The ADR (`docs/WINDOWS_OS_IDENTITY_ISOLATION_ADR_2026-12-11.md`, line 86) already says a same-user attacker may launch a process under the same profile. [R] `verify_named_pipe_client` also checks that the user SID equals the interactive user, so same-user malware passes that check. |

### 1.2 Remaining same-user gaps (none can be closed by AppContainer SIDs alone)

- **Process open/inject/debug.** [MS] The default process DACL comes from the creator token and `OpenProcess` is checked against it; the page does not list the accounts it grants. The MIC page only says Low-IL processes cannot open an AppContainer process, so a **Medium-IL same-user process opening the Core/Executor AppContainer process is undocumented** [?].
- **Handle duplication.** [MS] `PROCESS_DUP_HANDLE` allows `DuplicateHandle`, and a duplicated pseudo handle has maximum access. A same-user process holding that right on any JARVIS process defeats isolation. [?]
- **Forged role.** A second process launched into the same profile gets the same SID [I]. Pipe DACLs and SID checks cannot tell it from the real Core.
- **Server impersonation.** [R] The hello (`PIPE_HELLO`, `receive_guardian_hello_and_verify`) goes client→server only. Nothing authenticates Guardian to the client, and nothing outside `windows_identity.py` calls these helpers.
- **Possible pipe-DACL defect.** [R] `build_guardian_pipe_sddl` grants only SYSTEM, the service SID and the role AppContainer SID, with no user ACE. [MS] The intersection rule above means an AppContainer client running as user U may be **denied** because U has no ACE [I]. The ADR lists a real AppContainer client connection as unverified. [?]
- **Escape through the broker.** An untrusted broker in the user session inherits user-level reach (§3).

### 1.3 Two threats that must not be conflated

- **Compromised Core (prompt injection, bad model output):** AppContainer confinement helps, subject to §2.
- **Same-user malware impersonating a role:** AppContainer does not help. Defence must come from Guardian-held per-action authorisation (§4), service-side secrets and a trustworthy human-presence path (OWNER_REVIEW §F5, open).

### 1.4 Repository inconsistency (blocker B2)

[R] The ADR (line 86) supersedes AppContainer SIDs as the primary Core/Executor identity and proposes three services (`NT SERVICE\JARVISGuardian/Core/Executor`). [R] `DECISIONS.md` §10 item 2, `OWNER_REVIEW.md` §F2, `docs/IPC_ROLE_IDENTITY_OPTIONS.md` and `docs/GUARDIAN_IPC_THREAT_MODEL.md` §14 (line 310) still describe distinct AppContainers. The task brief follows §10. [I] The three-service model has its own problem: [MS] "Services cannot directly interact with a user as of Windows Vista" ([Interactive Services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)), so an Executor service cannot do desktop work either. Microsoft's documented workaround is a helper in the user session launched with `CreateProcessAsUser` and reached over IPC, which is exactly the forgeable-identity broker.

## 2. Compatibility risks

| Area | Documented Windows behaviour | Assumption needing a prototype |
|---|---|---|
| Desktop UI automation | [MS] UI Automation clients cross process boundaries, must be trusted and "run with special privileges"; without `uiAccess` a medium-IL client cannot reach elevated UI; `uiAccess` needs Authenticode signing, a secure install location and (for elevated UI) admin launch; UWP apps have no `uiAccess` ([UIA security](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-securityoverview)). | [I] A Low-IL AppContainer process cannot automate Medium-IL windows, so UIA must live in a Medium-IL broker. [?] Not stated on the page. Signing is a ₹0-budget problem. |
| Browser control | [R] `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md` exists but I did not read it. | [?] Loopback and local-port access from an AppContainer (appcontainer-isolation page not retrieved). Remote debugging is not authorised here. UIA-driven browser control inherits the UIA row. |
| File dialogs / user-selected files | [MS] An AppContainer needs an explicit grant on each resource. | [?] Whether a broker-shown picker can hand an AppContainer one file without a path grant. |
| Network | [MS] Without the network capability an AppContainer cannot reach the network. | [?] Which capability SIDs Core needs for its model API, and whether LPAC is workable. |
| Child-process launch | [MS] Launch uses `SECURITY_CAPABILITIES` in `UpdateProcThreadAttribute`, then `CreateProcess` with `EXTENDED_STARTUPINFO_PRESENT`. [R] `guardian/windows_job.py` `WindowsJobSupervisor.launch` uses plain `STARTUPINFO` and flags `CREATE_SUSPENDED`, `CREATE_NO_WINDOW`, `CREATE_UNICODE_ENVIRONMENT`. A grep for `EXTENDED_STARTUPINFO_PRESENT` or `SECURITY_CAPABILITIES` in that file finds nothing. | [R] The AppContainer probe launches without a Job Object, so the two are **not integrated or tested together**. [?] Child inheritance of the AppContainer token. [?] A service-launched child takes a session-0 service token, not the interactive user. |
| Access to user data | [MS] Explicit per-resource ACL grants are required. | [?] Which identity edits ACLs on user paths, and how that squares with rejecting arbitrary paths (§3). |
| Service to user session | [MS] `CreateProcessAsUser` and a named-pipe IPC helper are the documented approach. | [?] Whether a non-SYSTEM restricted virtual account can obtain the user token. [I] It probably lacks the needed privilege (not retrieved). |
| Audio/microphone (voice) | Not retrieved. | [?] Session-0 and AppContainer microphone access. |

## 3. Broker boundary

The broker is **untrusted by design** [R: DECISIONS §10]. It executes only what a Guardian grant names. At most five typed operations:

1. `ui.observe(app_id)`: read-only, size-bounded, redacted structured snapshot of one window of an owner-allowlisted application. Returns opaque window refs, never handles.
2. `ui.invoke(app_id, window_ref, automation_id, verb)`: one verb from a fixed set (invoke, set-text, toggle) on one element, one grant per call.
3. `app.launch(app_id, args_schema_v)`: launches from an owner-configured application table. The caller supplies no path or command line. Returns an opaque launch ID.
4. `file.pick_read(purpose_id, max_bytes)`: user-mediated picker. Returns bounded content plus its digest, never a path.
5. `file.write_selected(token, digest)`: writes only content whose digest Guardian authorised, to a location the user picked through the same dialog.

Browser/ERP operations are **deferred**, not counted. The human-presence confirmation (F5) is a Guardian decision, not a broker operation.

**Rejected designs:** generic shell or command execution (any `cmd /c`, PowerShell, interpreter); caller-supplied arbitrary paths; passing process handles or PIDs to callers, or accepting them; an unrestricted filesystem proxy. Each defeats the typed-action digest in `docs/EXECUTOR_INPUT_BOUNDARY.md`.

## 4. IPC protocol (transport-neutral lifecycle)

No wire format or secret is proposed.

1. **Endpoint.** Guardian creates the endpoint first, with an explicit ACL, and refuses remote clients. [R] The pipe code already uses first-instance, reject-remote and explicit-SDDL settings.
2. **Mutual peer authentication.** (a) Guardian derives the peer's identity from the OS at connect, not from anything the peer sends. [R] Implemented for pipes. (b) The peer authenticates Guardian. **Not implemented; mechanism [?].**
3. **Role binding.** Guardian maps the OS-derived identity to a role in a Guardian-owned table and binds `connection_id` to it. **Role forgeability is not solved by the OS (§1).**
4. **Request.** `ActionRequest` carries `request_id`, `operation_id` and a canonical action object [R: `guardian/contracts.py`]. Guardian re-canonicalises and recomputes the digest itself, and rejects any peer-supplied digest that differs. The digest binds protocol version, role, Executor identity, normalised target, args, epoch and request ID [R: EXECUTOR_INPUT_BOUNDARY].
5. **Authorisation.** Guardian issues one one-use grant bound to connection, request ID, operation ID, digest, `runtime_id`, `epoch`, Guardian-side expiry and a nonce [R: threat model §6.4; `CapabilityIssueResult`]. [R] Expiry is a process-local monotonic float, so only Guardian may evaluate it. Human confirmation, if required, is inserted here (**F5 open**).
6. **Atomic consume.** Guardian consumes the grant and registers the action in-flight **before** any side effect [R: `ActionCapabilityLedger.consume`]. A replayed or already-consumed grant is rejected. A duplicate `request_id` returns the recorded state and **never re-executes**.
7. **Execute and report.** The Executor or broker acts only after step 6 succeeds, then reports `request_id` and digest. Guardian records the outcome.
8. **Lost response / unknown outcome.** The peer queries by `request_id` and gets `not_consumed | in_flight | completed(result) | unknown`. `unknown` is sticky, is never auto-retried and blocks DISENGAGED [R: threat model §6.6].
9. **FREEZE.** The gate closes at once, unused grants are invalidated, in-flight actions stay visible, new consumes are refused, and resume is a two-phase handoff [R: `GuardianController.freeze/resume`].
10. **DISENGAGE.** Irreversible. All grants are revoked and component termination is attempted. [?] Whether termination reaches AppContainer children and a user-session broker is untested because of the Job Object gap in §2.
11. **Guardian restart.** The registry is process-local, so every grant dies and a new `runtime_id` is issued [R].

**Unresolved cryptographic and key-custody decisions [?]:** (K1) whether message-level MACs add anything when the role identity is forgeable, since [R] `executor/authenticated_protocol.py` has no key exchange and a secret held by a forgeable process cannot prove a role; (K2) how a peer authenticates Guardian; (K3) who holds Guardian's grant-nonce key and where it persists; (K4) whether grants are signed or only registry entries; (K5) the human-presence channel a service cannot render.

## 5. Prototype plan (proposal only; nothing here is authorised)

Each step needs separate owner approval (`DECISIONS.md` §8: stages are separately gated). Steps P0–P2 need no service and no admin.

| # | Probe | Pass / fail evidence |
|---|---|---|
| P0 | Record Windows 11 build, `whoami /groups`, integrity level, confirm standard (non-admin) user. | Output saved. FAIL the run if the user is an administrator (hosted CI is one: [MS](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) says Windows runners run as administrators with UAC disabled). |
| P1 | Derive the SIDs for the two AppContainer names in two separate processes (derive only, no profile created). | Identical SIDs, no elevation. Confirms SIDs are forgeable by name. |
| P2 | Between two unrelated same-user dummy processes, try `OpenProcess` with `VM_WRITE`, `CREATE_THREAD`, `DUP_HANDLE`, `TERMINATE`, `SUSPEND_RESUME` and record grants. | Baseline matrix of granted vs denied (Win32 error codes). |
| P3 | Same matrix against a dummy held-open AppContainer process. | **FAIL** if any of the five rights is granted to a Medium-IL same-user caller. |
| P4 | `STARTUPINFOEX` + `SECURITY_CAPABILITIES` + `CREATE_SUSPENDED` + Job assignment. | Child in job, `KILL_ON_JOB_CLOSE` kills it. |
| P5 | AppContainer client opens a pipe with the SDDL from `build_guardian_pipe_sddl`. | Records connect vs `ERROR_ACCESS_DENIED`, resolving the intersection question. |
| P6 | A second same-user process launched into the same profile attempts the P5 connect and `verify_named_pipe_client`. | **Expected PASS = forgeable.** Documents the limit. |
| P7 | No-op `NT SERVICE\JARVISProbe` (**needs F2**): P2 matrix against the service process, pipe squatting, `CreateProcessAsUser` into the user session. | Same-user access denied to every right in P2; user-session launch outcome recorded. |
| P8 | UIA client in a Low-IL AppContainer vs a Medium-IL broker against a harmless self-owned test window. | Expected: AppContainer denied, broker allowed. |

## 6. Recommendation: REVISE, then split into narrower spikes

Do not run a combined Guardian+AppContainer+broker prototype. Split into **S1** (P0–P3, no service), **S2** (P4–P6, no service), **S3** (P7, service identity, after F2) and **S4** (P8, broker compatibility).

**Blockers and owner approvals:**
- **B1** Owner approval of §F2 (service installation and runtime privilege model). [R] open.
- **B2** Reconcile the ADR's three-service direction with `DECISIONS.md` §10's AppContainer direction.
- **B3** A defined trust model for user-session roles: either accept they are forgeable and rely on per-action grants plus a trusted human-presence path, or find an unforgeable mechanism (none identified here).
- **B4** Mutual authentication and key custody (K1–K5).
- **B5** Pipe DACL versus the AppContainer intersection rule (P5).
- **B6** AppContainer launch integrated with Job Object supervision (P4).
- **B7** Owner decision on §F5 (human-presence UI) and signing cost for any `uiAccess` path.

## Footer

- **Branch / HEAD inspected:** `claude/appcontainer-feasibility-review` at `0acb6bd0a52d81f9a9b58452c813a93e1c2ab0fa4e9385049ce0b62c78b367af` (the commit this report was added on top of; the report's own commit SHA is given in the handoff message, since a commit cannot contain its own hash).
- **Files inspected (full read):** `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md` §§9–10, `OWNER_REVIEW.md` §F1–F6, `docs/CLAUDE_TASK_APPCONTAINER_FEASIBILITY.md`, `docs/GUARDIAN_IPC_THREAT_MODEL.md`, `docs/IPC_ROLE_IDENTITY_OPTIONS.md`, `docs/EXECUTOR_INPUT_BOUNDARY.md`, `docs/WINDOWS_OS_IDENTITY_ISOLATION_ADR_2026-12-11.md`, `docs/WINDOWS_IPC_AND_PROCESS_CONTAINMENT_RESEARCH_2026-12-11.md`, `guardian/windows_identity.py`, `tools/windows_identity_harness/appcontainer_probe.py`. **Searched by symbol only:** `guardian/windows_job.py`, `guardian/contracts.py`, `guardian/capabilities.py`, `guardian/controller.py`, `executor/authenticated_protocol.py`, `executor/guardian_lifecycle.py`, `executor/dispatcher.py`.
- **Not inspected:** `docs/DISENGAGED_RECOVERY_ARCHITECTURE.md`, `docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md`, `docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md`, `tests/*`, `.github/workflows/*`, `tools/windows_job_harness/*`, and the CI run logs the ADR cites (I did not verify them).
- **Files created/modified:** only `docs/reviews/CLAUDE_APPCONTAINER_FEASIBILITY_REVIEW.md`.
- **Commands actually run:** `git fetch origin` (twice) and `git fetch origin claude/appcontainer-feasibility-review` (remote tip confirmed unchanged at `0acb6bd`); `git worktree add --track -b claude/appcontainer-feasibility-review` on a scratch path; file reads and `grep` for symbols. Microsoft and GitHub pages were retrieved with WebFetch (links above). **Not run:** any Windows API, AppContainer creation, service, process experiment, probe, or the repository's unit tests on this branch. The Windows behaviours above are therefore documentation or inference, not observations.
- **Microsoft pages not retrieved (claims depending on them are [I]/[?]):** `appcontainer-isolation`, `CreateAppContainerProfile`, `SECURITY_CAPABILITIES`/`UpdateProcThreadAttribute`, `WTSQueryUserToken`/`CreateProcessAsUser` privilege requirements, `ImpersonateNamedPipeClient`, audio/microphone isolation.
- **Known limitations and unanswered questions:** every [?] above; the exact quoted wording came through a summarising fetch tool; I did not review the earlier unrelated red-team and Job Object work, which was not completed in this session.
- **Next recommended action for ChatGPT:** independently re-verify the quoted Microsoft statements, reconcile B2 first (ADR vs §10) because the answer changes every other step, then ask the owner for F2/F5 before any probe in §5 is run.

## HANDOFF TO CHATGPT

- **Branch:** `claude/appcontainer-feasibility-review`, based on `0acb6bd`; commit SHA reported in the handoff message.
- **Report:** `docs/reviews/CLAUDE_APPCONTAINER_FEASIBILITY_REVIEW.md` (all six questions answered; written as a review draft for your independent check, not as a final ruling).
- **Findings:** AppContainer confines but does not authenticate roles (§1); forge-proof identities exist only for session-0 services, which cannot drive the desktop (§1.4, §2); the ADR and `DECISIONS.md` §10 disagree; the pipe DACL may deny AppContainer clients; `windows_job.py` cannot launch AppContainer children; mutual authentication and key custody are open; recommendation REVISE and split (§6).
- **Remaining work:** re-verify sources; reconcile B2; get F2/F5 answers; approve and run S1 first.
- **Uncommitted diff:** none after the commit (see handoff message).
