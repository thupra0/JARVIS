# JARVIS HUB ↔ Executor Integration Contract (Proposed)

- Date: 2026-12-10
- Status: **proposal only; HUB is not currently defined or implemented in this repository**
- Authority: `ARCHITECTURE.md`, `DECISIONS.md`, `PROJECT_RULES.md`

## 1. Why this document exists

The current repository defines three security roles:
- **Core** handles voice, conversation, AI providers, planning and task graphs.
- **Guardian** owns emergency state, authentication, policy, capabilities and audit.
- **Executor** performs only the exact actions authorized directly by Guardian.

A repository-wide inspection of the current `chatgpt-work` tree found no HUB process, package, API, dashboard, event bus, registry or approved interface. This document therefore records a safe integration proposal without pretending an existing HUB contract was found.

The human owner must define what "HUB" means in the wider JARVIS system before implementation. This proposal must not be read as approval to add a fourth privileged process.

## 2. Non-negotiable authority model

HUB is not a security authority.

- HUB may route user intent, AI-provider work, task metadata and status views.
- HUB may display Guardian state and Executor outcomes through a read-only status interface.
- HUB may not approve actions, mint capabilities, set Guardian state, authenticate users, alter Executor policy, or tell Executor that a user approved something.
- HUB-originated data is untrusted input, exactly like Core proposals, provider output, browser content and documents.
- Core may translate intent into a typed operation proposal.
- Guardian independently validates policy and issues a one-use grant for the exact canonical action.
- Executor accepts protected work only over a future authenticated Guardian channel and only after consuming a matching grant.
- Executor reports bounded, sanitized outcome metadata to the approved local status sink. Raw output is not automatically forwarded to HUB or an AI provider.

## 3. Proposed data flow

```text
User
  |
  v
HUB (intent routing, provider coordination, status display; no authority)
  |
  v
Core (conversation + plan + typed proposal)
  |
  +---------------------------> Guardian
                                (state, human auth, policy,
                                 digest recomputation, one-use grant)
                                         |
                                         | authenticated local IPC
                                         v
                                      Executor
                                  (isolated worker + typed adapter)
                                         |
                                         v
                              bounded execution receipt
                                         |
                                         v
                              Guardian audit / HUB status view
```

HUB must not sit between Executor and Guardian for authorization. HUB failure must not disable Guardian FREEZE. Guardian must be able to close the action gate without HUB, Core, model providers or network access.

## 4. Suggested HUB-facing contracts

These are conceptual fields, not implemented wire schemas.

### Task submission (HUB → Core)

- `hub_request_id`: unique bounded identifier;
- `origin`: local user interface or approved provider;
- `intent_text`: untrusted text, never executable;
- `context_refs`: bounded references with provenance and sensitivity labels;
- `requested_capability`: optional hint, not an allowlist or authorization.

Core must produce a typed proposal from a reviewed operation registry. It must not forward raw prompt text as a command.

### Authorization request (Executor → Guardian only)

- request ID;
- operation ID and schema version;
- canonical action digest;
- Executor identity established by the OS/IPC adapter;
- Guardian runtime ID and epoch context.

No HUB-supplied approval, boolean, signature claim or role label is accepted as proof.

### Status event (Guardian / Executor → HUB read-only view)

- event schema version;
- event ID and request ID;
- operation ID;
- current Guardian state/epoch where safe to disclose;
- status code and bounded reason code;
- start/end timestamps;
- output byte count and SHA-256 digest;
- evidence completeness flag;
- redaction/sensitivity label.

Do not include passwords, cookies, tokens, raw page content, private document contents, full command lines or arbitrary exception text. HUB must not be able to modify the authoritative Guardian audit record by replaying status events. The reference `executor/receipts.py` now produces a matching metadata-only `EXECUTION_RECEIPT` envelope with output length/hash and safe reason codes. It deliberately omits raw output. The receipt is unsigned and unauthenticated until a future Guardian-owned channel verifies its origin; HUB must treat it as untrusted display data until then.

## 5. HUB event and control rules

- FREEZE is sent directly to Guardian through its emergency control path. A HUB button may be a user-interface shortcut only if it invokes Guardian's authenticated control endpoint and does not depend on HUB availability.
- DISENGAGE remains Guardian-controlled and requires the existing deliberate human confirmation.
- HUB cannot resume JARVIS or reopen the action gate.
- HUB receives read-only state snapshots; stale snapshots must be labelled stale and never treated as permission.
- Hub messages carry request IDs and provenance; duplicate and stale messages are rejected at the receiving boundary.
- No tool, plugin, model, browser page or remote provider may create an Executor capability.
- No status subscriber may receive raw sensitive output by default.

## 6. Failure behavior

| Failure | Required behavior |
|---|---|
| HUB unavailable | Core may continue only in a mode that does not require HUB; Guardian and FREEZE remain independent |
| Core unavailable | No new action proposals; Executor rejects work without a Guardian grant |
| Guardian unavailable | Executor denies all protected work |
| Executor unavailable | HUB/Core show incomplete/failed status; never claim action success |
| Status sink unavailable | Execution authority is unchanged; Guardian retains its own audit path |
| Stale HUB event | Ignore for authority; mark stale for display |
| HUB compromised | Attacker gains no Guardian authority, no Executor capability and no access beyond HUB's explicitly granted data scope |

## 7. Integration sequence

1. Owner defines HUB's actual role, deployment, trust level, interfaces and whether it is a process or UI.
2. Add a read-only status projection from Guardian; no action control.
3. Add typed task submission from HUB to Core.
4. Add request provenance and correlation IDs across Core, Guardian and Executor.
5. Implement Guardian-owned digest recomputation and one-use capability consumption over authenticated IPC.
6. Add an isolated Executor worker and synthetic-only adapter.
7. Add bounded, redacted receipts for HUB display.
8. Run cross-component red-team tests and review the threat model before enabling any side-effect operation.

## 8. Explicit exclusions

This proposal does not:
- add a fourth privileged HUB process;
- allow HUB to authorize or execute computer actions;
- route FREEZE through an AI model or require HUB uptime;
- implement IPC, cryptographic identity, signatures, event streaming, persistence or UI;
- expose secrets or raw output to HUB;
- enable shell, browser, ERP, file mutation, network or desktop operations.

## 9. Owner decision required before implementation

The missing definition is the meaning of "JARVIS HUB" in the owner's broader design. Record its intended responsibilities and deployment before adding a package or process. Until then, this document defines only the safe boundary: HUB can coordinate and observe, but Guardian alone authorizes and Executor alone performs approved user actions.
