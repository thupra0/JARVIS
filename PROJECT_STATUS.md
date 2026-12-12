# JARVIS — Current Project Status

## Current Executor update — 2026-12-12

- The Executor reference package now includes a static adapter-binding registry in `executor/adapters.py`. Each operation ID and schema version must map to exactly one explicit callable; missing, duplicate, unregistered and schema-mismatched bindings fail closed. Bindings are immutable and tied to the exact `OperationRegistry` instance used to create them.
- The default operation registry and default adapter registry remain empty. No file, process, browser, UI, network or ERP operations are enabled.
- Authenticated session framing is version 2 and MAC-binds the intended recipient as well as the sender/session/sequence/frame. Both endpoints must use v2. Key/session provisioning, Windows peer identity and real IPC remain absent.
- Output capture uses a single bounded bytearray to avoid per-fragment object amplification. Authenticated-frame decoding rejects oversize frames before deeper parsing.
- Hosted Windows CI for commit `d2e7e7d005280598bb2a02cc72df7f79e51e342a233ff65d474401b12cc3c744` passed all 12 jobs: Python 3.11, 3.12, 3.13 and 3.14, each repeated three times. This predates the static adapter-binding changes below and does not verify them.
- The in-process dispatcher remains a trusted-handler test seam: authorizer callbacks are not authenticated Guardian IPC; handler timeouts/cancellation are cooperative and cannot forcibly terminate code. The adapter registry is not a sandbox or trust boundary.
- Operational verdict remains **NOT READY** for desktop automation or real ERP access. Production worker isolation, real IPC, key custody, Windows role identity, hard cancellation/supervision, durable receipts/recovery, OS-backed target validation, owner-approved operation specs and local Windows 11 adversarial tests remain open.

Last updated: 2026-12-12
Maintained on: chatgpt-work

