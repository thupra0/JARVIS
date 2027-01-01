# Guardian Session 0 Launch Guard — 2027-01-01

## Scope and finding

A review of the open historical PRs found that the current `work` AppContainer launch path did not explicitly reject a Session 0 caller. The pipe factory and Guardian IPC service constructor also accepted an Executor target session ID of zero. Because `CreateProcessW` inherits the caller's session, a Guardian service running in Session 0 must not use this launcher to claim it has created an interactive desktop Executor.

This review was static against `work` at `42f62eb04356b9b72ccf9e262605074920e19e48bc2cb032c6fec1a5b2d86a5c`. No local Windows runtime was available.

## Changes on the isolated PR branch

Branch: `chatgpt/guardian-session0-boundary-2027-01-01`  
PR: [#29](https://github.com/thupra0/JARVIS/pull/29)  
Source commit: `651feeecd648d9c846140c140fa5e71aeb977e1da30ac7b9a867e6c3dd3263e1`; final test commit: `df98f64a2da139abba4335e99ffca3a367e93b11ace892084d4a2aa23e44a606`.

- Added pure `guardian/session_policy.py` helpers that reject Session 0 and require the launched worker to remain in the expected interactive session.
- Exposed a Windows API wrapper for reading the current process session ID.
- The AppContainer supervisor now rejects a Session 0 creator before profile/temp-directory/process work, binds the expected identity to the creator session, queries the child session from its retained process handle and verifies it before resuming the primary thread.
- The Guardian pipe factory rejects Session 0 targets before creating a pipe.
- The Guardian IPC service constructor rejects an Executor expectation with Session 0.
- Added 12 pure/static/synthetic regression tests. No real service or process was launched on the owner's machine.

## Exact files changed

- `guardian/session_policy.py` (new)
- `guardian/windows_identity.py`
- `guardian/windows_job.py`
- `guardian/windows_ipc.py`
- `guardian/windows_ipc_service.py`
- `tests/test_guardian_session_launch_boundary.py` (new)

## Hosted validation

- Safety-core run [53109655241](https://github.com/thupra0/JARVIS/actions/runs/53109655241): **12/12 Windows jobs passed**, Python 3.11–3.14 with three repetitions each.
- The inspected Python 3.13 run 2/3 job passed **995 full-suite tests**, including all 11 new session-boundary tests.
- Repository compile, Job Object harnesses, AppContainer identity/process-object probes, native SCM callback self-tests and integrated AppContainer launch probe passed in that job.
- Full-history secret scan [53109655207](https://github.com/thupra0/JARVIS/actions/runs/53109655207): passed.

No local tests were run. These are hosted Windows Server results, not owner-laptop Windows 11 acceptance.

## Security boundary and remaining gates

This change deliberately does **not** implement a Session 0-to-interactive-session broker. A Guardian service in Session 0 now fails closed on this CreateProcessW path. A separately designed and owner-approved interactive launcher remains necessary before a real service can start a desktop Executor.

Still open: installed SCM composition, actual cross-session IPC acceptance, service/process DACL and identity provisioning, protected CNG key custody and anti-rollback anchor, durable action reconciliation, complete process/descendant evidence, trusted human authentication, owner Windows 11 acceptance and independent human security review.

PR #29 remains a draft and is not merged. `main` is unchanged. Guardian remains **NOT PRODUCTION-READY** and protected actions remain disabled.
