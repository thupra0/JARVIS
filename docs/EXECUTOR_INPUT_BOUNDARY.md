# JARVIS — Executor Input and Windows Path Security Boundary

- Status: proposed design specification; not implemented
- Branch: `chatgpt-work`
- Date: 2026-12-08
- Applies to: future Executor file, process-launch and browser-adapter requests
- Authority: `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`

## 1. Security rule

Every value received from Core, an AI model, a browser page, a document, a clipboard, a UI event or an IPC client is untrusted input. Guardian authorization must bind a validated, canonical operation object, not the original raw strings.

The safe sequence is:

1. Parse a versioned, bounded request into a typed schema.
2. Reject unknown fields, ambiguous encodings and unsupported operation types.
3. Normalize and validate every path, URL, argument, environment value and working directory.
4. Resolve filesystem objects using handles and verify their final identity and policy.
5. Construct one immutable canonical action description.
6. Compute the authorization digest over that canonical description.
7. Ask Guardian to authorize that exact digest and operation.
8. Execute using the same validated handles/arguments; do not re-resolve attacker-controlled strings after authorization.

A changed argument or target is a new action and requires a new authorization. Raw shell strings and arbitrary scripts are not an acceptable generic action schema.

## 2. File path policy

### 2.1 Default allowlist

- File operations are denied unless the target is inside an owner-configured, operation-specific root.
- Read, create, overwrite, rename and delete are separate capabilities. Permission to read a path does not imply permission to modify it.
- Do not use a string-prefix check as the containment test. For example, `C:\Users\Owner\Documents-Evil` is not inside `C:\Users\Owner\Documents`.
- Use Windows handle-based resolution and compare the final volume/file identity and resolved path against the approved root.
- The allowlist must be configured by the human owner, not supplied by Core or page content.

### 2.2 Reject ambiguous and remote namespaces by default

Reject unless a narrowly scoped feature is separately designed and approved:

- UNC paths (`\\server\share`) and extended UNC paths (`\\?\UNC\...`).
- Device namespaces and device paths, including `\\.\`, `\??\` and `\\?\GLOBALROOT`.
- Volume/device paths and raw disk/device targets.
- Network drives, mapped shares and WebDAV-backed locations.
- Alternate data streams (ADS), such as `file.txt:stream`; a colon is allowed only as the drive-letter separator in a validated drive-absolute path.
- Embedded NULs, control characters, malformed Unicode and paths with ambiguous separators.
- Relative paths until they have been resolved against a fixed, trusted working root; reject traversal that escapes that root.

UNC access is denied by default because merely accessing a remote share can disclose Windows authentication material (for example, through NTLM challenge-response) and because remote content is outside the local-file trust boundary.

### 2.3 Reparse points, links and path races

- Inspect each path component without following reparse points; reject symlinks, junctions, mount points and unknown reparse tags by default.
- For existing files, open the object first with the required access and safe sharing flags, then obtain its final path and file identity from the handle. Do not validate a string and later reopen it by name.
- For writes to existing files, inspect link count and reject hard-linked files unless a specific safe use case is designed. A hard link can expose an object whose other name is outside the approved root.
- For new files, operate relative to a verified parent directory where supported, use create-new semantics, and do not follow a reparse point inserted after validation.
- Keep the handle used for validation and the handle used for the operation identical. If the API forces a reopen, revalidate identity immediately and fail closed on any mismatch.
- Reject 8.3 aliases or resolve them to the canonical long path and verify the same file identity. Do not rely on display spelling alone.
- Reject trailing-dot/trailing-space ambiguity and reserved DOS device names (including reserved names with extensions) before filesystem access.

A generic `Path.resolve()` or string normalization is not sufficient proof against reparse-point or TOCTOU attacks.

## 3. Process launch schema

A process request must be structured, not a shell command:

- Absolute executable path from an owner-approved executable allowlist.
- Argument vector as a bounded array of individual strings.
- Explicit working directory under an approved root.
- Explicit environment-variable allowlist and bounded values.
- Explicit timeout, output limits and child-process policy.
- A stable operation ID and canonical parameter digest.

Use the Windows process-creation API with the executable path supplied separately from the command-line string (for example, `lpApplicationName` with `CreateProcessW`). Build the command line with a tested Windows argument-quoting routine and test it against the target program's actual parser. Windows command-line parsing is not universally identical across applications.

- Do not invoke `cmd.exe /c`, PowerShell `-Command`, WSH, arbitrary Python, or another interpreter as a generic escape hatch.
- Interpreter/script execution requires a separate narrow capability, a fixed trusted interpreter path, a fixed script path, explicit argument schema and integrity validation of the script.
- Never concatenate untrusted strings into shell text.
- Reject executable paths on network shares, removable media or untrusted writable directories by default.
- Use a controlled working directory and environment; do not inherit arbitrary caller-controlled environment variables.
- Process creation must go through Guardian's single approved launch path and the separately gated Job Object/process-supervision design. This document does not authorize launching processes.

## 4. Python and DLL loading

When a future Python worker is approved:

- Launch the verified absolute Python executable, not a bare `python.exe` resolved through an untrusted PATH.
- Use Python isolated mode (`-I`) where compatible. It ignores Python environment variables, disables user-site packages and enables safe-path behaviour; still review the worker's import requirements.
- Use a controlled current working directory and explicit minimal environment.
- Do not import code from the current directory, writable user directories or untrusted project artifacts.
- On Windows, configure DLL search to trusted locations using appropriate safe DLL-directory APIs. Do not rely on the current directory or PATH for DLL resolution.
- Pin and review third-party dependencies before introducing them. The current pure Guardian test suite uses only the Python standard library; a dependency lockfile is not required solely for that suite.

Python isolated mode does not by itself secure native DLL loading, process handles, IPC or filesystem access. Those boundaries require their own controls.

## 5. Browser and URL inputs

- Browser navigation is a separate capability and must use exact owner-configured HTTPS origins.
- Reject userinfo, malformed IDNs, ambiguous IP literals, loopback/private/link-local/metadata destinations and unsupported schemes unless explicitly required and reviewed.
- Validate every redirect hop and final origin; validate download origins separately.
- A GET request is not inherently side-effect-free. Treat navigation, downloads and form actions according to their actual semantics.
- Browser page content is untrusted data and cannot authorize a new origin, action, file path or command.
- Keep the browser profile, cookies and credential storage outside Core prompts, model requests and logs.
- Real ERP access remains prohibited until the separate pilot gates are approved.

## 6. Canonical action digest

The canonical action representation must include at least:

- protocol/schema version;
- authenticated requester role and Executor instance identity;
- operation identifier and operation-specific capability;
- normalized final target identity (volume/file ID or validated URL origin/path);
- exact argument vector or structured parameters;
- working directory and allowlisted environment;
- resource/time limits;
- state epoch and request ID.

Canonical serialization must be deterministic, reject duplicate/unknown fields and distinguish null, empty and absent values. Hash only after validation. Guardian must independently recompute or verify the canonical digest; it must not trust a digest supplied by Core.

## 7. Minimum test matrix before enabling an operation

- UNC, extended UNC, mapped network drive and WebDAV path rejection.
- Device namespace, GLOBALROOT and raw device path rejection.
- ADS, reserved DOS names, trailing dots/spaces and malformed Unicode rejection.
- Relative traversal and prefix-confusion rejection.
- Symlink, junction, mount point and unknown reparse tag rejection.
- Hard-link write rejection or verified policy.
- 8.3 alias normalization and identity equivalence.
- Reparse-point swap and path replacement between validation and use.
- Argument strings containing spaces, quotes, backslashes, percent signs, ampersands, pipes, parentheses and Unicode.
- Environment-variable and working-directory injection.
- Executable replacement and DLL search-path hijack attempts.
- Python current-directory/module shadowing and user-site package injection.
- Browser redirects, IDN confusion, private-address resolution and side-effecting GET fixtures.
- Canonical digest changes whenever any target or argument changes.

## 8. Owner and implementation gates

This document does not choose the same-user attacker scope, Guardian privilege model, IPC transport, or human authentication UX. Resolve those in `OWNER_REVIEW.md` and `DECISIONS.md`. The path/launch rules above are a proposed deny-by-default baseline; review them before implementing Executor. No production Executor, browser adapter, process launcher or local Windows experiment is authorized by this document.
