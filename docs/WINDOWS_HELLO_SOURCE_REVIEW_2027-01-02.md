# Windows Hello verifier source review — 2027-01-02

## Scope and exact snapshot

Read-only source review of the Windows Hello implementation and its immediate validation boundary, followed by one contract-documentation clarification.

- Repository: `thupra0/JARVIS`
- Review base: Windows Hello PR #41 head `1a7b22edb4c84e8534f4ec657c0cf10407b3efa89aa8defe21bc912c0a37968c`
- Follow-up branch: `chatgpt/windows-hello-py315-review-2027-01-02`
- Files inspected:
  - `guardian/windows_hello.py`
  - `guardian/windows_identity.py` (CNG verifier and public-key blob validator)
  - `tests/test_guardian_windows_hello.py`
  - `docs/WINDOWS_HELLO_AUTHENTICATION.md`
  - `docs/WINDOWS_HELLO_BROKER_DESIGN.md`
  - `.github/workflows/guardian-policy-tests.yml`
  - `PROJECT_RULES.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `NEXT_ACTIONS.md`, `OWNER_REVIEW.md`

## Findings

### F-01 — Broker deadline is not enforced by the provider (availability / integration contract)

**Location:** `guardian/windows_hello.py`, `WindowsHelloAssertionBroker.request_signature` and `WindowsHelloHumanAuthorizationProvider._authorize`.

The provider passes an absolute `deadline_monotonic_ns` to the broker and rejects a signature returned after challenge expiry. However, the synchronous provider call itself does not impose a timeout. A broker implementation that blocks forever can retain the process-wide `_authorization_lock` indefinitely, denying every later Windows Hello authorization attempt in that process. This is not a signature-verification bypass, but it is an authentication-availability failure.

**Disposition:** clarified the broker protocol contract: the broker must enforce the absolute deadline at its IPC/request boundary, and the Guardian process supervisor must terminate/restart an unresponsive broker. The current repository has no broker or process-supervisor integration for this path, so this remains a production blocker. The existing late-return test verifies that expired assertions are denied; it does not prove that a hung broker is bounded.

### F-02 — No source-level authorization bypass found in reviewed verifier core

The reviewed implementation:
- binds a 256-bit nonce and purpose/runtime/epoch/recovery/request context into a domain-separated payload;
- limits challenge validity to 60 seconds and consumes challenges once;
- requires the durable attempt guard before credential access or prompting;
- matches both challenge and credential identifiers;
- verifies RSA-2048 / exponent-65537 public blobs and RSA PKCS#1 v1.5/SHA-256 using Windows CNG;
- rejects malformed keys, expired responses, mismatched identifiers, broker/storage/limiter errors and invalid signatures.

This is a bounded source review, not an exhaustive repository audit or an independent human security review. It does not establish that the broker, credential store, attempt guard, package identity, IPC, UI or typed-phrase input is trustworthy.

### F-02 — Typed confirmation phrase is trusted to the broker, not independently proven (security boundary)

**Location:** `guardian/windows_hello.py`, `WindowsHelloAssertionBroker.request_signature` and `WindowsHelloHumanAuthorizationProvider._authorize`.

The signed payload includes the constant `DISENGAGE JARVIS`, and the provider passes that string to the broker. But the signature proves only that the enrolled Windows Hello key signed the challenge after Windows Hello user verification. It does **not** prove that the person actually typed the phrase. The Guardian verifier receives no independent trusted-input evidence; a broker that ignores `required_phrase` can still return a valid signature and the provider will approve it.

**Disposition:** this is an explicit trust boundary, not a verifier bug that can be fixed by checking the challenge bytes. A production broker must provide a defensible trusted display/input path against the accepted same-user malware threat model. If that cannot be established, remove the typed-phrase requirement as an asserted security factor and require a different owner-approved confirmation mechanism. No protected DISENGAGE path may be enabled based only on the current broker port contract.

## Residual production gates

- Implement and adversarially validate the interactive AppContainer broker and its bounded IPC deadline/cancellation.
- Implement owner-present credential enrollment, protected public-key storage, revocation and re-enrollment.
- Implement a durable atomic cross-process attempt limiter.
- Establish trusted display and typed-phrase input against the accepted same-user attacker threat model.
- Integrate Session 0 Guardian with the interactive broker and process supervision.
- Complete actual Windows Hello PIN/biometric, cancellation, unavailable-device and recovery acceptance on the owner's Windows 11 machine.
- Obtain the required independent human security review.

## Validation boundary

Final review-head hosted Windows run [53285592149](https://github.com/thupra0/JARVIS/actions/runs/53285592149) passed **16/16 jobs** across Python 3.11–3.15 × 3 plus hosted inventory. All three Python 3.15 jobs ran CPython **3.15.3**, passed compileall, the 1,005-test full suite, the Windows CNG RSA PKCS#1 v1.5/SHA-256 sign/verify/tamper test, Job Object harnesses, AppContainer probes and native SCM host self-tests. Inspected logs from all three Python 3.15 jobs confirm 1,005 tests per run. Full-history Gitleaks [53285592100](https://github.com/thupra0/JARVIS/actions/runs/53285592100) passed on the final review-head snapshot: **3,433 commits scanned, no leaks found**. This is hosted Windows CI, not owner Windows 11 acceptance.

No local tests were run by the assistant. No service was installed, no elevation or machine-security changes occurred, no credentials were provisioned, no protected action was enabled, and no branch was merged. PR #41 and PR #42 remain draft/unmerged; `main` and `work` remain untouched.


---

## F-03 — Broker IPC transport requires an explicit supported cross-boundary proof (2027-01-02)

The earlier broker design proposed a Session 0 Guardian service ↔ interactive AppContainer named pipe. Microsoft's documentation is nuanced: Win32 CreateNamedPipe describes AppContainer same-app restrictions, while UWP IPC documentation permits cross-package named-pipe sharing under named-object ACL rules. The current JARVIS code has not demonstrated this exact topology on Windows 11. Do not treat the existing pipe primitives as acceptance evidence.

A stronger documented candidate is an AppContainer packaged client calling a Win32 NT-service RPC endpoint. Microsoft documents package-SID ACLs for RPC endpoints and provides a CustomCapability sample that demonstrates RPC to an NT service. For JARVIS, investigate an isolated `ncalrpc` interface with package-SID interface ACL and a strict RPC security callback that verifies the actual protocol sequence and impersonated client token. Do not rely on endpoint DACL alone or mix unrelated RPC interfaces into the same process.

F-03 is a design/acceptance blocker, not a confirmed exploit. No transport code or Windows runtime acceptance has been performed. The research and candidate security contract are in `docs/WINDOWS_HELLO_PRODUCTION_RESEARCH_2027-01-02.md`.
