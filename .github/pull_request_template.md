## Change summary

Describe the problem and the exact change. Link the relevant task or design decision.

## Source and scope

- Working branch:
- Reviewed base commit:
- Files changed:
- Is this implementation, tests, documentation, or an experiment plan?

## Safety impact

- [ ] No Guardian authority or emergency-state semantics changed.
- [ ] No authentication, IPC, process-launch, persistence, or shutdown-verification boundary changed.
- [ ] No browser/ERP integration or real school data access added.
- [ ] Any changed security boundary is documented and independently reviewed.
- [ ] No secret, credential, private user data, or machine-specific test output added.

Explain any checked item that does not apply or any relevant residual risk.

## Verification evidence

For every command, provide the exact command and actual result. Do not report a test as passed if it was skipped, cancelled, or not run.

| Check | Command / workflow run | Result |
|---|---|---|
| Unit tests | | |
| Static checks | | |
| Security review | | |
| Platform-specific tests | | |

## Owner decisions and approval gates

List unresolved decisions and any required explicit owner approval. Documentation or planning approval does not authorize process experiments, local-machine actions, real ERP access, or production rollout.

## Rollback / failure handling

Explain how to revert the change and what happens if the new behaviour fails.

## Reviewer checklist

- [ ] Read `PROJECT_RULES.md`, `ARCHITECTURE.md`, and `DECISIONS.md`.
- [ ] Verified the exact branch/commit and changed files.
- [ ] Distinguished implemented behaviour from design-only requirements.
- [ ] Checked tests and logs rather than relying on summaries.
- [ ] Reviewed residual risks and owner gates.
- [ ] No merge to `main` without explicit owner approval.
