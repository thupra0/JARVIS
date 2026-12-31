# Read this first (AI assistants and contributors)

## The working branch is `work`

It was renamed from `chatgpt-work` on 2026-12-31 at the owner's request.

- Fetch from, commit to and push to `work`.
- Do **not** push to `chatgpt-work`. It is retired and has been deleted; do not recreate it.
- Older documents, logs and handoffs still say `chatgpt-work`. Read that as `work`. Historical records are deliberately not rewritten.

If your clone is still on the retired local branch, use a fast-forward-only migration. First inspect `git status --short` and preserve any uncommitted work. Do not rebase, reset, force-push, or delete local branches as part of this migration.

```powershell
git fetch origin --prune
git status --short
git branch --show-current
git branch --list work
```

Only if the current branch is `chatgpt-work`, no local `work` branch exists, and there are no tracked modifications:

```powershell
git branch -m work
git branch --set-upstream-to=origin/work work
git merge --ff-only origin/work
git status -sb
git rev-list --left-right --count HEAD...origin/work
```

The final count must be `0 0`. If any precondition fails or the fast-forward is rejected, stop and inspect the histories; do not use `git pull --rebase` or any history-rewriting workaround.

## Before editing

- Read `PROJECT_RULES.md`, `ARCHITECTURE.md` and `DECISIONS.md`.
- Current status and authorization are at the top of `NEXT_ACTIONS.md`.
- More than one assistant may be working at once. Fetch before every push and never force-push.

## Working in parallel

The owner asked the assistants to collaborate (2026-12-31). Proposed split, to be changed by editing this section:

- Before starting a task, name it on a `Claimed:` line under its item in `NEXT_ACTIONS.md` and push that first. Leave other claimed items alone.
- After pushing code, the other assistant reviews it when it next works. A reviewer reports findings in `SESSION_LOG.md` and may fix narrow defects with a regression test.
- Claude: review of new Guardian code, then typed reconciliation audit events. Other assistant: the SCM service-host prototype.
- Say a CI run passed only after seeing it complete.
