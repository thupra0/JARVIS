# Read this first (AI assistants and contributors)

## The working branch is `work`

It was renamed from `chatgpt-work` on 2026-12-31 at the owner's request.

- Fetch from, commit to and push to `work`.
- Do **not** push to `chatgpt-work`. It is retired and waiting for the owner to delete it.
- Older documents, logs and handoffs still say `chatgpt-work`. Read that as `work`. Historical records are deliberately not rewritten.

If your clone is still on the old branch (this keeps unpushed commits):

```sh
git fetch origin
git switch chatgpt-work
git branch -m work
git branch --set-upstream-to=origin/work
git pull --rebase
```

## Before editing

- Read `PROJECT_RULES.md`, `ARCHITECTURE.md` and `DECISIONS.md`.
- Current status and authorization are at the top of `NEXT_ACTIONS.md`.
- More than one assistant may be working at once. Fetch before every push and never force-push.
