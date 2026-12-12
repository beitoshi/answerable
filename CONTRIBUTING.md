# Contributing to Answerable

## Branching & PR Workflow

Keep `main` clean. Never commit or merge directly to `main` locally. For every change:

1. **Branch off `main`:**
   - `feat/<short-name>`: new features or capabilities
   - `fix/<short-name>`: bug fixes
   - `security/<short-name>`: security patches or privacy fixes
   - `docs/<short-name>`: documentation, spec, or example updates
2. **Commit & push:** Commit focused changes with clear messages to your branch and push the branch to `origin`.
3. **Open a Pull Request:** Target `main` with a concise PR description checked against `git diff`.
4. **Confirm & merge:** Wait for review/confirmation before merging the PR into `main`, then delete the merged branch.

## PR & Doc Quality (Dogfooding)

Before merging, run Answerable ([skills/answerable/SKILL.md](skills/answerable/SKILL.md) or `node bin/answerable.js check`) on your PR description and any modified docs to catch AI tells, textbook bloat, and unverified claims against `git diff`.

## Privacy

- **Never commit `.answerable/sessions/`:** It holds raw local defense answers that may contain private context.
- `.answerable/receipts.json` (hashes and statuses only) is `.gitignore`d by default; only commit it in repos where CI gating is enabled.
