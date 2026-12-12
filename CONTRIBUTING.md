# Contributing to Answerable

## Branching & Git Hygiene

Keep `main` clean. Never commit directly to `main`—create a branch off `main` for every change:

- `feat/<short-name>` — new features or capabilities
- `fix/<short-name>` — bug fixes
- `security/<short-name>` — security patches or privacy fixes
- `docs/<short-name>` — documentation, spec, or example updates

Commit focused changes with clear messages to your branch first, and confirm before merging any branch into `main`.

## PR & Doc Quality (Dogfooding)

Before merging, run Answerable ([skills/answerable/SKILL.md](skills/answerable/SKILL.md)) on your PR description and any modified docs to catch AI tells and verify every claim against `git diff`.

## Privacy

- **Never commit `.answerable/sessions/`** — it holds raw local defense answers that may contain private context.
- `.answerable/receipts.json` (hashes and statuses only) is `.gitignore`d by default; only commit it in repos where CI gating is enabled.
