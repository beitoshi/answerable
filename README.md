<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.jpg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.jpg">
  <img alt="Answerable: Won't let you ship text you can't defend." src="assets/banner-light.jpg" width="100%">
</picture>

# Answerable

**The writing coach that won't let you ship text you can't defend.**

Answerable runs on an AI-assisted draft before you ship it. It checks for recognizable AI phrasing, asks you to back up high-stakes claims in your own words, and makes sure the text includes specifics an AI could not invent.

> **Example:** An AI-drafted PR claims *"reduces p95 latency by 40%"* with no benchmark in the diff. Answerable flags it, asks for the source, and updates the draft with your real number (*"p95 dropped from 420ms to 310ms in a 500 rps staging run"*). See the [full PR walkthrough](examples/pr-walkthrough.md).

- **Try Online:** [beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/) (runs 100% in your browser, zero text uploaded)
- **Product Spec:** [SPEC.md](SPEC.md)
- **Phase 1 Agent Skill:** [skills/answerable/SKILL.md](skills/answerable/SKILL.md)
- **Example Walkthroughs:** [PR diff audit](examples/pr-walkthrough.md) · [Pentest finding (Word report)](examples/finding-walkthrough.md)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Quick Start (Online, CLI & Local Paste-to-Word Workbench)

- **Online Demo:** Open [beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/) to use the Paste-to-Word Workbench with no install. All scanning, bloat cutting, claim checks, and Word export run entirely in your browser.

For local CLI, Ollama, or CI gating, Answerable requires **Node.js `>= 22.6`** (zero external runtime dependencies; tested on Node 26).

### 1. Local Paste-to-Word Workbench (100% offline)

```bash
npm run ui
```

Open `http://127.0.0.1:4321` to paste raw AI output (such as a pentest finding), trim AI tells and textbook bloat, defend highlighted claims, and click **Copy for Word** for clean rich-text output.

### 2. CLI Commands

```bash
# macOS clipboard workflow: read clipboard -> Stage A/B -> write clean text back to clipboard
node bin/answerable.js paste --profile finding

# Check a Markdown file locally (or pass --diff origin/main..HEAD)
node bin/answerable.js check draft.md --profile pr --diff origin/main..HEAD

# Non-interactive CI gate or JSON output for editor/agent integrations
node bin/answerable.js check draft.md --ci
node bin/answerable.js check draft.md --json

# Run the built-in test suite
npm test
```

**LLM modes:** Answerable works offline out of the box using deterministic YAML rules and heuristics. For LLM-assisted claim extraction, set `ANSWERABLE_LLM=ollama` (local Ollama) or provide `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`.

---

## Try the Phase 1 Prototype

Phase 1 validates the core **flag → defend → ship** loop with zero CLI setup using the Agent Skill (`SKILL.md`).

Verified in Antigravity (copy or symlink `skills/answerable` into `~/.gemini/antigravity/skills/answerable`, or run it directly from this repo); other `SKILL.md`-compatible agents should work similarly but are not yet tested. Ask the agent to review a PR description or doc with Answerable before shipping.

**What we are validating (Gate 1, tracked manually):**
- Writers answer the defend prompts without skipping
- Prompts lead to real edits rather than rubber-stamping
- Voluntary reuse on a second draft

---

## Roadmap

| Phase | Status & Focus |
| --- | --- |
| 1. Skill-only validation | Shipped: [skills/answerable/SKILL.md](skills/answerable/SKILL.md) for testing the two-stage defend loop in coding agents |
| 2. CLI core & local workbench | Implemented on `main`: native YAML `ai-tells` + bloat runner, `check` / `paste` CLI, `--diff` grounding, receipts, and `localhost` Paste-to-Word UI |
| 3. VS Code extension | Planned: inline LSP diagnostics and defend side panel over the CLI's JSON output |
| 4. v2 expansion | Planned: browser extension and Google Docs/Notion support |

## License

[MIT](LICENSE)
