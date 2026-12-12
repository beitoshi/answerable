<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.jpg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.jpg">
  <img alt="Answerable: Won't let you ship text you can't defend." src="assets/banner-light.jpg" width="100%">
</picture>

# Answerable

**The writing coach that won't let you ship text you can't defend.**

Answerable runs on an AI-assisted draft before you ship it. It checks for recognizable AI phrasing, asks you to back up high-stakes claims in your own words, and makes sure the text includes specifics an AI could not invent.

> **Example:** An AI-drafted PR claims *"reduces p95 latency by 40%"* with no benchmark in the diff. Answerable flags it, asks for the source, and updates the draft with your real number (*"p95 dropped from 420ms to 310ms in a 500 rps staging run"*). See the [full PR walkthrough](examples/pr-walkthrough.md).

- **Product Spec:** [SPEC.md](SPEC.md)
- **Phase 1 Agent Skill Prototype:** [skills/answerable/SKILL.md](skills/answerable/SKILL.md)
- **Example Walkthroughs:** [PR diff audit](examples/pr-walkthrough.md) · [Pentest finding (Word report)](examples/finding-walkthrough.md)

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

| Phase | Focus |
| --- | --- |
| 1. Skill-only validation | Test the defend loop via [skills/answerable/SKILL.md](skills/answerable/SKILL.md) |
| 2. CLI core & CI gate (MVP) | Single-binary `answerable check` with a native YAML subset runner bundling MIT-licensed [`tbhb/vale-ai-tells`](https://github.com/tbhb/vale-ai-tells), `--diff` grounding, claim caching, and content-hashed receipts |
| 3. VS Code extension | Inline LSP diagnostics and defend side panel over the CLI's JSON output |
| 4. v2 expansion | Browser extension and Google Docs/Notion support |

## License

[MIT](LICENSE)
