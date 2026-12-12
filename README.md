# Answerable

**The writing coach that won't let you ship text you can't defend.**

Answerable sits between an AI-assisted draft and the moment you send, merge, or publish it. Existing tools only check *tone* (rewriting AI tells). Answerable checks both **tone** and **understanding**—making sure you can back up every high-stakes claim in your own words and add specifics an AI could not invent.

- **Product Spec:** [SPEC.md](SPEC.md)
- **Phase 1 Agent Skill Prototype:** [skills/answerable/SKILL.md](skills/answerable/SKILL.md)

---

## Try the Phase 1 Prototype

Phase 1 validates the core **flag → defend → ship** loop with zero CLI setup using the Agent Skill (`SKILL.md`).

Copy or symlink `skills/answerable` into your coding agent's skills directory (e.g., Claude Code, Cursor, or Antigravity), then ask the agent to review a PR description, ADR, README, or memo with Answerable before shipping.

**What we are validating (Gate 1):**
- ≥70% prompt completion without skipping
- ≥50% of runs resulting in a substantive draft edit
- Voluntary reuse on a second draft

---

## Roadmap

1. **Phase 1 — Skill-Only Validation:** Test the defend loop via [skills/answerable/SKILL.md](skills/answerable/SKILL.md).
2. **Phase 2 — CLI Core + CI Gate (MVP):** Single-binary `answerable check` with a native YAML subset runner bundling MIT-licensed [`tbhb/vale-ai-tells`](https://github.com/tbhb/vale-ai-tells), `--diff` grounding, claim caching, and content-hashed receipts.
3. **Phase 3 — VS Code Extension:** Inline LSP diagnostics and interactive defend side panel over the CLI's JSON output.
4. **Phase 4 — v2 Expansion:** Broader knowledge-worker surfaces (browser extension, Google Docs/Notion).

## License

[MIT](LICENSE)
