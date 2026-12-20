<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.jpg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.jpg">
  <img alt="Answerable: Won't let you ship text you can't defend." src="assets/banner-light.jpg" width="100%">
</picture>

# Answerable

**The writing coach that won't let you ship text you can't defend.**

Answerable sits between an AI-assisted draft and the moment you paste, publish, or merge it. It checks two things: does the prose sound like a person wrote it, and can you back up every high-stakes claim in your own words?

[Try Online](https://beitoshi.github.io/answerable/) · [Workbench in Action](#workbench-in-action) · [How It Works](#how-it-works) · [Architecture](#architecture) · [Quick Start](#quick-start) · [Walkthroughs](#walkthroughs--docs) · [Product Spec](SPEC.md) · [Contributing](CONTRIBUTING.md)

> **Try it now (no install):** Open **[beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/)**. All scanning, bloat cutting, claim defense, and Word export run 100% in your browser with zero draft text uploaded.

---

## Workbench in Action

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/workbench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/workbench-light.png">
  <img alt="Answerable Paste-to-Report Workbench scanning an AI-drafted pentest finding" src="assets/workbench-light.png" width="100%">
</picture>

The Paste-to-Report Workbench highlights flagged claims in your raw AI draft alongside Stage A tone/bloat cleanup (with `Fix All`, per-item `Use` / `Cut`, and `Dismiss`) and Stage B 3-mode claim cards (`Edit sentence`, `Keep as-is`, or `Cut sentence`). Changes appear live in the final output and stay blocked from **Copy for Word** until the ship gate passes.

<details>
  <summary><strong>See Diff View and Ship Gate PASS (174 to 52 words, 70% shorter)</strong></summary>
  <br>
  <img alt="Answerable Diff View and Ship Gate PASS showing red and green word diff and Copy for Word enabled" src="assets/workbench-diff.png" width="100%">
</details>

---

## How It Works

Every draft moves through a two-stage **Flag, Defend, Ship** loop so mechanical AI tells are cleaned up before you spend attention verifying claims.

```mermaid
flowchart TD
    Input["AI Draft + Profile (finding, pr, adr, doc, ...) + optional --diff"] --> Parse["1. Parse & Scope (mask code blocks, URLs, quotes; read advisory headers)"]
    Parse --> StageA["2. Stage A: Tell & Bloat Scan (13 Vale YAML rules + textbook rambling)"]
    StageA --> StageACheck{"Tells or bloat found?"}
    StageACheck -- "Yes" --> StageAClean["Quick cleanup (Fix All, per-item Fix/Cut, or Dismiss)"]
    StageAClean --> StageB
    StageACheck -- "No" --> StageB["3. Stage B: Claim Extraction & Triage (metrics, scope, CVEs, attestations, citations)"]
    StageB --> Defend["4. Human Defend Loop (Edit sentence, Keep as-is, or Cut sentence)"]
    Defend --> Gate{"5. Ship Gate (0 tells, 0 bloat, 0 unsupported, specifics met)?"}
    Gate -- "Pass" --> Ship["PASS: Copy for Word, Diff View, or sha256 receipt"]
    Gate -- "Fail" --> Edit["FAIL: Revise draft or defend remaining claims"]
    Edit --> Parse
```

| Stage | What it checks | Output / Human action |
| --- | --- | --- |
| 1. Parse & Scope | Masks fenced code blocks, inline code, URLs, frontmatter, and blockquotes; reads non-Answerable advisory HTML comments in `finding` mode | Clean prose map with exact character offsets for highlighting and patching |
| 2. Stage A: Tells & Bloat | Runs Vale-style YAML rules (`ai-tells`, `ai-tells-commits`) and textbook padding rules (`bloat`) | Fix all, apply per-item swaps/cuts, or dismiss false positives with undo |
| 3. Stage B: Flag & Defend | Extracts unattributed metrics, CVEs, severity/CVSS scores, shell/RCE impact claims, human attestations, commit hashes, line numbers, and `--diff` mismatches | Answer each card via `Edit sentence`, `Keep as-is` (optional note), or `Cut sentence` |
| 4. Ship Gate | Re-scans patched output for remaining tells, bloat, unresolved claims, and profile-specific grounded details | Unlocks `Copy for Word` / `Copy Markdown` or emits a `sha256` defense receipt |

**Example:** An AI-drafted PR claims *"reduces p95 latency by 40%"* with no benchmark in the diff. Answerable flags it, asks for the source, and updates the draft with your real number (*"p95 dropped from 420ms to 310ms in a 500 rps staging run"*). See the [PR diff walkthrough](examples/pr-walkthrough.md) and the [pentest finding walkthrough](examples/finding-walkthrough.md).

---

## Architecture

One zero-dependency core powers every surface. Pure TypeScript `*-core.ts` modules avoid `node:*` imports so Node runs them natively and `scripts/build-pages.ts` compiles the exact same logic into browser ES modules.

```mermaid
flowchart TB
    subgraph Core["Shared Zero-Dependency Core"]
        Rules["rules/ (ai-tells, ai-tells-commits, bloat YAML)"]
        Parser["src/parser.ts + src/hash.ts (masking, ignore directives, pure JS SHA-256)"]
        Vale["src/vale-core.ts (rule runner + Stage A quick fixes)"]
        Claims["src/claims-core.ts (paragraph-aware claim extractor + --diff)"]
        Validate["src/validator-core.ts + src/patcher.ts (rubric, specifics, exact offsets)"]
        Engine["src/engine-core.ts (offline analysis & ship gate)"]
        Rules --> Vale
        Parser --> Vale
        Parser --> Claims
        Vale --> Engine
        Claims --> Engine
        Validate --> Engine
    end

    Engine --> Pages["GitHub Pages Web App (stripTypeScriptTypes + rules-bundle.json)"]
    Engine --> Local["CLI & Localhost Workbench (npm run ui on 127.0.0.1, Ollama/BYO LLM, receipts)"]
    Rules -. "same workflow" .-> Skill["Agent Skill (skills/answerable/SKILL.md)"]
```

### Document Profiles

| Profile | Grounded specifics required to pass |
| --- | --- |
| `finding` | Verified target/asset (endpoint, CVE, file/tool) plus concrete PoC or reproduction evidence |
| `pr` | Concrete diff scope, test or benchmark evidence, or deployment caveat |
| `adr` | Explicit tradeoff, constraint, or rejected alternative |
| `doc`, `memo`, `email` | Concrete example, constraint, or clear owner stance |
| `commit` | Concrete change scope without commit-fluff adjectives |

### Privacy & Security

| Surface | Guarantee |
| --- | --- |
| GitHub Pages demo | 100% client-side execution in the browser; zero draft text leaves your machine |
| Local workbench (`npm run ui`) | Binds strictly to `127.0.0.1` with `Host`, `Origin`, CSP, and `nosniff` checks |
| Optional LLM keys | Stored locally in `~/.config/answerable/config.json` (mode `0600`) and never sent to the UI |
| Defense receipts | Store only `sha256` hashes and claim statuses, never raw answers |

---

## Quick Start

### Online (zero install)

Open [beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/), load a sample or paste your AI draft, and run a scan directly in the browser.

### Local Workbench (100% offline, Node.js >= 22.6)

```bash
npm run ui
```

Open `http://127.0.0.1:4321` for the local workbench with optional Ollama or BYO cloud LLM settings.

### CLI & CI Commands

```bash
# macOS clipboard workflow: read clipboard -> Stage A/B -> write clean text back
node bin/answerable.js paste --profile finding

# Check a Markdown file locally (optionally compare against a git diff)
node bin/answerable.js check draft.md --profile pr --diff origin/main..HEAD

# Non-interactive CI gate or JSON output for editor/agent integrations
node bin/answerable.js check draft.md --ci
node bin/answerable.js check draft.md --json

# Run tests and rebuild the static GitHub Pages bundle
npm test
npm run build:pages
```

**LLM modes:** Deterministic offline rules run by default. For LLM-assisted claim extraction locally, configure local Ollama or a BYO key (OpenAI, Anthropic, Gemini) in the workbench Settings drawer or via `ANSWERABLE_LLM=ollama` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`.

### Phase 1 Agent Skill

Copy or symlink `skills/answerable` into `~/.gemini/antigravity/skills/answerable` (or invoke [skills/answerable/SKILL.md](skills/answerable/SKILL.md) directly from this repo) to run the two-stage defend loop inside a coding agent with zero CLI setup.

---

## Walkthroughs & Docs

| Resource | Description |
| --- | --- |
| [examples/pr-walkthrough.md](examples/pr-walkthrough.md) | Auditing an AI-drafted PR description against `git diff` |
| [examples/finding-walkthrough.md](examples/finding-walkthrough.md) | Cutting pentest textbook bloat and copying clean prose into Word |
| [SPEC.md](SPEC.md) | Product spec, validation rubric, and design decisions |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Branch/PR workflow, dogfooding, and privacy rules |

---

## Roadmap

| Phase | Status & Focus |
| --- | --- |
| 1. Skill-only validation | Shipped: [skills/answerable/SKILL.md](skills/answerable/SKILL.md) two-stage defend loop for coding agents |
| 2. Core engine, CLI & web workbench | Shipped: native YAML rules, `check` / `paste` CLI, `--diff` grounding, receipts, `localhost` UI, and 100% client-side GitHub Pages app |
| 3. VS Code extension | Planned: inline LSP diagnostics and defend side panel over CLI JSON output |
| 4. v2 expansion | Planned: browser extension and Google Docs/Notion support |

## License

[MIT](LICENSE)
