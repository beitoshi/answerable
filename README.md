<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.jpg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.jpg">
  <img alt="Answerable: Won't let you ship text you can't defend." src="assets/banner-light.jpg" width="100%">
</picture>

# Answerable

**The writing coach that won't let you ship text you can't defend.**

Answerable sits between an AI-assisted draft and the moment you paste, publish, or merge it. It checks two things: does the prose sound like a person wrote it, and can you back up every high-stakes claim in your own words?

[Try Online](https://beitoshi.github.io/answerable/) · [Workbench in Action](#workbench-in-action) · [How It Works](#how-it-works) · [Benchmark Scorecard](#benchmark-scorecard) · [Quick Start](#quick-start) · [Walkthroughs](#walkthroughs--docs) · [Product Spec](SPEC.md) · [Contributing](CONTRIBUTING.md)

> **Try it now (no install):** Open **[beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/)**. All scanning, bloat cutting, claim defense, and Word export run 100% in your browser with zero draft text uploaded.

---

## Workbench in Action

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/workbench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/workbench-light.png">
  <img alt="Answerable Paste-to-Report Workbench scanning an AI-drafted pentest finding" src="assets/workbench-light.png" width="100%">
</picture>

The Paste-to-Report Workbench highlights flagged claims inline alongside Stage A tone/bloat cleanup (`Fix All`, per-item `Use` / `Cut`, `Dismiss`, and `Undo`), an advisory **Clarity & Conciseness** bar, and a collapsible **Ground Truth** drawer (`git diff`, Burp/curl logs, PoC output). Stage B claim cards support `Edit sentence` (multiline), `Keep as-is` (with 1-click attestation chips), or `Cut sentence`. Changes appear live in Final Output and stay locked from **Copy for Word** until the Ship Gate passes.

<details>
  <summary><strong>See Review Changes modal (two-tier Myers word diff)</strong></summary>
  <br>
  <img alt="Answerable Review Changes modal showing inline red and green word diff with Changes only toggle and Close button" src="assets/workbench-diff.png" width="100%">
</details>

---

## How It Works

Every draft moves through a two-stage **Flag, Defend, Ship** loop so mechanical AI tells are cleaned up before you spend attention verifying claims.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/flow-light.svg">
  <img alt="Answerable two-stage Flag, Defend, Ship flow" src="assets/flow-light.svg" width="100%">
</picture>

| Stage | What it checks | Output / Human action |
| --- | --- | --- |
| 1. Parse & Scope | Linear-time `maskNonProse` masks LF/CRLF frontmatter, top-level and indented code fences, inline code, link destinations, URLs, HTML tags, comments, and blockquotes; normalizes curly apostrophes (`U+2019`) and reads advisory HTML comments in `finding` mode | Clean prose map with 1:1 character offsets for safe span-based patching |
| 2. Stage A: Tells & Bloat | Runs 15 Vale-style YAML rules (`ai-tells`, `ai-tells-commits`, `bloat`), plus advisory `clarity-core` checks (run-ons, dense paragraphs, abstract fog, redundant echoes) | Offset-based `Fix All`, per-item swaps/cuts, `Dismiss`, and `Undo` without touching code blocks, Burp traces, or URLs |
| 3. Stage B: Flag & Defend | Extracts unattributed metrics, CVEs, CVSS 3.1 vector-vs-score math mismatches, shell/RCE impact claims, vague citations, attestations, commit/line references, and entities missing from Ground Truth (`git diff`, Burp/curl logs, PoC output) | Answer each card via `Edit sentence`, `Keep as-is` (attestation chips or optional note), or `Cut sentence`; Priority 1 mismatches are never capped |
| 4. Ship Gate | Re-scans patched output for tells, bloat, injected claims, unresolved items, and profile-specific grounded details | 3-state verdict (`PASS (Defended)`, `PASS (N unverified waivers)`, or `FAIL`); unlocks **Copy for Word** (GFM tables, protected SQL wildcards, `<ol start="N">`, nested lists, links, blockquotes) or **Copy Markdown** |

**Example:** An AI-drafted PR claims *"reduces p95 latency by 40%"* with no benchmark in the diff. Answerable flags it, asks for the source, and updates the draft with your real number (*"p95 dropped from 420ms to 310ms in a 500 rps staging run"*). See the [PR diff walkthrough](examples/pr-walkthrough.md) and the [pentest finding walkthrough](examples/finding-walkthrough.md).

---

## Architecture

One zero-dependency core powers every surface. Pure TypeScript `*-core.ts` modules avoid `node:*` imports so Node runs them natively and `scripts/build-pages.ts` compiles the exact same logic into browser ES modules.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Answerable shared zero-dependency core architecture across GitHub Pages, CLI/Local Workbench, and Agent Skill" src="assets/architecture-light.svg" width="100%">
</picture>

### Document Profiles

| Profile | Grounded specifics required to pass |
| --- | --- |
| `finding` | Verified target/asset (endpoint, CVE, file, IP/host, AD/cloud resource) plus concrete PoC, tool, code block, or reproduction evidence |
| `pr` | Concrete diff scope, test or benchmark evidence, or deployment caveat |
| `adr` | Explicit rejected alternative, tradeoff, or concrete technical constraint |
| `doc`, `memo` | Concrete example, code snippet, metric, or owner stance |
| `email` | Concrete date/time, channel, link, or action item |
| `commit` | Conventional scope, file/symbol reference, or issue ref without fluff |

### Privacy & Security

| Surface | Guarantee |
| --- | --- |
| GitHub Pages demo | 100% client-side execution in the browser; zero draft text leaves your machine |
| Local workbench (`npm run ui`) | Binds strictly to `127.0.0.1` with strict CSP (no `'unsafe-inline'`), `Host`/`Origin`, `nosniff`, and `no-referrer` headers |
| Browser storage | Draft auto-save uses tab-scoped `sessionStorage`; confidential `groundTruth` stays strictly in memory |
| Optional LLM keys | Ambient cloud API keys never override offline mode. Keys live in `~/.config/answerable/config.json` (mode `0600`) with strict loopback Ollama URL validation, a **Clear Key** button, and Gemini `x-goog-api-key` headers |
| Defense receipts | Normalized POSIX relative path keys storing only `sha256` hashes and claim statuses, never raw answers |

---

## Benchmark Scorecard

Run `npm run benchmark` (or `npm run benchmark -- --json`) to evaluate all 5 pillars against the labeled corpus under `test/corpus/`:

| Pillar | Metric | Result | Target |
| --- | --- | --- | --- |
| 1. Tell & Bloat | Human FP rate / AI-slop recall / F1 | **0.0%** (0/12) / **100.0%** (8/8) / **100.0%** | 0% FP, >=90% recall |
| 2. Clarity & Facts | F1 / Fact retention | **100.0%** (TP=5, FP=0, FN=0) / **100.0%** (3/3) | >=85% F1, 100% facts |
| 3. Ground Truth | Hallucination catch / False alarm | **100.0%** (6/6) / **0.0%** (0/4) | >=90% catch, <=5% FA |
| 4. Adversarial Evasion | Claim catch / Clean-prose false tells | **100.0%** (6/6) / **0.0%** (0/6) | >=85% catch, 0% FT |
| 5. Latency & Scale | Corpus / 500w / 2000w / 10000w p95 | **23.7 ms** / **3.5 ms** / **4.5 ms** / **23.9 ms** | <150 ms (2k), <500 ms (10k) |

---

## Quick Start

### Online (zero install)

Open [beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/), load a sample or paste your AI draft, and scan directly in the browser.

### Local Workbench (100% offline, Node.js >= 22.6)

```bash
# Run via npx once published
npx answerable ui

# Or run directly from a local clone
npm run ui
```

Open `http://127.0.0.1:4321` for the local workbench with optional local Ollama or explicit BYO cloud LLM settings.

### CLI & CI Commands

```bash
# Cross-platform clipboard workflow (macOS, Linux, Windows): read -> Stage A/B -> write clean text back
npx answerable paste --profile finding

# Check a Markdown file locally (cross-check against a git diff, diff file, or raw PoC log)
npx answerable check draft.md --profile pr --diff origin/main..HEAD
npx answerable check draft.md --profile pr --diff-file pr.diff
npx answerable check finding.md --profile finding --ground-truth poc.log

# Pipe from stdin and run strict CI gate with machine-readable JSON verdict
gh pr view --json body -q .body | npx answerable check - --profile pr --ci --json

# Contributor commands: run tests, benchmark scorecard, and build bundles
npm test
npm run benchmark
npm run build:npm
npm run build:pages
```

**LLM modes:** Deterministic offline rules always run by default, even when `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY` exist in your shell. To opt in explicitly, configure Ollama or a BYO key in the Settings drawer or set `ANSWERABLE_LLM=ollama|openai|anthropic|gemini`.

### Agent Skill (Coding Agents)

Copy or symlink `skills/answerable` into `~/.gemini/antigravity/skills/answerable` (or invoke [skills/answerable/SKILL.md](skills/answerable/SKILL.md) directly from this repo) to run the two-stage defend loop inside a coding agent standalone or paired with the CLI.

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
| 1. Agent Skill | Shipped: [skills/answerable/SKILL.md](skills/answerable/SKILL.md) two-stage defend loop for coding agents |
| 2. Core engine, CLI & web workbench | Shipped: 15 YAML rules, clarity checks, linear-time masking, offset-based patching, Ground Truth + CVSS 3.1 math, `--ci --json`, Word export with tables, Review Changes Myers diff modal, WCAG 2.2 AA workbench, and 5-pillar benchmark CI |
| 3. Packaging & GitHub Action | In progress: `v0.2.0` `npx answerable` npm packaging ready; reusable PR-audit Action and `commit-msg` hook next |
| 4. Editor & doc integrations | Planned: VS Code inline LSP diagnostics and browser extension for Google Docs/Notion |

## License

[MIT](LICENSE)
