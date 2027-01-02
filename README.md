<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.png">
  <img alt="Answerable: Won't let you ship text you can't defend." src="assets/banner-light.png" width="100%">
</picture>

# Answerable

**The zero-dependency QA gate that won't let you ship text you can't defend.**

Answerable sits between an AI-assisted draft and the moment you paste, publish, merge, or hand a report to a client. It checks prose quality, backs up every high-stakes claim against real tool evidence, blocks cross-client NDA leaks and unredacted secrets, injects native Microsoft Word review comments, audits SysReptor/PwnDoc/Dradis/PlexTrac exports, and signs tamper-evident Ed25519 delivery receipts.

[Try Online](https://beitoshi.github.io/answerable/) · [Workbench in Action](#workbench-in-action) · [How It Works](#how-it-works) · [Benchmark Scorecard](#benchmark-scorecard) · [Quick Start](#quick-start) · [Documentation](#documentation) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

> **Try it now (no install):** Open **[beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/)**. All scanning, bloat cutting, scope/secret checks, evidence parsing, claim defense, and Word export run 100% in your browser with zero draft text uploaded.

---

## Workbench in Action

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/workbench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/workbench-light.png">
  <img alt="Answerable Paste-to-Report Workbench scanning an AI-drafted pentest finding" src="assets/workbench-light.png" width="100%">
</picture>

The Paste-to-Report Workbench highlights flagged claims inline alongside Stage A tone/bloat cleanup (`Fix All`, per-item `Use` / `Cut`, `Dismiss`, and `Undo`), an advisory **Clarity & Conciseness** bar, a memory-only **Scope, Leak Guard & Firm Policy** drawer (with 1-click secret redaction, preset/custom policy JSON), and a **Ground Truth** drawer with a multi-file offline loader for Burp Suite XML, Nuclei JSONL, Nmap XML, Nessus `.nessus`, and unified diffs. Keyboard shortcuts (`?`, `J`/`K`, `E`/`V`/`X`, `Cmd/Ctrl+Enter`, `Cmd/Ctrl+Shift+C`) and responsive `<1024px` tabs make it fast for daily pentest reporting.

<details>
  <summary><strong>See Review Changes modal (two-tier Myers word diff)</strong></summary>
  <br>
  <img alt="Answerable Review Changes modal showing inline red and green word diff with Changes only toggle and Close button" src="assets/workbench-diff.png" width="100%">
</details>

---

## How It Works

Every draft moves through a two-stage **Flag, Defend, Ship** loop so mechanical AI tells are cleaned up before you spend attention verifying claims, metadata, and client scope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/flow-light.svg">
  <img alt="Answerable two-stage Flag, Defend, Ship flow" src="assets/flow-light.svg" width="100%">
</picture>

| Stage | What it checks | Output / Human action |
| --- | --- | --- |
| 1. Parse, Scope & Secrets | Linear-time `maskNonProse` masks frontmatter, CommonMark multi-backtick & indented code fences, inline code, URLs, HTML tags, comments, and blockquotes; `scope-core` scans prose **and** fenced PoC blocks for secrets, cross-client NDA leaks, and out-of-scope domains/CIDRs/AWS accounts | Clean prose map with 1:1 offsets; blocking critical findings with 1-click redaction |
| 2. Stage A: Tells, Bloat & Policy | 15 Vale-style YAML rules (`ai-tells`, `ai-tells-commits`, `bloat`), custom `extraRulesDirs`, advisory `clarity-core` checks, and optional firm house-style rules (`--policy`) | Offset-based `Fix All`, per-item swaps/cuts, `Dismiss`, and `Undo` without touching code, Burp traces, or URLs |
| 3. Stage B: Evidence & Metadata | Parses **Burp XML** (base64), **Nuclei JSONL**, **Nmap XML** (open ports + NSE CVEs), **Nessus `.nessus`**, and raw HTTP traces; checks **unauthenticated-vs-auth-header contradictions**, CVSS 3.1/4.0 math & severity alignment, CWE/OWASP consistency, and Priority 1 mismatches | Answer each card via `Edit sentence`, `Keep as-is` (attestation chips or note), or `Cut sentence`; Priority 1 mismatches are never capped |
| 4. Ship Gate & Attestation | Re-scans patched output for tells, bloat, injected claims, scope/secrets, policy violations, and `allowUnverifiedWaivers` rules | 3-state verdict (`PASS (Defended)`, `PASS (N unverified waivers)`, or `FAIL`); unlocks **Copy for Word**, native `.docx` Review Comments, **SARIF 2.1.0**, and **Ed25519 signed QA receipts** |

---

## Architecture

One zero-dependency core powers every surface. Pure TypeScript `*-core.ts` modules avoid `node:*` imports so Node runs them natively and `scripts/build-pages.ts` compiles the exact same logic into browser ES modules, while Node-only modules (`zip.ts`, `docx.ts`, `connectors.ts`, `attestation.ts`, `team-server.ts`) ship in the precompiled npm `dist/` bundle.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Answerable shared zero-dependency core architecture across GitHub Pages, CLI/Local Workbench, and Agent Skill" src="assets/architecture-light.svg" width="100%">
</picture>

### Document Profiles

| Profile | Grounded specifics required to pass |
| --- | --- |
| `finding` | Verified target/asset (endpoint, CVE, file, IP/host, AD/cloud/mobile resource) plus concrete PoC, tool, code block, or reproduction evidence |
| `pr` | Concrete diff scope, test or benchmark evidence, or deployment caveat |
| `adr` | Explicit rejected alternative, tradeoff, or concrete technical constraint |
| `doc`, `memo` | Concrete example, code snippet, metric, or owner stance |
| `email` | Concrete date/time, channel, link, or action item |
| `commit` | Conventional scope, file/symbol reference, or issue ref without fluff |

### Privacy & Security

| Surface | Guarantee |
| --- | --- |
| GitHub Pages demo | 100% client-side execution in the browser; zero draft text leaves your machine |
| Local workbench (`answerable ui`) | Binds strictly to `127.0.0.1` with strict CSP (no `'unsafe-inline'`), `Host`/`Origin`/`Sec-Fetch-Site` checks, 5 MB cap (`413`), and `no-referrer` |
| Browser storage | Draft auto-save uses tab-scoped `sessionStorage`; confidential `groundTruth` and `scope` rules stay strictly in memory |
| Optional LLM keys | Ambient cloud API keys never override offline mode. Per-provider isolated `apiKeys` live in `~/.config/answerable/config.json` (mode `0600`), with `ANSWERABLE_DISABLE_CLOUD_LLM=1` kill-switch and `ANSWERABLE_ALLOWED_LLM_HOSTS` allowlist |
| Signed receipts & Team QA Server | `Ed25519` attestations and `submissions.json` / `audit-log.jsonl` (`0600`) store only SHA-256 hashes, basenames, counts, and reviewer notes, never raw draft prose or PoC bodies |

---

## Benchmark Scorecard

Run `npm run benchmark` (or `npm run benchmark -- --json`) to evaluate all 6 pillars against the labeled corpus under `test/corpus/`:

| Pillar | Metric | Result | Target |
| --- | --- | --- | --- |
| 1. Tell & Bloat | Human FP rate / AI-slop recall / F1 | **0.0%** (0/20) / **100.0%** (12/12) / **100.0%** | 0% FP, >=90% recall |
| 2. Clarity & Facts | F1 / Fact retention | **100.0%** (TP=5, FP=0, FN=0) / **100.0%** (3/3) | >=85% F1, 100% facts |
| 3. Ground Truth | Hallucination catch / False alarm | **100.0%** (6/6) / **0.0%** (0/4) | >=90% catch, <=5% FA |
| 4. Adversarial Evasion | Claim catch / Clean-prose false tells | **100.0%** (6/6) / **0.0%** (0/6) | >=85% catch, 0% FT |
| 5. Latency & Scale | Corpus / 500w / 2000w / 10000w p95 | **26.0 ms** / **3.9 ms** / **7.6 ms** / **27.6 ms** | <150 ms (2k), <500 ms (10k) |
| 6. Pentest Corpus (100 cases, 10 domains) | Human FP / Slop recall / Mismatch catch / GT FA / Scope & Sec | **0.0%** (0/40) / **100.0%** (20/20) / **100.0%** (21/21) / **0.0%** (0/10) / **100.0%** (6/6) catch, **0.0%** (0/3) FP | 0% FP, >=95% recall/catch |

---

## Quick Start

Requires **Node.js >= 22.6.0** (or Docker for the Team QA Server).

### Online (zero install)

Open [beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/), load a sample (or attach a Burp/Nuclei/Nmap/Nessus file), and scan directly in the browser.

### 30-Second Pentest Demo (No Prep Required)

Try Answerable immediately on the synthetic engagement bundle in [examples/demo-engagement/](examples/demo-engagement/) (`.docx` report with metadata table, monospace PoC block, and footer leak + Burp XML + Nmap XML + `scope.json`):

```bash
npx answerable docx examples/demo-engagement/draft-report.docx \
  --annotate /tmp/draft-report-qa.docx \
  --ground-truth examples/demo-engagement/evidence \
  --scope examples/demo-engagement/scope.json \
  --policy rules/policies/pentest-consultancy.json
```

(From a local clone, replace `npx answerable` with `node bin/answerable.js`.) Open `/tmp/draft-report-qa.docx` in Microsoft Word or LibreOffice to inspect native Review Comments attached directly to the affected paragraphs and table cells. See [examples/demo-engagement/README.md](examples/demo-engagement/README.md) for the full walkthrough including Ed25519 signing.

### Local Workbench & Clipboard

```bash
# Local offline Paste-to-Report Workbench (http://127.0.0.1:4321)
npx answerable ui

# Clipboard round-trip (macOS, Linux, Windows); leaves clipboard untouched on FAIL
npx answerable paste --profile finding --ground-truth burp-export.xml --ground-truth nmap-scan.xml --scope scope.json
```

### Markdown, Word `.docx`, & Platform Export Audits

```bash
# Audit a PR description against git diff in CI
npx answerable check draft.md --profile pr --diff origin/main..HEAD --ci --json

# Scan a full Word report (tables, monospace PoCs, headers/footers) and inject native Word Review Comments
npx answerable docx report.docx \
  --annotate report-qa.docx \
  --ground-truth ./evidence/ \
  --scope scope.json \
  --policy rules/policies/pentest-consultancy.json \
  --ci

# Audit a SysReptor, PwnDoc, Dradis, or PlexTrac export and emit SARIF 2.1.0
npx answerable audit engagement-export.zip \
  --scope scope.json \
  --policy rules/policies/pentest-consultancy.json \
  --ci --sarif > answerable.sarif
```

### Signed QA Receipts (`Ed25519`)

```bash
# Generate firm signing keypair (private key mode 0600)
npx answerable keygen --out-dir ./qa-keys

# Scan and sign the exact deliverable bytes
npx answerable docx report.docx \
  --annotate report-final.docx \
  --sign-key ./qa-keys/answerable-ed25519.key \
  --signer "QA Lead"

# Verify offline against the firm's pinned public key
npx answerable verify report-final.docx \
  --attestation report-final.docx.answerable.json \
  --pub-key ./qa-keys/answerable-ed25519.pub
```

### On-Prem Team QA Server (Docker Compose)

```bash
export ANSWERABLE_TEAM_TOKENS='[{"id":"l1","name":"Dana QA Lead","role":"qa_lead","tokenSha256":"<64-char-hex-sha256>"}]'
docker compose up -d --build
```

See [docs/team-server.md](docs/team-server.md) for token generation, RBAC, and REST API examples.

### Contributor Commands

```bash
npm test
npm run benchmark
npm run build:npm
npm run build:pages
```

### Agent Skill (Coding Agents)

Copy or symlink `skills/answerable` into `~/.gemini/antigravity/skills/answerable` (or invoke [skills/answerable/SKILL.md](skills/answerable/SKILL.md) directly) to run the two-stage defend loop inside a coding agent.

---

## Documentation

| Guide | Description |
| --- | --- |
| [docs/cli-reference.md](docs/cli-reference.md) | Complete CLI flags, exit codes, environment variables, and GitHub Actions SARIF example |
| [docs/pentest-qa-guide.md](docs/pentest-qa-guide.md) | Scope/NDA/Secret Gate, Burp/Nuclei/Nmap/Nessus parsers, auth-mismatch checks, CVSS/CWE/OWASP verifier, `.docx` QA, platform audits, and signed receipts |
| [docs/firm-policies.md](docs/firm-policies.md) | `FirmPolicy` JSON schema, section aliases, banned terms, `allowUnverifiedWaivers`, and custom Vale YAML rulepacks |
| [docs/team-server.md](docs/team-server.md) | Self-hosted `answerable server` & Docker Compose setup, RBAC matrix, approval queue workflow, and REST API reference |
| [examples/demo-engagement/README.md](examples/demo-engagement/README.md) | 30-second runnable `.docx` + Burp XML + Nmap XML + scope + policy demo kit |
| [examples/pr-walkthrough.md](examples/pr-walkthrough.md) | Auditing an AI-drafted PR description against `git diff` |
| [examples/finding-walkthrough.md](examples/finding-walkthrough.md) | Cutting pentest textbook bloat and copying clean prose into Word |
| [CHANGELOG.md](CHANGELOG.md) | Full release history through `v0.3.0` |
| [SPEC.md](SPEC.md) | Product spec, validation rubric, and design decisions |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting, security model, and disclosure policy |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Contributor Covenant v2.1 community standards |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Branch/PR workflow, dogfooding, and privacy rules |

---

## Roadmap

| Wave | Status & Focus |
| --- | --- |
| Phase 1 & 2 | Shipped: Agent skill, 15 YAML rules, clarity checks, linear-time masking, paste-to-Word workbench, Myers diff modal, GitHub Pages demo |
| Wave A (PRs #24-#26) | Shipped: Security hardening, per-provider API keys, Stage A / Word export safety, CVSS 3.1/4.0 + CWE + OWASP metadata verifier v2 |
| Wave B (PR #27) | Shipped: Daily-driver Workbench UX overhaul (shortcuts, non-destructive re-scan, responsive tabs, sticky gate bar, undo) |
| Wave C (PRs #28-#30) | Shipped: Scope/NDA/Secret Gate, Burp/Nuclei/Nmap/Nessus parsers + auth mismatch check, 100-case pentest corpus + 6-pillar benchmark |
| Wave D (PRs #31-#33) | Shipped: Whole-report `.docx` QA + native Word Review Comments, SysReptor/PwnDoc/Dradis/PlexTrac connectors + SARIF 2.1.0, Ed25519 signed QA receipts |
| Wave E (PRs #34-#35) | Shipped: Firm Rulepacks (`--policy`) + On-Prem Team QA Server + RBAC approval queue + hardened Docker Compose |
| Next | Planned: Burp/Caido companion extension, SSO/OIDC for Team QA Server, reusable GitHub Marketplace Action, VS Code inline diagnostics |

## License

[MIT](LICENSE) - 100% open source, zero runtime dependencies, zero mandatory cloud egress.
