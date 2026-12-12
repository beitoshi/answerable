# Answerable Product Spec

Dec 12, 2026 · @beitoshi · v1 Spec · [github.com/beitoshi/answerable](https://github.com/beitoshi/answerable) · License: MIT

## Goal and problem

Goal: Answerable is a writing coach that won't let you ship text you can't defend. It sits between an AI draft and the moment you send, publish, or merge it. It checks two things: does the text sound like a person wrote it, and does the person shipping it understand and stand behind every claim.

The problem has two halves:

- **Tone.** AI drafts carry recognisable tells: filler, inflated significance, "it's not X, it's Y" constructions, uniform rhythm. Readers notice and trust the text less.
- **Understanding.** People paste AI output they never fully read. They can't answer a follow-up question, and errors or invented detail go out under their name. Research on human-AI co-writing finds people later misremember which ideas came from them and which from the AI.

Existing tools solve the first half (detect or rewrite the tells). None of them make the writer prove they understand the text or add what only they know. That second half, understanding and ownership, is this product.

## Target users

v1 focuses on people who already draft in Markdown, editors, repositories, or coding agents:

| User | Writes with AI | What goes wrong today | What they need |
| --- | --- | --- | --- |
| Developers & technical builders | PR descriptions, ADRs, RFCs, READMEs, technical docs, commit messages | Padded, vague prose; PR text that doesn't match the diff or invents benchmarks | A gate in the repo or agent loop that catches unsupported claims against real code context |
| Security engineers & pentesters | Pentest findings, audit reports, security advisories | Wholesale AI pastes ramble with textbook OWASP/compliance filler that overwhelms readers, while unverified severity or impact claims slip into client Word reports | A local-first Paste-to-Report pass that cuts bloat and verifies every exploit path, severity, and remediation before pasting into Word |
| AI-native technical professionals | Memos, proposals, design docs, executive summaries in Markdown/editors | Generic tone; claims they can't back up when a client, peer, or manager asks | Confidence that every claim is theirs, grounded, and defensible |

**The ground-truth & paste-to-report advantages:**
- **For developers:** Answerable compares draft prose against `--diff` or repository context to ask surgical, grounded questions instead of generic prose prompts.
- **For pentesters & report authors:** Answerable supports a local **Paste-to-Report** workflow (copy raw AI output, cut textbook rambling and bloat, defend every claim locally so confidential client data never leaves the machine, and copy clean prose straight into Word or Docs).

**Out of scope for v1:**
- Non-technical office-suite professionals (Google Docs, Microsoft Word, Gmail): deferred to v2.
- Students (academic-integrity use cases pull toward detection and policing).
- Content creators (pull toward SEO and volume).

## Core flow

Every draft goes through a two-stage **flag, defend, ship** loop: quick tone cleanup first (so mechanical tells don't clutter the conversation), then focused claim defense. Nothing ships until the writer has accounted for each triaged claim in their own words.

```mermaid
flowchart TD
    A["1. Parse & Scope (ignore code, URLs, quotes; load --diff)"] --> B["2. Stage A: Tell & Bloat Scan (Vale ai-tells + rambling)"]
    B --> B1{"Tells or bloat found?"}
    B1 -- "Yes" --> B2["Quick tone & bloat cleanup"]
    B2 --> C
    B1 -- "No" --> C["3. Stage B: Claim Extraction & Triage (cap 3-5; reuse cached receipts)"]
    C --> D["4. Natural Defend Prompts (plain reply or picker)"]
    D --> D1["Inferred: Weave into draft"]
    D --> D2["Inferred: Record source or context"]
    D --> D3["Inferred: Cut or soften claim"]
    D --> D4["Inferred: Waive with reason"]
    D1 --> E["5. Grounded Specifics (profile-aware voice check)"]
    D2 --> E
    D3 --> E
    D4 --> E
    E --> F{"6. Ship Gate (tells = 0, claims resolved, specifics met)?"}
    F -- "Pass" --> G["Write content-hashed defense receipt & ship"]
    F -- "Fail" --> H["Edit draft"]
    H --> A
```

### Step-by-step flow

1. **Parse & Scope.** Strip non-prose regions (fenced code blocks, inline code, URLs, YAML frontmatter, and blockquotes attributed to someone else) so they never trigger false positives. Optionally ingest `--diff` or repo context for ground-truth checking.
2. **Stage A: Tell & Bloat Scan.** Run Vale's `ai-tells` rules deterministically offline (target: under 200ms) and flag textbook rambling or boilerplate padding (generic definitions of standard concepts, repeated points, and filler recommendations that overwhelm readers). Offer a quick tone and bloat cleanup before moving to claims.
3. **Stage B: Claim Extraction & Triage.** Extract factual claims, numbers/metrics, strong recommendations, and causal or comparative assertions. Rank by stakes and cap at 3–5 questions per run by default. Reuse local content-hashed receipts so unchanged, already-defended claims stay green across edit iterations.
4. **Stage B: Natural Defend Prompts.** For each triaged claim, ask one human-only question. Writers reply in plain English (or click a suggested option / single-key shortcut), never typing internal mode labels. The engine silently infers one of four internal accounting states:
   - **Weave into draft:** Apply a minimal patch using *only* the writer's own words.
   - **Record source or context:** Mark the claim defended without cluttering the prose (e.g., audience or internal rationale).
   - **Cut or soften:** Delete the overclaim or qualify its scope directly in the draft.
   - **Waive with reason:** Log a one-line override for intentional caveats or false positives so accountability stays visible.
5. **Grounded Specifics (Voice Injection).** Profile-aware check (`pr`, `adr`, `doc`, `finding`, `memo`, `email`) ensuring the draft contains at least one detail the AI could not invent: a real metric source, a rejected alternative, a real constraint, a concrete example, or a decision rationale.
6. **Ship Gate.** Emit a pass/fail verdict and summary report (tells left, claims defended/revised/waived/unsupported) plus a local content-hashed defense receipt. A failed gate sends the writer back to edit, and re-runs only re-evaluate modified claims or paragraphs.

## Worked example

Consider an AI-drafted PR description checked with `answerable check pr.md --profile pr --diff origin/main..HEAD`, where the actual diff only modifies `services/billing-worker/retry.go` and adds no benchmarks:

**Input draft (`pr.md`):**
> Let's delve into the new retry logic. It's not just a refactor, it's a paradigm shift in how we handle transient failures. This change reduces p95 latency by 40% and eliminates retry storms across all services. By adopting exponential backoff with jitter, our architecture becomes fundamentally more resilient.

**1. Tell Scan flags:**
- `delve into` (`ai-tells.Vocabulary`): replace with direct phrasing or cut.
- `It's not just a refactor, it's a paradigm shift` (`ai-tells.ContrastiveFormula`): state the concrete change instead.

**2. Claim Extraction & Triage (2 high-stakes claims vs. `--diff`):**
- **Claim 1:** *"reduces p95 latency by 40%"* (diff contains no benchmark or load test).
  - **Prompt:** *"Where does the 40% p95 latency figure come from?"*
  - **Writer answer:** *"Oops, AI made that up. Local load test on staging showed p95 dropped from 420ms to 310ms under 500 rps."*
  - **Resolution (inferred: weave into draft):** Replaces "40%" with *"from 420ms to 310ms in a 500 rps staging load test"*.
- **Claim 2:** *"eliminates retry storms across all services"* (diff only touches `billing-worker`).
  - **Prompt:** *"The diff only modifies `billing-worker`. Why does this apply across all services?"*
  - **Writer answer:** *"It doesn't. Only billing-worker uses this retry helper right now."*
  - **Resolution (inferred: cut/soften):** Updates text to *"caps retry bursts in `billing-worker`"*.

**3. Grounded Specifics (`pr` profile):**
- Satisfied by the staging load-test numbers (`420ms` to `310ms` at `500 rps`) and the explicit scope (`billing-worker`).

**4. Ship Gate report:**
```text
Answerable Ship Gate: PASS (profile: pr)
- Tells remaining: 0 (2 fixed)
- Claims triaged: 2 (1 woven with source, 1 softened, 0 waived, 0 unsupported)
- Grounded specifics: PASS (staging benchmark + scoped service)
- Receipt: sha256:8f3c...a91b written to .answerable/receipts.json
```

## MVP features & validation rules

The MVP ships five features. The first is borrowed; the other four are what make Answerable different.

1. **Tell & bloat scan.** Flags AI tells with rule names and suggested fixes by reusing Vale's `ai-tells` ruleset, plus textbook rambling and boilerplate padding (generic definitions, repeated points, and filler recommendations). Ignores code blocks, inline code, URLs, frontmatter, and blockquotes.
2. **Claim extraction & triage.** Pulls out factual claims, numbers, strong recommendations, and causal/comparative assertions, then ranks by stakes:
   - Unattributed numbers or metrics (highest priority)
   - Strong recommendations or architectural tradeoffs
   - Causal or comparative claims (especially when mismatched with `--diff`)
   - General assertions
   - Modes: `--quick` (top 2 claims), default (3–5 claims), `--strict` (all extracted claims).
3. **Natural defend prompts with inferred resolutions.** Asks one human-only question per triaged claim via plain-English replies / interactive pickers (Agent Skill), direct `>` free-text prompts + single-key shortcuts like `[c] cut` / `[k] keep with reason` (CLI), or inline quick-fix buttons (VS Code). Silently records one of four internal outcomes (weave, record source/context, cut/soften, or waive with reason) and uses content-hashed claim caching so unchanged claims are not re-asked on subsequent runs.
4. **Grounded specifics (voice injection).** Uses document profiles (`pr`, `adr`, `doc`, `finding`, `memo`, `email`) so requirements fit the artifact:
   - `pr`: concrete diff scope, test/benchmark evidence, or deployment caveat.
   - `adr`: rejected alternative or explicit tradeoff/constraint.
   - `finding`: exact verified asset/endpoint/parameter, observed reproduction/PoC evidence (not theoretical impact), client-grounded severity/CVSS justification, and remediation tailored to the client's actual stack.
   - `doc` / `memo` / `email`: real example, named constraint, or clear owner stance.
5. **Ship gate & receipts.** Produces a pass/fail verdict with counts (tells left, claims defended/revised/waived/unsupported). Exits non-zero in CI if tells remain, claims are unresolved, or no valid defense receipt matches the draft hash; in agent loops, blocks marking the task done.

### Answer validation rubric

To avoid frustrating "LLM-as-a-judge" false rejections, Answerable does **not** grade human prose quality with an opaque score. An answer passes validation if it satisfies transparent, lightweight checks:
- **Non-empty & human-written:** Passes the tell scan itself (catches pasted AI answers).
- **Concrete substance OR draft change:** Names a specific entity, source, number, constraint, or decision rationale, or the draft diff confirms the claim was removed or qualified.

### Outside the MVP

- Auto-rewriting the entire draft on the user's behalf
- Probabilistic AI-detector scores
- Team analytics dashboards
- Cryptographic authorship or provenance tracking
- Non-Markdown office-suite plugins (Google Docs, Word, Gmail)

## Platforms & phased rollout

One core engine, three surfaces rolled out in stages so the core behavior is proven before heavy UI investment.

| Surface | Rollout | How it runs | Where the defend step happens | Fits |
| --- | --- | --- | --- | --- |
| **Agent Skill** (`SKILL.md`) | Phase 1 (Validation) & Phase 2 (CLI-backed) | Runs inside Claude Code, Cursor, or similar coding agents; pairs with CLI in Phase 2 | Two-stage flow: quick tone fix, then interactive pickers or natural-reply prompts before marking a draft done | Anyone drafting docs, PRs, or memos with an agent |
| **CLI & Local Workbench** (`answerable check` / `paste` / `ui`) | Phase 2 (MVP) | `answerable check draft.md` locally or in CI; `answerable paste --profile finding` for clipboard-to-Word; optional `answerable ui` local web workbench (`localhost`, 100% local) | Direct `>` free-text prompt + single-key shortcuts (`[c] cut`, `[k] keep with reason`) locally, or click-to-trim cards in `ui` with rich-text Copy for Word; CI fails on unresolved tells or missing/stale defense receipts | Developers (PRs, ADRs, docs) and pentesters (clipboard/Word findings) |
| **VS Code Extension** | Phase 3 | Language-server diagnostics on Markdown and plain text over the CLI's JSON output | Inline: hover a flagged claim, answer or click quick-fix actions in a side panel | Developers and technical writers who draft in an editor |

The Agent Skill is the most distinctive surface. Rewrite skills like `humanizer` let the agent fix the text alone. Answerable intentionally hands judgment and accountability back to the human.

## Competitive landscape

Open-source tools already detect and rewrite AI tells. None check whether the writer understands the text. Positioning: **"the coach that won't let you ship text you can't defend,"** not another humanizer.

| Tool | Type | What it does | Gap this product fills |
| --- | --- | --- | --- |
| [blader/humanizer](https://github.com/blader/humanizer) | Agent skill (LLM rewrite) | Rewrites text to remove patterns from Wikipedia's "Signs of AI writing" | The AI fixes the text alone; the human learns nothing and adds nothing |
| [Vale ai-tells](https://vale.sh/explorer/ai-tells) | Prose linter rules | 134 rules flagging AI phrasing, with fixes | Pattern matching only; misses weak reasoning and invented detail |
| [dslop](https://pypi.org/project/dslop/), [slop-guard](https://docs.rs/crate/slop-guard/0.1.0), [unslopify](https://pypi.org/project/unslopify/), [platitude](https://pypi.org/project/platitude/) | CLI linters and CI gates | Score or flag slop patterns; unslopify also rewrites | Same: surface tone, no comprehension check |
| [Nibtrace](https://wordpress.org/plugins/nibtrace-human-written/) | WordPress plugin | Records how text was written (typed vs. pasted) | Proves process, not understanding |
| [Commit Comprehension Gate](https://dev.to/islandbytes/i-built-a-merge-gate-that-quizzes-developers-on-their-own-code-changes-heres-why-and-how-5460) | GitHub Action | Quizzes PR authors on their own diff before merge | Code only; closest precedent for the defend step |

## Architecture

All three surfaces call one core engine. Deterministic parsing, tell scanning, caching, and gating run without any model; only claim extraction and question generation require an LLM.

```mermaid
flowchart LR
    S1["Agent Skill"] --> E1["1. Parse & Scope"]
    S2["CLI"] --> E1
    S3["VS Code Extension"] --> E1
    E1 --> E2["2. Tell Scan (Vale ai-tells)"]
    E2 --> E3["3. Claim Extract & Triage"]
    E3 --> E4["4. Defend & Specifics"]
    E4 --> E5["5. Ship Gate & Receipt"]
    B1["Host Agent LLM"] -.-> E3
    B2["Local LLM (Ollama)"] -.-> E3
    B3["Cloud BYO Key"] -.-> E3
```

### Pluggable LLM modes

Forcing a single local-LLM setup creates onboarding friction and risks weak extraction on small models. Answerable supports three modes behind one interface:
1. **Host-agent mode (default for Agent Skill):** Uses the active coding agent's model with zero extra setup; the CLI handles deterministic tell-scanning, hashing, and gating.
2. **Local mode (Ollama / OpenAI-compatible endpoint):** First-class option for confidential drafts, client proposals, and offline environments.
3. **Cloud BYO-key mode (OpenAI / Anthropic / Gemini):** Fast setup and high extraction accuracy for CLI and IDE users working on non-restricted drafts.

### Vale integration & latency targets

- **Vale integration:** Use a **native YAML subset runner** that bundles MIT-licensed `tbhb/vale-ai-tells` (`ai-tells` + `ai-tells-commits`) directly inside Answerable for a true zero-dependency single binary. An optional `--use-vale` flag can be added later for teams with custom `.vale.ini` configurations or Tengo script rules.
- **Latency targets:** Tell scan under 200ms; claim extraction and triage under 5s on a typical PR description or 1,500-word doc.

### Privacy & persistence boundary

- **Raw free-text answers** (which may contain sensitive internal context such as *"VP insisted on this for the Acme renewal"*) stay ephemeral or local-only in `.answerable/sessions/` and are always `.gitignore`d.
- **CI and caching receipts** store only content-hashed claim IDs, resolution status (`defended`, `revised`, `waived`), rule version, and timestamps (never raw private answers). Two-part transport:
  1. **Repo files (docs, ADRs, READMEs):** `.answerable/receipts.json` (`.gitignore`d by default for local edit-loop caching; committed only in repos that opt into CI gating).
  2. **PR descriptions:** Hidden HTML comment footer (`<!-- answerable-receipt: sha256:... -->`) in the PR body, requiring zero repo files and zero host-specific API adapters.

## Risks and decisions

The biggest risk is friction: if the defend step feels like homework, people will turn it off.

**Risks**

- **Friction.** Too many questions per draft and people bypass the gate. *Mitigation:* Triage and cap at 3–5 high-stakes claims, add `--quick`, and cache unchanged claims across edit iterations.
- **Gaming.** Writers paste AI answers into defend prompts. *Mitigation:* Questions target context the AI lacks (`--diff` mismatches, reader, decision rationale); tell scan runs on answers too.
- **LLM-judge false rejections.** Weak or overly strict models rejecting valid human answers destroy trust. *Mitigation:* Transparent rubric checks (non-empty, tell-free, concrete reference or draft edit) instead of opaque grading, plus `--waive` with a logged reason.
- **Confidential drafts & secret leakage.** Client or internal context can't go to cloud LLMs or leak into public repos. *Mitigation:* Local Ollama mode, offline tell-scan, and `.gitignore`d raw session logs with hash-only CI receipts.
- **False positives.** Flagging good human writing erodes trust. *Mitigation:* Exclude code/URLs/blockquotes and benchmark hard-negative rates against human-written corpora (as `platitude` does).
- **Patents.** A US Bank patent family (e.g., US12190106) covers marking content as human- or AI-authored. *Mitigation:* Keep provenance tracking out of v1 and obtain IP advice before adding any authorship-marking feature.

**Decisions locked**

- [x] **Repository & License:** Public repo at `https://github.com/beitoshi/answerable` under the **MIT License** (compatible with MIT-licensed `tbhb/vale-ai-tells`).
- [x] **Target users:** Narrow v1 to developers and AI-native technical writers in Markdown/editors/agents.
- [x] **Rollout sequence:** Agent Skill first (Phase 1) -> CLI + Skill (Phase 2) -> VS Code (Phase 3).
- [x] **LLM architecture:** Pluggable modes (host-agent, local Ollama, cloud BYO-key) instead of Ollama-only.
- [x] **Vale integration:** Native YAML subset runner bundling `ai-tells` + `ai-tells-commits` (optional `--use-vale` later).
- [x] **Default gate strictness:** High-stakes claims capped at 3–5 per run, with `--quick` and `--strict` flags.
- [x] **Privacy & CI receipt transport:** Raw answers stay local/ephemeral (`.answerable/sessions/`, `.gitignore`d). Repo files use `.answerable/receipts.json` (`.gitignore`d by default; committed when opting into CI); PR descriptions use a hidden HTML comment footer (`<!-- answerable-receipt: sha256:... -->`).

## Roadmap & measurable phase gates

Four phases, each unlocked by an explicit gate. Phase 1 tests the risky behavioral hypothesis (whether writers will actually answer defend prompts) before writing CLI or IDE infrastructure.

```mermaid
flowchart LR
    P1["Phase 1: Skill-Only Validation"] --> G1{"Gate 1: Behavioral Proof"}
    G1 -- "Pass" --> P2["Phase 2: CLI Core & CI Gate (MVP)"]
    G1 -- "Fail" --> R1["Rethink Defend Loop"]
    P2 --> G2{"Gate 2: Dogfood & Accuracy"}
    G2 -- "Pass" --> P3["Phase 3: VS Code Extension"]
    P3 --> G3{"Gate 3: Editor Adoption"}
    G3 -- "Pass" --> P4["Phase 4: v2 Expansion"]
```

- **Phase 1: Skill-Only Validation (no CLI code).**
  Build and test `SKILL.md` in real agent workflows across at least 10 real drafts from at least 5 users.
  - *Gate 1 criteria:* ≥70% prompt completion without skipping, ≥50% of runs produce a substantive draft edit, and voluntary reuse on a second draft. If Phase 1 fails, redesign the defend loop before building the CLI.
- **Phase 2: CLI Core + Skill Integration (MVP).**
  Ship the CLI binary (`answerable check`), Vale `ai-tells` integration, claim extraction/triage, `--diff` grounding, claim caching, hashed receipts, and CI gate, with the Agent Skill calling the CLI.
  - *Gate 2 criteria:* Reliable daily dogfooding on real PRs/docs and measured hard-negative false-positive rate on a human-written corpus.
- **Phase 3: VS Code Extension.**
  Ship LSP diagnostics and an inline side panel powered by the CLI's JSON output.
  - *Gate 3 criteria:* Sustained weekly active usage in editor drafting workflows.
- **Phase 4: v2 Expansion.**
  Expand beyond developer/Markdown workflows into browser extensions, Google Docs/Notion add-ons, and deeper repository grounding.
