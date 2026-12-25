# Changelog

All notable changes to Answerable are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-25

This release turns Answerable from a solo writing-coach CLI/workbench into an end-to-end, zero-dependency, self-hostable QA gate for penetration testing teams, security advisories, and engineering orgs (Waves A through E, PRs #24 through #35).

### Added
- **Scope, Cross-Client NDA Leak & Secret Redaction Gate** (`src/scope-core.ts`, PR #28):
  - Scans both prose and fenced PoC code blocks for unredacted secrets (JWTs, AWS access keys, PEM private keys, database connection strings with credentials), cross-client contamination (`forbiddenClients`), and out-of-scope assets (32-bit CIDR math, domain suffixes, AWS account IDs).
  - Spares documented reference URLs, loopback/metadata addresses, and known placeholders.
  - Added `--scope <file.json>` CLI flag, `POST /api/redact-secrets` local endpoint, browser `staticApi.redactSecrets`, memory-only Workbench Scope drawer (`#scopeBox`), and red `.card.danger` card with 1-click redaction.
- **Structured Pentest Evidence Parsers & Auth Contradiction Check** (`src/evidence-core.ts`, PR #29):
  - Zero-dependency isomorphic parsers compiled into both `dist/` and `dist-pages/`: **Burp Suite XML** (UTF-8 base64 decode via `globalThis.atob` + `TextDecoder`, caps bodies past 8 KB while preserving request/status lines and headers, graceful fallback on malformed base64), **Nuclei JSONL**, **Nmap XML** (open ports only + NSE script banners/CVEs), **Nessus `.nessus` XML**, and **raw HTTP traces**.
  - Correlated Priority 1 **auth mismatch** check flags findings claiming unauthenticated/anonymous access when matching evidence exchanges all carry `Authorization`, `Cookie`, `X-Api-Key`, or `X-Auth-Token` headers.
  - Added offline local file loader (`#groundTruthFile`, `#loadGroundTruthFileBtn`, 4.5 MB cap, read strictly in memory via `file.text()`) and `evidenceSummary` status display in the Workbench.
- **100-Case Pentest Corpus & 6-Pillar Benchmark** (`test/corpus/pentest-corpus.json`, `scripts/benchmark.ts`, PR #30):
  - Added 8 human-authored pentest findings to `test/corpus/human/` (20 total) covering ADCS ESC1, AWS IAM PassRole, K8s hostPath escape, GraphQL BOLA, Android ContentProvider SQLi, unauthenticated Redis, SAML wrapping, and blind XXE.
  - Added 4 AI-slop pentest findings to `test/corpus/ai-slop/` (12 total).
  - Added 100 structured cases across 10 domains (`web`, `api`, `active-directory`, `cloud`, `kubernetes`, `mobile`, `network`, `auth-crypto`, `source-advisory`, `governance`) with `groundTruthBurpItem` runtime base64 encoding and split `draftParts` secret fixtures.
  - Added **Pillar 6** to `scripts/benchmark.ts` verifying human FP rate, AI-slop recall, mismatch catch rate, GT false alarm rate, scope/secret gate accuracy, and latency.
- **Whole-Report `.docx` QA & Native Microsoft Word Review Comments** (`src/zip.ts`, `src/docx.ts`, `answerable docx`, PR #31):
  - Zero-dependency OOXML ZIP reader/writer (`node:zlib` only) with IEEE 802.3 CRC-32 validation, Central Directory slice bounds for Word/macOS data-descriptor ZIPs, and zip-bomb limits (`2000` entries, `25 MB` per entry, `100 MB` total).
  - Leaf `<w:p>` extractor skipping tracked deletions (`<w:del>`, `<w:delText>`) and safely handling nested text boxes.
  - Section-by-section QA plus `word/header*.xml` and `word/footer*.xml` scanning for cross-client NDA leaks and unredacted secrets.
  - Native Word Review Comment injector (`--annotate <out.docx>`) placing `w:commentRangeStart`/`w:commentRangeEnd`/`w:commentReference` strictly after `<w:pPr>`, stripping invalid XML 1.0 control chars, preserving untouched media byte-for-byte, preserving pre-existing human reviewer comments (`maxId + 1`), and idempotently registering `[Content_Types].xml` and `word/_rels/document.xml.rels`.
- **Pentest Reporting Platform Connectors & Engagement Audit** (`src/connectors.ts`, `answerable audit`, PR #32):
  - Auto-detects and normalizes **SysReptor** (JSON & ZIP), **PwnDoc** (JSON with HTML-to-Markdown `<pre><code>` preservation), **Dradis** (XML `#[Field]#` & JSON), and **PlexTrac** (JSON & RFC-4180 multi-line quoted CSV).
  - Cross-finding checks for duplicate finding titles and empty finding bodies (`< 10` prose words).
  - Emits terminal, JSON, Markdown table (`--markdown`), and **SARIF 2.1.0** (`--sarif`) reports.
- **Cryptographically Signed QA Receipts (`Ed25519`)** (`src/attestation.ts`, PR #33):
  - Zero-dependency `answerable keygen` (`0700` dir, `0600` private key, `0644` public key, overwrite guard), `answerable verify`, and `--sign-key` / `--attestation-out` / `--signer` across `docx`, `audit`, and `check --ci`.
  - Canonical sorted-key JSON serialization, SHA-256 SPKI key fingerprint (`keyId`), pinned `--pub-key` verification blocking key-swap attacks, and `passed: false` rejection by default.
  - Stores only hashes, basenames, counts, metadata, and optional signer name (zero raw draft prose or secret strings).
- **Firm Rulepacks & House Style Policy Engine** (`src/policy-core.ts`, `--policy`, PR #34):
  - Isomorphic policy engine compiled into both `dist/` and `dist-pages/` enforcing required sections (with pentest aliases like `PoC`/`Mitigation`/`Overview`), required metadata (`severity`, `cvss`, `cwe`, `affected`), banned house-style terms outside code/URLs, min/max word counts, `requireGroundTruth: true`, and `allowUnverifiedWaivers: false`.
  - Multi-directory custom Vale YAML rules (`extraRulesDirs`) resolved relative to the policy JSON path (`loadPolicyFile`, `mergeConfigs`).
  - Ships starter consultancy policy at `rules/policies/pentest-consultancy.json`.
- **On-Prem Team QA Server & Hardened Docker Deployment** (`src/team-server.ts`, `answerable server`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, PR #35):
  - Timing-safe SHA-256 Bearer RBAC (`tester`, `qa_lead`, `admin`) supporting pre-hashed `tokenSha256` entries.
  - Stateless policy-enforced endpoints: `POST /v1/check`, `POST /v1/docx` (with `annotate: true`), `POST /v1/audit`, `GET /v1/me`, `GET /v1/signing-key`, and unauthenticated `GET /healthz`.
  - Privacy-first QA Lead Approval Queue (`POST /v1/submissions`, `GET /v1/submissions`, `GET /v1/submissions/:id`, `POST /v1/submissions/:id/approve`, `POST /v1/submissions/:id/reject`, `GET /v1/audit-log`) enforcing tester isolation, requiring `overrideReason` (>= 10 chars) to approve failing items, and minting Ed25519 attestations on approval.
  - Hardened multi-stage `node:22-alpine` non-root `USER node` Docker image and `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `127.0.0.1:8443:8443`, `ANSWERABLE_DISABLE_CLOUD_LLM=1`, persistent volume, read-only policy mount).
- **Security Metadata Verifier v2** (`src/claims-core.ts`, PR #26):
  - CVSS 4.0 vector validation (11 mandatory metrics + score bounds), CVSS 3.1/4.0 qualitative severity-tier consistency, spaced advisory format (`CVSS 3.1: AV:L/... (7.1)`), and multi-line document-level CVSS cross-checks.
  - Offline CWE semantic consistency checks and OWASP Top 10 (2021) / API Top 10 (2023) validation.
  - Expanded exploit impact terms (`SQLi`, `DCSync`, `Domain Admin`, `Golden Ticket`, `SSRF`, `MFA bypass`, `stored XSS`, `XXE`, `container escape`, plus 10 domain terms from Pillar 6).
- **Daily-Driver Workbench UX Overhaul** (`web/`, PR #27):
  - Non-destructive re-scan preserving matching claim defenses; preloaded Burp/diff ground truth with auto-scan on `#sampleSelect`.
  - Token-level `Mismatch:` pills, `#truncatedNotice` + `#showAllClaimsBtn`, collapsible `.card.resolved` / `.card.collapsed` cards with focus restoration, and `Waived (unverified)` pill.
  - Global keyboard shortcuts (`Cmd/Ctrl+Enter`, `Cmd/Ctrl+Shift+C`, `J`/`K`, `E`/`V`/`X`, `?` -> `#shortcutsBar`).
  - Responsive `<1024px` `#compactTabs`, sticky bottom `.gate-bar`, `#stageAUndoBar`, clickable Ollama model chips, `computeDiffBlocks` multi-paragraph hunk splitting, and 150ms debounced diff stats.
- **Documentation Suite** (PR #36):
  - Added `docs/cli-reference.md`, `docs/pentest-qa-guide.md`, `docs/firm-policies.md`, and `docs/team-server.md`.

### Changed
- Bumped package version and `RULE_VERSION` to `0.3.0`.
- `src/claims.ts` now passes normalized parsed evidence (up to 12,000 chars) into optional LLM prompts instead of raw 4,000-char XML/JSONL slices.
- `test/npm-pack.test.ts` reads the package version dynamically from `package.json`.
- `.github/workflows/ci.yml` labels the benchmark step as the 6-pillar scorecard.

### Security
- Per-provider `apiKeys` map in `src/user-settings.ts` and `src/llm.ts` eliminates cross-provider API key leakage (PR #24).
- Added `ANSWERABLE_DISABLE_CLOUD_LLM=1` kill-switch and `ANSWERABLE_ALLOWED_LLM_HOSTS` egress allowlist (PR #24).
- `src/ui-server.ts` enforces `Origin`/`Sec-Fetch-Site` checks on all `/api/*` requests (closing local Ollama port-scan oracle), 5 MB body cap (`413`), and destroyed-response guards (PR #24).
- Team QA Server persists only `0600` metadata/hashes (`submissions.json` and append-only `audit-log.jsonl`) and never writes raw draft prose, PoC bodies, or evidence to disk (PR #35).
- `src/team-server.ts` sets `nosniff`, `no-store`, `no-referrer`, and `X-Frame-Options: DENY` headers with a 10 MB payload cap (`413`).

### Fixed
- Unified `evaluateShipGateCore` in `src/engine-core.ts` & `src/engine.ts`, resolving woven-edit deadlocks and preventing manual Final Output bypasses; `answerable paste` no longer overwrites the clipboard on `FAIL` (PR #24).
- Added mtime/size-invalidated YAML rule caching and config propagation in `src/vale-runner.ts` (PR #24).
- Fixed CommonMark multi-backtick code spans, zero-allocation indented code blocks, arrow-safe (`<token -> observe 200 OK`) HTML scanning, fenced HTML comment exclusion, and `maskIdentifiersForStyle` protecting `s3://`/`ldap://`/`smb://`, ARNs, FQDNs, `Cisco Catalyst`, and `Azure AD Seamless SSO` (PR #25).
- Fixed `TextbookRambling` asset guard, comma-spacing, certainty-preserving `StackedHedging`, `CopulaAvoidance`, hyphen-safe `WordRepetition`, and single-item `in order to` fixes (PR #25).
- Fixed `web/word-export.js` HTML comment stripping outside fences, multi-backtick spans, stashed `<a>` tags, wildcard-safe `*italic*`, code-span/`\|`-aware `splitTableCells`, and table continuation guards (PR #25).
- Fixed CVSS version `3.1` being misread as score, HTTP byte/ms status collisions, query-param substring false matches, UUID/MD5 false commit hashes, and plural consultancy attestations (`We verified`, `Testing confirmed`) (PR #26).
- Fixed `matchesTemplatePath` percent-encoded placeholder URL matching (`%7Bid%7D` -> `{id}`) so full template URLs in reports match concrete evidence paths (PR #32).
- Fixed 10 high-stakes pentest claim-detection blind spots surfaced by Pillar 6 (cross-tenant reads, NTLM relay, offline cracking, `cluster-admin`, anonymous kubelet access, app-private files, physical extraction, exported plaintext PII, default credentials, unsalted MD5/SHA-1) (PR #30).
- Stabilized parallel CI timing tests with JIT/cache warmups and realistic shared-runner thresholds (PR #32).

## [0.2.0] - 2026-12-22

### Added
- Precompiled `dist/` build via `scripts/build-npm.ts` (using Node's built-in `stripTypeScriptTypes`) so `npx answerable` and `npm install -g answerable` run cleanly from `node_modules/` with zero runtime dependencies.
- Tight npm `"files"` whitelist shipping only the CLI, compiled `dist/` modules, YAML rules, local workbench assets, vector icon, and docs.
- Programmatic exports (`answerable` -> `./dist/engine.js`, `answerable/core` -> `./dist/engine-core.js`).
- Paste-to-Report Workbench (`answerable ui`) and 100% client-side GitHub Pages demo (`https://beitoshi.github.io/answerable/`).
- Two-tier bounded Myers word diff inside a dedicated Review Changes modal (`#diffModal`).
- Ground Truth cross-checking (`git diff`, `--diff-file`, Burp/curl logs, PoC output) and deterministic CVSS 3.1 vector-vs-score verification.
- Advisory structural clarity checks (`clarity-core.ts`) for run-ons, dense paragraphs, abstract fog, and redundant echoes.
- 5-pillar benchmark suite (`npm run benchmark`) with CI SLA assertions and GitHub Actions workflow (`.github/workflows/ci.yml`).
- Hermetic `node_modules` tarball smoke test (`test/npm-pack.test.ts`).

### Changed
- Dynamic `--version` output in `src/cli.ts` read from `package.json`.
- Bumped `RULE_VERSION` in `src/receipts.ts` to `0.2.0`.
- Upgraded Word export (`web/word-export.js`) to support GFM tables, protected inline SQL wildcards, `<ol start="N">`, nested bullets, safe links, blockquotes, and `h1`-`h6`.
- Hardened local workbench security with strict CSP (no `'unsafe-inline'`), `Host`/`Origin` checks, `0600` config permissions, loopback Ollama URL validation, and tab-scoped `sessionStorage`.
- Improved accessibility to WCAG 2.2 AA contrast, modal focus traps with `inert` background, semantic `<del>`/`<ins>` diff cues, and keyboard navigation.
- Replaced flat regex masking with linear-time `maskNonProse` and offset-based Stage A/B patching.

### Fixed
- Eliminated `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING` when running Answerable from inside `node_modules/`.
- Fixed `--ci --json` exit codes, `loadGitDiff` flag injection, receipt key normalization, and cached receipt bypasses.
- Fixed false positives and ReDoS risks across `claims-core.ts`, `vale-core.ts`, and `clarity-core.ts`.

## [0.1.0] - 2026-12-12

### Added
- Initial Answerable agent skill (`skills/answerable/SKILL.md`), Vale-style YAML rules, core claim extractor, CLI (`check`, `paste`), and receipt hashing.
