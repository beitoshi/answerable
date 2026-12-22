# Changelog

All notable changes to Answerable are documented in this file.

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
