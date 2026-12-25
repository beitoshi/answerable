# CLI Reference

Requires **Node.js >= 22.6.0**. All commands run 100% locally with zero runtime dependencies.

## Commands Overview

| Command | Purpose |
| --- | --- |
| `answerable check <file\|->` | Scan a Markdown/text draft interactively or in strict CI mode |
| `answerable docx <report.docx>` | Scan a full Word `.docx` report (including headers/footers) and optionally inject native Word Review Comments |
| `answerable audit <export-file>` | Audit a SysReptor, PwnDoc, Dradis, or PlexTrac engagement export (terminal, JSON, Markdown, or SARIF 2.1.0) |
| `answerable paste` | Read clipboard, run interactive Stage A/B review, and write clean text back only when Ship Gate passes |
| `answerable ui` | Start the local Paste-to-Report Workbench on `127.0.0.1` |
| `answerable keygen` | Generate an Ed25519 signing keypair (`0600` private key, `0644` public key) |
| `answerable verify <artifact>` | Verify a signed `answerable.attestation.v1` QA receipt against an artifact |
| `answerable server` | Start the self-hosted Team QA Server with RBAC approval queue |
| `answerable --help` / `--version` | Print usage or package version |

---

## `answerable check`

```bash
answerable check <file|-> [options]
```

| Flag | Description |
| --- | --- |
| `--profile <name>` | `pr`, `adr`, `doc`, `finding`, `memo`, `email`, or `commit` (default: `doc`) |
| `--diff <ref>` | Cross-check draft against `git diff --no-ext-diff <ref> --` |
| `--diff-file <path>` | Cross-check draft against a unified diff file |
| `--ground-truth <file>` | Cross-check against Burp XML, Nuclei JSONL, Nmap XML, Nessus XML, raw HTTP trace, or plain log |
| `--scope <file.json>` | Enforce engagement scope, forbidden prior-client NDA names, and secret leak checks |
| `--policy <file.json>` | Enforce a firm rulepack / house style policy (see [firm-policies.md](firm-policies.md)) |
| `--quick` / `--strict` | Set claim cap mode (`quick`: top 2, default: top 4, `strict`: up to 50). Priority 1 mismatches are never capped |
| `--ci` | Non-interactive gate mode; exits `1` on any failure or inline `answerable-disable` directive |
| `--sign-key <file.key>` | Sign an Ed25519 QA receipt (requires `--ci`) |
| `--attestation-out <file.json>` | Output path for the signed receipt (default: `<artifact>.answerable.json`) |
| `--signer <name>` | Signer display name recorded inside the signed payload |
| `--json` | Emit machine-readable JSON output |

## `answerable docx`

```bash
answerable docx <report.docx> [options]
```

Defaults `--profile` to `finding`. Accepts `--ground-truth`, `--scope`, `--policy`, `--quick`/`--strict`, `--ci`, `--sign-key`, `--attestation-out`, `--signer`, `--json`, plus:

| Flag | Description |
| --- | --- |
| `--annotate <out.docx>` | Write a copy of the `.docx` with native Microsoft Word Review Comments attached to flagged paragraphs (preserves existing human comments and media). When combined with `--sign-key`, hashes the annotated output file |

## `answerable audit`

```bash
answerable audit <export-file> [options]
```

Defaults `--profile` to `finding`. Accepts `--ground-truth`, `--scope`, `--policy`, `--quick`/`--strict`, `--ci`, `--sign-key`, `--attestation-out`, `--signer`, plus:

| Flag | Description |
| --- | --- |
| `--format <fmt>` | `auto` (default), `sysreptor`, `pwndoc`, `dradis`, or `plextrac` |
| `--json` | Emit JSON `EngagementAuditReport` |
| `--markdown` | Emit a Markdown summary table and issue list |
| `--sarif` | Emit valid **SARIF 2.1.0** for GitHub Code Scanning / Security tab |

## `answerable paste`

```bash
answerable paste [--profile finding] [--ground-truth <file>] [--scope <file.json>] [--policy <file.json>] [--quick|--strict]
```

Reads from the OS clipboard (`pbpaste`, `Get-Clipboard`, `wl-paste`, `xclip`, or `xsel`). Writes the patched output back only if the Ship Gate passes. On failure, exits `1` and leaves the clipboard untouched.

## `answerable ui`

```bash
answerable ui [--port 4321]
```

Binds strictly to `127.0.0.1` with strict CSP (no `'unsafe-inline'`), `Host`/`Origin`/`Sec-Fetch-Site` validation, and optional local Ollama or BYO cloud LLM settings stored in `~/.config/answerable/config.json` (mode `0600`).

## `answerable keygen`

```bash
answerable keygen [--out-dir <dir>] [--force] [--json]
```

Creates `<dir>/answerable-ed25519.key` (`0600`) and `<dir>/answerable-ed25519.pub` (`0644`). Default directory: `~/.config/answerable/keys` (`0700`). Refuses to overwrite existing keys unless `--force` is passed.

## `answerable verify`

```bash
answerable verify <artifact> --attestation <file.json> [--pub-key <file.pub>] [--json]
```

Verifies schema (`answerable.attestation.v1`), `ed25519` signature over canonical sorted-key JSON, artifact SHA-256, `passed: true`, and optional pinned public key fingerprint (`--pub-key`). Exits `0` when valid and `1` when invalid.

## `answerable server`

```bash
answerable server [--host 127.0.0.1] [--port 8443] [--data-dir ./.answerable-server] [--tokens-file <file.json>] [--policy <file.json>] [--sign-key <file.key>]
```

Starts the self-hosted Team QA Server. Defaults `ANSWERABLE_DISABLE_CLOUD_LLM=1`. See [team-server.md](team-server.md) for deployment and REST API details.

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Gate passed, attestation valid, or command succeeded |
| `1` | Gate failed (`--ci` or `paste`), attestation invalid (`verify`), or invalid invocation/input error |

## Environment Variables

| Variable | Effect |
| --- | --- |
| `ANSWERABLE_DISABLE_CLOUD_LLM` | Set to `1` to hard-block all outbound cloud LLM requests (default `1` in `server` and Docker) |
| `ANSWERABLE_ALLOWED_LLM_HOSTS` | Comma-separated host allowlist for cloud LLM calls when enabled |
| `ANSWERABLE_LLM` | Opt into `ollama`, `openai`, `anthropic`, or `gemini` (default: offline deterministic rules) |
| `ANSWERABLE_TEAM_TOKENS` | JSON array of `{id, name, role, token \| tokenSha256}` entries for `answerable server` |

## GitHub Actions CI + SARIF Example

```yaml
name: Report QA Gate
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  qa:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
      - name: Audit engagement export and emit SARIF
        run: |
          npx answerable audit exports/findings.json \
            --scope config/scope.json \
            --policy rules/policies/pentest-consultancy.json \
            --ci --sarif > answerable.sarif
      - name: Upload SARIF results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: answerable.sarif
```
