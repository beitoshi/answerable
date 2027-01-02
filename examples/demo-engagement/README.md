# 30-Second Pentest QA Demo

This directory contains a realistic, fully synthetic engagement bundle so you can test Answerable end-to-end without preparing your own files. Zero real secrets or client data are included.

## What Is Inside

- `draft-report.docx`: An AI-assisted Word finding with a metadata table, custom/outline headings, monospace PoC code block, and footer. It intentionally includes:
  - AI tells (`delve`, `robust`) in prose (while `PoC` monospace code blocks stay clean)
  - A **CVSS vs. Severity mismatch** (`Severity: Low` in the table vs. CVSS 3.1 `6.5` Medium)
  - An **auth contradiction** (claims `unauthenticated attacker` while Burp shows `Authorization: Bearer`)
  - A **firm policy violation** (banned term `hacker` under `rules/policies/pentest-consultancy.json`)
  - A **cross-client NDA leak** in the body (`staging.globex.internal`) and in the **Word footer** (`Globex Corp`)
- `evidence/burp-export.xml`: Base64-encoded Burp Suite XML exchange for `GET /api/v2/invoices/42`
- `evidence/nmap-scan.xml`: Nmap XML showing `10.10.4.20:443/tcp open https`
- `scope.json`: Authorized Acme assets and forbidden prior client `Globex`

## 1. Run Whole-Report `.docx` QA + Inject Native Word Review Comments

```bash
npx answerable docx examples/demo-engagement/draft-report.docx \
  --annotate /tmp/draft-report-qa.docx \
  --ground-truth examples/demo-engagement/evidence \
  --scope examples/demo-engagement/scope.json \
  --policy rules/policies/pentest-consultancy.json
```

(From a local clone, replace `npx answerable` with `node bin/answerable.js`.)

Expected highlights:
- `Answerable DOCX QA Gate: FAIL`
- Multi-format evidence parsed: `Burp XML (1 request) · Nmap XML (1 host, 1 open port)`
- Flags `tells`, `mismatches` (CVSS severity + auth contradiction), `scopeFindings` (body `globex.internal`), `headerFooterLeaks` (`word/footer1.xml` `Globex`), and `policyViolations` (`hacker`)
- Writes `/tmp/draft-report-qa.docx` with native Microsoft Word Review Comments attached directly to the affected paragraphs (including table cells)

## 2. Sign & Verify an Offline Ed25519 QA Receipt

```bash
# Generate a local Ed25519 keypair (private key mode 0600)
npx answerable keygen --out-dir /tmp/qa-keys

# Sign the annotated deliverable bytes
npx answerable docx examples/demo-engagement/draft-report.docx \
  --annotate /tmp/draft-report-qa.docx \
  --ground-truth examples/demo-engagement/evidence \
  --scope examples/demo-engagement/scope.json \
  --policy rules/policies/pentest-consultancy.json \
  --sign-key /tmp/qa-keys/answerable-ed25519.key \
  --signer "Demo QA Lead"

# Verify offline (fails by default for FAIL receipts unless inspected explicitly)
npx answerable verify /tmp/draft-report-qa.docx \
  --attestation /tmp/draft-report-qa.docx.answerable.json \
  --pub-key /tmp/qa-keys/answerable-ed25519.pub
```

## 3. Try It in the Offline Browser Workbench

Open **[beitoshi.github.io/answerable](https://beitoshi.github.io/answerable/)** (or run `npx answerable ui`):
1. Select the **Pentest Finding (IDOR)** sample (auto-scans with Burp ground truth).
2. Open **Ground Truth** and click **Load file(s)** to select both `evidence/burp-export.xml` and `evidence/nmap-scan.xml` at once.
3. Open **Scope, Leak Guard & Firm Policy**, set forbidden clients to `Globex, globex.internal, 10.99.0.0/16`, pick **Pentest Consultancy Standard**, and re-scan.

All analysis runs 100% locally in memory with zero draft text uploaded.
