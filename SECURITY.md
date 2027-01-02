# Security Policy

Answerable is designed to process sensitive penetration test reports, security advisories, and internal engineering drafts **offline with zero runtime dependencies**. We take security reports seriously.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Private Vulnerability Reporting**:
1. Open the repository's **Security** tab on GitHub.
2. Click **Report a vulnerability**.
3. Include a concise description, reproduction steps, affected version, and impact.

You can expect an initial acknowledgment within **72 hours** and a status update once the report is reproduced.

## Security Model & Scope

In scope for security reports:
- **Local Workbench (`answerable ui`)**: Loopback-only binding (`127.0.0.1`), strict CSP (no `'unsafe-inline'`), `Host`/`Origin`/`Sec-Fetch-Site` protections, 5 MB request cap, and optional API key isolation (`0600`).
- **On-Prem Team QA Server (`answerable server`)**: Timing-safe SHA-256 Bearer RBAC, tester isolation, zero raw draft prose written to disk, and `ANSWERABLE_DISABLE_CLOUD_LLM=1` enforcement.
- **OOXML / ZIP Parsing (`src/zip.ts`, `src/docx.ts`)**: Zip-bomb limits (`2000` entries, `25 MB` per entry, `100 MB` total), CRC-32 checks, and XML escaping when injecting Word Review Comments.
- **Ed25519 Signed QA Receipts (`src/attestation.ts`)**: Key-swap resistance (`--pub-key`), canonical JSON signing, and tamper detection.
- **Secret & NDA Leak Gate (`src/scope-core.ts`)**: Bypass bugs in secret detection, CIDR scope math, or header/footer scanning.
- **Word Export (`web/word-export.js`)**: HTML/XSS escaping bugs when copying formatted output to clipboard.

Out of scope:
- Style or prose preferences (please use the False Positive / Rule Feedback issue template instead).
- Vulnerabilities requiring physical access to an already-compromised local machine.
- Findings in optional third-party LLM providers configured explicitly by the user.

## Coordinated Disclosure

Once a fix is ready, we will ship a patch release, credit reporters who wish to be named, and publish a security advisory.
