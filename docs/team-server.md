# On-Prem Team QA Server

The Team QA Server (`answerable server`) provides a zero-dependency, self-hosted QA API and privacy-first **QA Lead Approval Queue** for pentest consultancies and internal security teams.

## Security Guarantees

- **Zero egress by default:** `ANSWERABLE_DISABLE_CLOUD_LLM` defaults to `1`.
- **Timing-safe Bearer RBAC:** Incoming tokens are hashed with SHA-256 and compared via `crypto.timingSafeEqual`. Raw tokens are never logged or returned.
- **No raw prose persisted:** `<dataDir>/submissions.json` (`0600`, atomic writes) and `<dataDir>/audit-log.jsonl` (`0600`, append-only) store only SHA-256 hashes, engagement names, basenames, counts, reviewer notes, and signed attestations.
- **HTTP hardening:** Every response includes `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`. Request bodies are capped at 10 MB (`413`).
- **Hardened container:** `Dockerfile` runs as non-root `USER node`; `docker-compose.yml` enables `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and loopback port binding (`127.0.0.1:8443:8443`) for termination behind your internal TLS reverse proxy.

## 1. Generate Token Hashes

Prefer storing `tokenSha256` hashes instead of plaintext tokens:

```bash
# Generate a random token and print its SHA-256 hex digest
node -e "const c=require('crypto');const t=c.randomBytes(24).toString('base64url');console.log({token:t,tokenSha256:c.createHash('sha256').update(t).digest('hex')});"
```

Create a JSON token array (`tokens.json`, mode `0600`):

```json
[
  { "id": "t1", "name": "Alice Tester", "role": "tester", "tokenSha256": "<64-char-hex-sha256>" },
  { "id": "l1", "name": "Dana QA Lead", "role": "qa_lead", "tokenSha256": "<64-char-hex-sha256>" }
]
```

## 2. Run Locally or via Docker Compose

### Direct CLI

```bash
answerable server \
  --host 127.0.0.1 \
  --port 8443 \
  --data-dir ./.answerable-server \
  --tokens-file ./tokens.json \
  --policy ./rules/policies/pentest-consultancy.json
```

### Docker Compose

```bash
export ANSWERABLE_TEAM_TOKENS='[{"id":"l1","name":"Dana QA Lead","role":"qa_lead","tokenSha256":"<64-char-hex-sha256>"}]'
docker compose up -d --build
```

An Ed25519 signing keypair is automatically generated at `/data/keys/answerable-ed25519.{key,pub}` (`0600`/`0644`) on first boot (or pass `--sign-key <file.key>` to supply an existing key).

## 3. RBAC Matrix

| Endpoint | Unauthenticated | `tester` | `qa_lead` / `admin` |
| --- | :---: | :---: | :---: |
| `GET /healthz` | Yes | Yes | Yes |
| `GET /v1/me` | No | Yes | Yes |
| `GET /v1/signing-key` | No | Yes | Yes |
| `POST /v1/check`, `/v1/docx`, `/v1/audit` | No | Yes | Yes |
| `POST /v1/submissions` | No | Yes | Yes |
| `GET /v1/submissions` | No | Own only | All |
| `GET /v1/submissions/:id` | No | Own only | All |
| `POST /v1/submissions/:id/approve` | No | No (`403`) | Yes |
| `POST /v1/submissions/:id/reject` | No | No (`403`) | Yes |
| `GET /v1/audit-log` | No | No (`403`) | Yes |

## 4. API Reference & Workflow Examples

### Health Check

```bash
curl -s http://127.0.0.1:8443/healthz
```

### Stateless Draft Check

```bash
curl -s -X POST http://127.0.0.1:8443/v1/check \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"text":"During testing, /api/v1/login allowed auth bypass.","profile":"finding"}'
```

### Submit a Deliverable for QA Lead Approval

Accepted `artifactKind` values: `markdown` (uses `contentText`), `docx` (uses `contentBase64`), `platform_export` (uses `contentBase64` or `contentText`).

```bash
curl -s -X POST http://127.0.0.1:8443/v1/submissions \
  -H "Authorization: Bearer <TESTER_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "engagement": "Acme Q4 Web",
    "artifactName": "acme-report.docx",
    "artifactKind": "docx",
    "contentBase64": "<BASE64_DOCX>"
  }'
```

Submissions that pass the automated gate enter status `pending_qa`. Submissions with failures enter status `needs_fix`.

### Approve (Mint Ed25519 Attestation) or Reject

Approving a failing (`needs_fix`) submission requires `overrideReason` (minimum 10 characters); otherwise the server returns `400`.

```bash
# Approve and mint signed Ed25519 attestation
curl -s -X POST http://127.0.0.1:8443/v1/submissions/<SUBMISSION_ID>/approve \
  -H "Authorization: Bearer <QA_LEAD_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"note":"Verified evidence traces match report claims."}'

# Reject with required explanation
curl -s -X POST http://127.0.0.1:8443/v1/submissions/<SUBMISSION_ID>/reject \
  -H "Authorization: Bearer <QA_LEAD_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"note":"Replace unverified CVSS score and resubmit."}'
```

### Verify Server Attestation Offline

```bash
# Fetch the server's public key once and pin it
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8443/v1/signing-key \
  | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(d.publicKeyPem);" \
  > firm-qa.pub

# Verify deliverable bytes offline
answerable verify acme-report.docx \
  --attestation acme-report.answerable.json \
  --pub-key firm-qa.pub
```
