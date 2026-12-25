import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { verifyAttestation, type SignedQaAttestation } from '../src/attestation.ts';
import { createTeamServerHandler } from '../src/team-server.ts';
import { writeZip } from '../src/zip.ts';

async function invoke(
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
  method: string,
  url: string,
  options: { token?: string; body?: unknown; rawBody?: string } = {},
): Promise<{ status: number; body: string; headers: Record<string, string> }> {
  const chunks: Buffer[] = [];
  let status = 200;
  let headers: Record<string, string> = {};
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = {
    host: '127.0.0.1:8443',
    ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
  };
  const res = {
    writableEnded: false,
    destroyed: false,
    writeHead(code: number, hdrs?: Record<string, string>) {
      status = code;
      if (hdrs) headers = hdrs;
      return this;
    },
    end(chunk?: string | Buffer) {
      if (chunk !== undefined) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      (this as unknown as { writableEnded: boolean }).writableEnded = true;
      return this;
    },
  } as unknown as ServerResponse;

  const done = handler(req, res);
  if (options.rawBody !== undefined) {
    (req as unknown as PassThrough).write(options.rawBody);
  } else if (options.body !== undefined) {
    (req as unknown as PassThrough).write(JSON.stringify(options.body));
  }
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8'), headers };
}

function buildDocx(text: string): Buffer {
  const ct =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
    '<Default Extension="xml" ContentType="application/xml"/>' +
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
    '</Types>';
  const rels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
    '</Relationships>';
  const docRels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>';
  const documentXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
    '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Redis Exposure</w:t></w:r></w:p>' +
    `<w:p><w:r><w:t>${text}</w:t></w:r></w:p>` +
    '</w:body></w:document>';
  return writeZip([
    { name: '[Content_Types].xml', data: Buffer.from(ct, 'utf8') },
    { name: '_rels/.rels', data: Buffer.from(rels, 'utf8') },
    { name: 'word/document.xml', data: Buffer.from(documentXml, 'utf8') },
    { name: 'word/_rels/document.xml.rels', data: Buffer.from(docRels, 'utf8') },
  ]);
}

test('Team QA Server enforces auth, security headers, stateless policy endpoints, and payload cap', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-e2-'));
  const testerTok = ['tok', 'tester', 'alpha01'].join('-');
  const leadTok = ['tok', 'qalead', 'bravo02'].join('-');
  try {
    const ctx = createTeamServerHandler({
      dataDir: dir,
      tokens: [
        { id: 'u-t1', name: 'Alice Tester', role: 'tester', token: testerTok },
        { id: 'u-l1', name: 'Bob Lead', role: 'qa_lead', token: leadTok },
      ],
      policy: {
        name: 'Acme Firm Policy',
        bannedTerms: [{ term: 'hacker', replacement: 'threat actor' }],
      },
    });

    // Unauthenticated healthz succeeds with security headers
    const health = await invoke(ctx.handler, 'GET', '/healthz');
    assert.equal(health.status, 200);
    assert.equal(health.headers['X-Content-Type-Options'], 'nosniff');
    assert.equal(health.headers['Cache-Control'], 'no-store');
    assert.equal(health.headers['X-Frame-Options'], 'DENY');
    const healthJson = JSON.parse(health.body) as { keyId: string; cloudLlmDisabled: boolean; policyName: string };
    assert.equal(healthJson.keyId, ctx.keyId);
    assert.equal(healthJson.cloudLlmDisabled, true);
    assert.equal(healthJson.policyName, 'Acme Firm Policy');

    // Missing/bad token rejected
    assert.equal((await invoke(ctx.handler, 'GET', '/v1/me')).status, 401);
    assert.equal((await invoke(ctx.handler, 'GET', '/v1/submissions', { token: 'wrong-token-value' })).status, 401);

    // Stateless /v1/check applies server policy
    const check = await invoke(ctx.handler, 'POST', '/v1/check', {
      token: testerTok,
      body: { text: 'A hacker probed /api/v1/login.' },
    });
    assert.equal(check.status, 200);
    const checkJson = JSON.parse(check.body) as { policyViolations: Array<{ ruleId: string }> };
    assert.ok(checkJson.policyViolations.some((v) => v.ruleId === 'policy/banned-term'));

    // Stateless /v1/docx with annotate
    const docx = buildDocx('A hacker accessed 10.10.1.25:6379.');
    const docxResp = await invoke(ctx.handler, 'POST', '/v1/docx', {
      token: testerTok,
      body: { docxBase64: docx.toString('base64'), annotate: true },
    });
    assert.equal(docxResp.status, 200);
    const docxJson = JSON.parse(docxResp.body) as { passed: boolean; annotatedDocxBase64: string };
    assert.equal(docxJson.passed, false);
    assert.ok(docxJson.annotatedDocxBase64.length > 20);

    // Stateless /v1/audit
    const auditResp = await invoke(ctx.handler, 'POST', '/v1/audit', {
      token: testerTok,
      body: {
        exportText: JSON.stringify({
          flaws: [
            {
              flaw_id: 'f1',
              title: 'Redis Exposure',
              description: 'Redis on 10.10.1.25:6379 accepts unauthenticated INFO commands.',
              recommendations: 'Bind Redis to loopback and enable ACL auth.',
            },
          ],
        }),
      },
    });
    assert.equal(auditResp.status, 200);
    assert.equal((JSON.parse(auditResp.body) as { passed: boolean }).passed, true);

    // Oversized body rejected with 413
    const huge = await invoke(ctx.handler, 'POST', '/v1/check', {
      token: testerTok,
      rawBody: 'a'.repeat(10 * 1024 * 1024 + 64),
    });
    assert.equal(huge.status, 413);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('RBAC approval queue mints verifiable Ed25519 attestation, hides raw prose, and isolates testers', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-e2-rbac-'));
  const t1Tok = ['tok', 'tester', 'one1111'].join('-');
  const t2Tok = ['tok', 'tester', 'two2222'].join('-');
  const leadTok = ['tok', 'lead', 'qa33333'].join('-');
  const leadSha = createHash('sha256').update(leadTok, 'utf8').digest('hex');

  try {
    const ctx = createTeamServerHandler({
      dataDir: dir,
      tokens: [
        { id: 't1', name: 'Alice Tester', role: 'tester', token: t1Tok },
        { id: 't2', name: 'Charlie Tester', role: 'tester', token: t2Tok },
        { id: 'l1', name: 'Dana QA Lead', role: 'qa_lead', tokenSha256: leadSha },
      ],
    });

    const uniqueSecretPhrase = 'UNIQUE-CONFIDENTIAL-CLIENT-FINDING-TEXT-9876';
    const cleanDocx = buildDocx(
      `Redis on 10.10.1.25:6379 exposes ${uniqueSecretPhrase}. Bind Redis to loopback and enable ACL auth.`,
    );

    // Tester 1 submits clean docx -> pending_qa
    const subResp = await invoke(ctx.handler, 'POST', '/v1/submissions', {
      token: t1Tok,
      body: {
        engagement: 'Acme Q4',
        artifactName: '/tmp/local/acme-report.docx',
        artifactKind: 'docx',
        contentBase64: cleanDocx.toString('base64'),
      },
    });
    assert.equal(subResp.status, 201);
    const sub = JSON.parse(subResp.body) as { id: string; status: string; artifactName: string; gatePassed: boolean };
    assert.equal(sub.status, 'pending_qa');
    assert.equal(sub.gatePassed, true);
    assert.equal(sub.artifactName, 'acme-report.docx');

    // Persisted queue file stores NO raw prose and has 0600 permissions
    const persistedPath = join(dir, 'submissions.json');
    const persistedRaw = readFileSync(persistedPath, 'utf8');
    assert.equal(persistedRaw.includes(uniqueSecretPhrase), false);
    assert.equal(statSync(persistedPath).mode & 0o777, 0o600);

    // Tester 2 cannot read Tester 1 submission
    assert.equal((await invoke(ctx.handler, 'GET', `/v1/submissions/${sub.id}`, { token: t2Tok })).status, 403);
    const t2List = JSON.parse((await invoke(ctx.handler, 'GET', '/v1/submissions', { token: t2Tok })).body) as {
      submissions: unknown[];
    };
    assert.equal(t2List.submissions.length, 0);

    // Testers cannot approve, reject, or read audit log
    assert.equal((await invoke(ctx.handler, 'POST', `/v1/submissions/${sub.id}/approve`, { token: t1Tok, body: {} })).status, 403);
    assert.equal((await invoke(ctx.handler, 'POST', `/v1/submissions/${sub.id}/reject`, { token: t1Tok, body: { note: 'no' } })).status, 403);
    assert.equal((await invoke(ctx.handler, 'GET', '/v1/audit-log', { token: t1Tok })).status, 403);

    // QA Lead approves -> mints valid Ed25519 attestation
    const approveResp = await invoke(ctx.handler, 'POST', `/v1/submissions/${sub.id}/approve`, {
      token: leadTok,
      body: { note: 'Verified against staging Burp trace.' },
    });
    assert.equal(approveResp.status, 200);
    const approved = JSON.parse(approveResp.body) as {
      submission: { status: string };
      attestation: SignedQaAttestation;
    };
    assert.equal(approved.submission.status, 'approved');

    const keyResp = JSON.parse((await invoke(ctx.handler, 'GET', '/v1/signing-key', { token: t1Tok })).body) as {
      publicKeyPem: string;
    };
    const verified = verifyAttestation(approved.attestation, cleanDocx, {
      expectedPublicKeyPem: keyResp.publicKeyPem,
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.payload?.signer, 'Dana QA Lead');

    // Failing submission requires overrideReason on approve and supports reject
    const failSub = JSON.parse(
      (
        await invoke(ctx.handler, 'POST', '/v1/submissions', {
          token: t1Tok,
          body: {
            engagement: 'Acme Q4',
            artifactName: 'draft.md',
            artifactKind: 'markdown',
            contentText: 'We utilize robust controls across endpoints.',
          },
        })
      ).body,
    ) as { id: string; status: string };
    assert.equal(failSub.status, 'needs_fix');
    assert.equal(
      (await invoke(ctx.handler, 'POST', `/v1/submissions/${failSub.id}/approve`, { token: leadTok, body: {} })).status,
      400,
    );
    const rejectResp = await invoke(ctx.handler, 'POST', `/v1/submissions/${failSub.id}/reject`, {
      token: leadTok,
      body: { note: 'Remove AI tells and resubmit.' },
    });
    assert.equal(rejectResp.status, 200);
    assert.equal((JSON.parse(rejectResp.body) as { submission: { status: string } }).submission.status, 'rejected');

    // Audit log records every event
    const auditLog = JSON.parse((await invoke(ctx.handler, 'GET', '/v1/audit-log', { token: leadTok })).body) as {
      entries: Array<{ event: string }>;
    };
    assert.ok(auditLog.entries.some((e) => e.event === 'submission_created'));
    assert.ok(auditLog.entries.some((e) => e.event === 'submission_approved'));
    assert.ok(auditLog.entries.some((e) => e.event === 'submission_rejected'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Dockerfile and docker-compose.yml enforce non-root, zero-egress, and hardened defaults', () => {
  const dockerfile = readFileSync('Dockerfile', 'utf8');
  assert.ok(dockerfile.includes('USER node'));
  assert.ok(dockerfile.includes('ANSWERABLE_DISABLE_CLOUD_LLM=1'));
  assert.ok(dockerfile.includes('HEALTHCHECK'));

  const compose = readFileSync('docker-compose.yml', 'utf8');
  assert.ok(compose.includes('read_only: true'));
  assert.ok(compose.includes('no-new-privileges:true'));
  assert.ok(compose.includes('cap_drop:'));
  assert.ok(compose.includes('ANSWERABLE_DISABLE_CLOUD_LLM: "1"'));
  assert.ok(compose.includes('127.0.0.1:8443:8443'));
});
