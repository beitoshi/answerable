import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import test from 'node:test';
import { analyzeDraft, evaluateShipGate } from '../src/engine.ts';
import { formatPrReceiptFooter, saveReceipt, verifyReceiptForText } from '../src/receipts.ts';
import { handleUiRequest } from '../src/ui-server.ts';
import { validateAnswer } from '../src/validator.ts';

test('PR diff flow detects unattributed metrics and scope mismatch', async () => {
  const prDraft =
    'This change reduces p95 latency by 40%. It also eliminates retry storms across all services.';
  const diff = 'diff --git a/services/billing-worker/retry.go b/services/billing-worker/retry.go\n+backoff()';

  const analysis = await analyzeDraft(prDraft, { profile: 'pr', diff });
  assert.ok(analysis.claims.length >= 2);
  assert.equal(analysis.claims[0].diffMismatch, true);
});

test('validateAnswer rejects AI boilerplate and empty answers', () => {
  const empty = validateAnswer('   ', 'woven');
  assert.equal(empty.valid, false);

  const aiAnswer = validateAnswer('This robust holistic approach leverages synergy.', 'woven');
  assert.equal(aiAnswer.valid, false);

  const realAnswer = validateAnswer(
    'GET /api/v2/invoices/1042 with Tenant A bearer token returned HTTP 200.',
    'woven',
  );
  assert.equal(realAnswer.valid, true);
});

test('evaluateShipGate passes pentest finding once bloat is cut and claims are defended', async () => {
  const cleanFinding =
    'Authenticated user in Tenant A can read Tenant B invoices via GET /api/v2/invoices/{id}. ' +
    'Evidence: GET /api/v2/invoices/1042 with a Tenant A bearer token returned HTTP 200 with Tenant B data.';

  const analysis = await analyzeDraft(cleanFinding, { profile: 'finding' });
  const resolutions = analysis.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'woven' as const,
    answer: 'Verified on staging with Tenant A token returning HTTP 200 for Tenant B invoice 1042.',
  }));

  const report = evaluateShipGate(cleanFinding, analysis, resolutions);
  assert.equal(report.passed, true);
  assert.equal(report.groundedSpecifics.passed, true);
});

test('receipts persist and verify without storing raw answers, and PR footer verifies', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-test-'));
  try {
    const text = 'Adds rate limiting to POST /api/login (10 req/min per IP).';
    saveReceipt(
      'README.md',
      text,
      'doc',
      [{ claimId: 'abc', claimText: text, resolution: 'recorded', answer: 'SECRET_INTERNAL_CONTEXT' }],
      dir,
    );
    const check = verifyReceiptForText('README.md', text, dir);
    assert.equal(check.valid, true);
    assert.equal(JSON.stringify(check.receipt).includes('SECRET_INTERNAL_CONTEXT'), false);

    const prWithFooter = `${text}\n\n${formatPrReceiptFooter(text)}`;
    assert.equal(verifyReceiptForText('PR', prWithFooter, dir).valid, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

async function invokeUi(method: string, url: string, body?: unknown): Promise<{ status: number; body: string }> {
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  const chunks: Buffer[] = [];
  let status = 200;
  const res = {
    writeHead(code: number) {
      status = code;
      return this;
    },
    end(data?: string | Buffer) {
      if (data) chunks.push(typeof data === 'string' ? Buffer.from(data) : data);
    },
  } as unknown as ServerResponse;

  const done = handleUiRequest(req, res);
  if (body !== undefined) {
    (req as unknown as PassThrough).write(JSON.stringify(body));
  }
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8') };
}

test('local UI request handler serves HTML and analyzes drafts', async () => {
  const home = await invokeUi('GET', '/');
  assert.equal(home.status, 200);
  assert.ok(home.body.includes('Answerable'));

  const res = await invokeUi('POST', '/api/analyze', {
    text: "Let's delve into this robust change reducing latency by 40%.",
    profile: 'finding',
  });
  assert.equal(res.status, 200);
  const data = JSON.parse(res.body) as { tells: unknown[]; claims: unknown[] };
  assert.ok(data.tells.length >= 2);
  assert.ok(data.claims.length >= 1);
});

test('HackerOne Basecamp CVE-2017-8291 finding has zero false tells, flags CVE/RCE claims, and passes once defended', async () => {
  const h1Finding = [
    "A critical flaw in Basecamp's profile image upload function leads to remote command execution. Images are converted on the server side, but not only image files but also PostScript/EPS files are accepted (if renamed to .gif). This is probably due to ImageMagick / GraphicsMagick being used for image conversion, which calls a PostScript interpreter (Ghostscript) if the input file starts with '%!'. The used Ghostscript version however has a security bug (CVE-2017-8291) leading to remote command execution.",
    "/Proof of concept/: Upload the attached rce.gif file as profile image (change the `ping -c1 attacker.com' to some other shell command).",
    '/Mitigation/: Upgrade Ghostscript; also, before processing uploaded images make sure they are real image files (e.g. based on magic header)',
    'Impact',
    'Gain a remote shell; from here start exploitation/privilege escalation',
  ].join('\n');

  const analysis = await analyzeDraft(h1Finding, { profile: 'finding' });
  assert.equal(analysis.tells.length, 0);
  assert.equal(analysis.bloat.length, 0);
  assert.ok(analysis.claims.length >= 2);
  assert.equal(analysis.groundedSpecifics.passed, true);

  const resolutions = analysis.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'woven' as const,
    answer: 'Verified ping -c1 callback from target server using rce.gif upload.',
  }));
  const report = evaluateShipGate(h1Finding, analysis, resolutions);
  assert.equal(report.passed, true);
});
