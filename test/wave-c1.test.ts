import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { buildPages } from '../scripts/build-pages.ts';
import { analyzeDraft, evaluateShipGate } from '../src/engine.ts';
import { redactSecretsInText, scanScopeAndSecrets } from '../src/scope-core.ts';
import { handleUiRequest } from '../src/ui-server.ts';

async function invokeUi(
  method: string,
  url: string,
  body?: unknown,
): Promise<{ status: number; body: string; headers: Record<string, string> }> {
  const chunks: Buffer[] = [];
  let status = 200;
  let respHeaders: Record<string, string> = {};
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = { host: '127.0.0.1:4321' };
  const res = {
    writableEnded: false,
    destroyed: false,
    writeHead(code: number, hdrs?: Record<string, string>) {
      status = code;
      if (hdrs) respHeaders = hdrs;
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

  const done = handleUiRequest(req, res);
  if (body !== undefined) (req as unknown as PassThrough).write(JSON.stringify(body));
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8'), headers: respHeaders };
}

test('unredacted secrets inside fenced PoC blocks fail Ship Gate and redact cleanly', async () => {
  const liveJwt = [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0',
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  ].join('.');
  const fakeAwsKey = ['AKIA', 'Z7X8Y9W0', 'ABCD1234'].join('');
  const fakeConn = ['postgres://admin:', 'Sup3rS3cretPw!', '@db.acme.local:5432/app'].join('');
  const fakePemBegin = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('');
  const fakePemEnd = ['-----END ', 'RSA PRIVATE KEY-----'].join('');
  const fakeExampleAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
  const draft = [
    'Testing /api/v1/export on 10.10.4.5 with curl reproduced data exposure:',
    '```http',
    'GET /api/v1/export HTTP/1.1',
    `Authorization: Bearer ${liveJwt}`,
    `X-AWS-Key: ${fakeAwsKey}`,
    `DB: ${fakeConn}`,
    '```',
    '```pem',
    fakePemBegin,
    'MIIEowIBAAKCAQEA1234567890',
    fakePemEnd,
    '```',
  ].join('\n');

  const findings = scanScopeAndSecrets(draft, { profile: 'finding' });
  assert.ok(findings.some((f) => f.redactedReplacement === '[REDACTED_JWT]'));
  assert.ok(findings.some((f) => f.redactedReplacement === '[REDACTED_AWS_KEY]'));
  assert.ok(findings.some((f) => f.redactedReplacement === '[REDACTED_CONN_STRING]'));
  assert.ok(findings.some((f) => f.redactedReplacement === '[REDACTED_PRIVATE_KEY]'));

  const analysis = await analyzeDraft(draft, { profile: 'finding' });
  const gateBefore = evaluateShipGate(draft, analysis, []);
  assert.equal(gateBefore.passed, false);
  assert.ok((gateBefore.scopeFindingsRemaining ?? 0) >= 4);

  const redacted = redactSecretsInText(draft, findings);
  assert.equal(redacted.redactedCount, findings.length);
  assert.equal(redacted.text.includes('Sup3rS3cretPw'), false);
  assert.equal(redacted.text.includes(fakeAwsKey), false);
  assert.equal(redacted.text.includes(liveJwt), false);
  assert.ok(redacted.text.includes('[REDACTED_JWT]'));
  assert.equal(scanScopeAndSecrets(redacted.text, { profile: 'finding' }).length, 0);

  // Known placeholders must produce 0 false positives
  const safe = [
    'Authorization: Bearer <REDACTED_TOKEN>',
    `AWS_ACCESS_KEY_ID=${fakeExampleAws}`,
    'postgres://user:password@localhost:5432/db',
  ].join('\n');
  assert.equal(scanScopeAndSecrets(safe, { profile: 'finding' }).length, 0);
});

test('cross-client contamination and out-of-scope assets block delivery while allowed/reference assets pass', () => {
  const scope = {
    clientName: 'Acme',
    allowedDomains: ['acme.com', '*.acme.local'],
    allowedCidrs: ['10.10.0.0/16'],
    allowedAwsAccounts: ['123456789012'],
    forbiddenClients: ['Globex', 'globex.internal', '10.99.0.0/16'],
  };

  const dirty = [
    'Leftover note from Globex engagement referencing portal.globex.internal and 10.99.4.12.',
    'Also saw traffic to 172.16.5.9, api.othercorp.com, and arn:aws:iam::999988887777:role/Admin.',
    'In-scope target: api.acme.com (10.10.4.5), arn:aws:iam::123456789012:role/App.',
    'Reference: https://owasp.org/Top10 and loopback 127.0.0.1 / metadata 169.254.169.254.',
  ].join('\n');

  const findings = scanScopeAndSecrets(dirty, { profile: 'finding', scope });
  assert.ok(findings.some((f) => f.category === 'cross_client_leak' && f.match === 'Globex'));
  assert.ok(findings.some((f) => f.category === 'cross_client_leak' && f.match === 'portal.globex.internal'));
  assert.ok(findings.some((f) => f.category === 'cross_client_leak' && f.match === '10.99.4.12'));
  assert.ok(findings.some((f) => f.category === 'out_of_scope_asset' && f.match === '172.16.5.9'));
  assert.ok(findings.some((f) => f.category === 'out_of_scope_asset' && f.match === 'api.othercorp.com'));
  assert.ok(findings.some((f) => f.category === 'out_of_scope_asset' && f.match.includes('999988887777')));

  assert.equal(findings.some((f) => f.match === '10.10.4.5'), false);
  assert.equal(findings.some((f) => f.match === 'api.acme.com'), false);
  assert.equal(findings.some((f) => f.match === 'owasp.org'), false);
  assert.equal(findings.some((f) => f.match === '127.0.0.1'), false);
  assert.equal(findings.some((f) => f.match === '169.254.169.254'), false);
  assert.equal(findings.some((f) => f.match.includes('123456789012')), false);
});

test('CLI --scope --ci, ui-server /api/redact-secrets, and static browser bundle enforce scope & redaction', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wavec1-'));
  try {
    const scopeFile = join(dir, 'scope.json');
    const findingFile = join(dir, 'finding.md');
    writeFileSync(
      scopeFile,
      JSON.stringify({
        allowedDomains: ['acme.com'],
        forbiddenClients: ['Globex'],
      }),
      'utf8',
    );
    writeFileSync(
      findingFile,
      'During testing on api.acme.com, we reused a script from Globex.\n```http\nGET /api/v1/health HTTP/1.1\n```',
      'utf8',
    );

    let exitCode = 0;
    let stdout = '';
    try {
      execFileSync(
        process.execPath,
        ['bin/answerable.js', 'check', findingFile, '--profile', 'finding', '--scope', scopeFile, '--ci', '--json'],
        { encoding: 'utf8' },
      );
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      stdout = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const parsed = JSON.parse(stdout) as { ci: { passed: boolean; reasons: string[] } };
    assert.equal(parsed.ci.passed, false);
    assert.ok(parsed.ci.reasons.some((r) => /scope\/NDA\/secret/i.test(r)));

    // UI server /api/redact-secrets
    const redactRes = await invokeUi('POST', '/api/redact-secrets', {
      text: `AWS key ${['AKIA', 'Z7X8Y9W0', 'ABCD1234'].join('')} in PoC.`,
      profile: 'finding',
    });
    assert.equal(redactRes.status, 200);
    const redactJson = JSON.parse(redactRes.body) as { text: string; redactedCount: number };
    assert.equal(redactJson.redactedCount, 1);
    assert.ok(redactJson.text.includes('[REDACTED_AWS_KEY]'));

    // UI exposes scope drawer cleanly under strict CSP
    const home = await invokeUi('GET', '/');
    assert.ok(home.body.includes('id="scopeBox"'));
    assert.ok(home.body.includes('id="scopeForbidden"'));
    assert.equal(/\sstyle=/.test(home.body), false);

    // Static browser bundle includes scope-core.js with zero node: imports and full parity
    const pagesOut = join(dir, 'pages');
    const built = buildPages(pagesOut);
    assert.ok(built.modules.includes('scope-core.js'));
    const scopeJs = readFileSync(join(pagesOut, 'web', 'engine', 'scope-core.js'), 'utf8');
    assert.equal(/(?:from|import)\s+['"]node:/.test(scopeJs), false);

    const browserMod = (await import(pathToFileURL(join(pagesOut, 'web', 'engine', 'scope-core.js')).href)) as {
      scanScopeAndSecrets: typeof scanScopeAndSecrets;
    };
    const webHits = browserMod.scanScopeAndSecrets('Mentioned Globex here.', {
      profile: 'finding',
      scope: { forbiddenClients: ['Globex'] },
    });
    assert.equal(webHits.length, 1);
    assert.equal(webHits[0].category, 'cross_client_leak');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
