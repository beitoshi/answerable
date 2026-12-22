import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { handleUiRequest } from '../src/ui-server.ts';
import {
  loadUserSettings,
  sanitizeSettingsForUi,
  saveUserSettings,
} from '../src/user-settings.ts';
import { computeDiffBlocks, computeWordDiff } from '../web/diff.js';
import { markdownToPlainText, markdownToWordHtml } from '../web/word-export.js';

async function invoke(
  method: string,
  url: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: string; headers: Record<string, string> }> {
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = headers;
  const chunks: Buffer[] = [];
  let status = 200;
  let respHeaders: Record<string, string> = {};
  const res = {
    writeHead(code: number, hdrs?: Record<string, string>) {
      status = code;
      if (hdrs) respHeaders = hdrs;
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
  return { status, body: Buffer.concat(chunks).toString('utf8'), headers: respHeaders };
}

test('markdownToWordHtml formats headings, lists, code blocks, inline styles, and escapes XSS', () => {
  const md = [
    '# Finding Title',
    '',
    'This **bold** and *italic* text uses `GET /api/login`.',
    '',
    '- First item',
    '- Second item',
    '',
    '1. Step one',
    '2. Step two',
    '',
    '```html',
    '<script>alert(1)</script>',
    '```',
  ].join('\n');

  const html = markdownToWordHtml(md);
  assert.ok(html.includes('<h1 '));
  assert.ok(html.includes('<strong>bold</strong>'));
  assert.ok(html.includes('<em>italic</em>'));
  assert.ok(html.includes('<code '));
  assert.ok(html.includes('<ul '));
  assert.ok(html.includes('<ol '));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.equal(html.includes('<script>'), false);

  const plain = markdownToPlainText('# Title\n\nUse **bold** and `code`.');
  assert.equal(plain, 'Title\n\nUse bold and code.');
});

test('markdownToWordHtml preserves tables, SQL wildcards, step numbering, nested lists, links, blockquotes, and H4', () => {
  const md = [
    '#### CVSS Summary',
    '',
    '| Metric | Value |',
    '| ------ | ----- |',
    '| Base | 7.5 |',
    '',
    '> Verified in staging only.',
    '',
    'Run `SELECT * FROM invoices WHERE org_id = *` and see [OWASP](https://owasp.org) or [bad](javascript:alert(1)).',
    '',
    '- Parent bullet',
    '  - Child bullet',
    '',
    '1. First step',
    '2. Send Burp request:',
    '',
    '```http',
    'GET /api/v1/invoices?a=1&b=2 HTTP/1.1',
    '```',
    '',
    '3. Verify response.',
  ].join('\n');

  const html = markdownToWordHtml(md);
  assert.ok(html.includes('<h4 '));
  assert.ok(html.includes('<table '));
  assert.ok(html.includes('<th '));
  assert.ok(html.includes('<td '));
  assert.ok(html.includes('<blockquote '));
  assert.ok(html.includes('SELECT * FROM invoices WHERE org_id = *'));
  assert.ok(html.includes('href="https://owasp.org"'));
  assert.equal(html.includes('javascript:alert(1)'), false);
  assert.equal((html.match(/<ul /g) ?? []).length, 2);
  assert.ok(html.includes('<ol start="3"'));

  const plain = markdownToPlainText(md);
  assert.ok(plain.includes('SELECT * FROM invoices WHERE org_id = *'));
  assert.ok(plain.includes('GET /api/v1/invoices?a=1&b=2 HTTP/1.1'));
  assert.equal(plain.includes('```'), false);
});

test('computeDiffBlocks normalizes CRLF vs LF and computeWordDiff stays surgical on code paths', () => {
  const lf = 'Line one.\nLine two.\nLine three.';
  const crlf = 'Line one.\r\nLine two.\r\nLine three.';
  const blocks = computeDiffBlocks(crlf, lf);
  assert.equal(blocks.stats.changedBlocks, 0);

  const ops = computeWordDiff(
    'See `src/services/auth/rateLimit.ts:42`.',
    'See `src/services/auth/rateLimit.ts:48`.',
  );
  const delText = ops.filter((o) => o.type === 'del').map((o) => o.text).join('');
  const addText = ops.filter((o) => o.type === 'add').map((o) => o.text).join('');
  assert.equal(delText, '42');
  assert.equal(addText, '48');
});

test('computeWordDiff highlights deletions and additions cleanly', () => {
  const parts = computeWordDiff('The robust fix works.', 'The reliable fix works well.');
  assert.ok(parts.some((p) => p.type === 'del' && p.text.includes('robust')));
  assert.ok(parts.some((p) => p.type === 'add' && p.text.includes('reliable')));
  assert.ok(parts.some((p) => p.type === 'add' && p.text.includes('well')));
});

test('computeWordDiff and computeDiffBlocks stay surgical on large multi-paragraph drafts', () => {
  const middleParas = Array.from(
    { length: 20 },
    (_, i) =>
      `Paragraph ${i + 1}: The service validates tenant ownership against the session cookie and records the audit entry for every authorized request inside the regional cluster.`,
  );
  const original = [
    'Opening line uses a robust validation routine.',
    ...middleParas,
    'Closing line reports a seamless rollout with zero incidents.',
  ].join('\n\n');
  const updated = [
    'Opening line uses a reliable validation routine.',
    ...middleParas,
    'Closing line reports a verified rollout with zero incidents.',
  ].join('\n\n');

  const ops = computeWordDiff(original, updated);
  const rebuiltOrig = ops.filter((o) => o.type !== 'add').map((o) => o.text).join('');
  const rebuiltUpd = ops.filter((o) => o.type !== 'del').map((o) => o.text).join('');
  assert.equal(rebuiltOrig, original);
  assert.equal(rebuiltUpd, updated);

  // Middle paragraphs must stay untouched ('same'), never crossed out.
  const sameText = ops.filter((o) => o.type === 'same').map((o) => o.text).join('');
  assert.ok(sameText.includes('Paragraph 10:'));
  const delText = ops.filter((o) => o.type === 'del').map((o) => o.text).join('');
  assert.equal(delText.includes('Paragraph 10:'), false);
  assert.ok(delText.includes('robust'));
  assert.ok(delText.includes('seamless'));

  const result = computeDiffBlocks(original, updated);
  assert.equal(result.stats.changedBlocks, 2);
  assert.equal(result.stats.deletedWords, 2);
  assert.equal(result.stats.addedWords, 2);
  assert.ok(result.stats.unchangedLines >= 20);
  assert.equal(result.blocks.filter((b) => b.kind === 'changed').length, 2);
  assert.equal(result.blocks.filter((b) => b.kind === 'unchanged').length, 1);
});

test('computeWordDiff handles large single-line paragraphs with multiple small edits', () => {
  const words = Array.from({ length: 350 }, (_, i) => `token${i}`);
  const original = words.join(' ');
  const updatedWords = [...words];
  updatedWords[12] = 'alpha';
  updatedWords[330] = 'omega';
  const updated = updatedWords.join(' ');

  const ops = computeWordDiff(original, updated);
  const rebuiltOrig = ops.filter((o) => o.type !== 'add').map((o) => o.text).join('');
  const rebuiltUpd = ops.filter((o) => o.type !== 'del').map((o) => o.text).join('');
  assert.equal(rebuiltOrig, original);
  assert.equal(rebuiltUpd, updated);

  const delWords = ops
    .filter((o) => o.type === 'del')
    .map((o) => o.text.trim())
    .filter(Boolean);
  const addWords = ops
    .filter((o) => o.type === 'add')
    .map((o) => o.text.trim())
    .filter(Boolean);
  assert.deepEqual(delWords, ['token12', 'token330']);
  assert.deepEqual(addWords, ['alpha', 'omega']);
});

test('user settings store saves with 0600 permissions, preserves apiKey, and never leaks it to UI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-cfg-'));
  const cfgPath = join(dir, 'config.json');
  try {
    saveUserSettings({ provider: 'openai', model: 'gpt-4o-mini', apiKey: 'sk-test-secret' }, cfgPath);
    const mode = statSync(cfgPath).mode & 0o777;
    assert.equal(mode, 0o600);

    // Partial update omits apiKey and must preserve existing secret
    const updated = saveUserSettings({ model: 'gpt-4.1-mini' }, cfgPath);
    assert.equal(updated.model, 'gpt-4.1-mini');
    assert.equal(updated.apiKey, 'sk-test-secret');

    const loaded = loadUserSettings(cfgPath);
    const sanitized = sanitizeSettingsForUi(loaded);
    assert.equal(sanitized.hasApiKey, true);
    assert.equal(sanitized.isLocal, false);
    assert.equal(JSON.stringify(sanitized).includes('sk-test-secret'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ui-server enforces Host/Origin security checks, serves /web assets with CSP, and supports per-item Stage A fix & dismiss', async () => {
  const badHost = await invoke('GET', '/', undefined, { host: 'evil.com' });
  assert.equal(badHost.status, 403);

  const badOrigin = await invoke(
    'POST',
    '/api/settings',
    { provider: 'none' },
    { host: '127.0.0.1:4321', origin: 'https://evil.com' },
  );
  assert.equal(badOrigin.status, 403);

  for (const asset of ['/', '/web/styles.css', '/web/app.js', '/web/word-export.js', '/web/diff.js']) {
    const res = await invoke('GET', asset, undefined, { host: '127.0.0.1:4321' });
    assert.equal(res.status, 200, `Expected 200 for ${asset}`);
    assert.ok(res.headers['content-security-policy'], `Missing CSP header on ${asset}`);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    if (asset === '/') {
      assert.ok(res.body.includes('value="advisory"'), 'Expected Security Advisory sample option');
      assert.ok(res.body.includes('groundTruthInput'), 'Expected Ground Truth drawer input');
      assert.ok(res.body.includes('warningBanner'), 'Expected LLM warning banner');
      assert.ok(res.body.includes('aria-label="Raw AI output draft"'), 'Expected draft aria-label');
      assert.ok(res.body.includes('id="reviewDiffBtn"'), 'Expected Review Diff button');
      assert.ok(res.body.includes('aria-controls="diffModal"'), 'Expected Review Diff dialog trigger');
      assert.ok(res.body.includes('id="diffModal"'), 'Expected Review Changes modal');
      assert.ok(res.body.includes('id="closeDiffBtn"'), 'Expected Close button in Review Changes modal');
      assert.ok(res.body.includes('id="clearApiKeyBtn"'), 'Expected Clear Key button in Settings');
      assert.ok(res.body.includes('tabindex="0" aria-label="Diff changes"'), 'Expected focusable scrollable diff region');
      assert.ok(res.body.includes('alt=""'), 'Expected decorative brand icon alt');
      assert.ok(res.body.includes('clearUndoNotice'), 'Expected undo-clear banner');
      assert.ok(res.body.includes('staleScanNotice'), 'Expected stale-scan banner');
      assert.ok(res.body.includes('claimProgress'), 'Expected claim progress counter');
    }
    if (asset === '/web/styles.css') {
      assert.ok(res.body.includes('--amber-text'), 'Expected WCAG amber text token');
      assert.ok(res.body.includes('--emerald-text'), 'Expected WCAG emerald text token');
      assert.ok(res.body.includes('--cobalt-btn-bg'), 'Expected accessible dark-mode cobalt CTA token');
      assert.ok(res.body.includes('color-scheme: dark'), 'Expected dark color-scheme');
      assert.ok(res.body.includes(':focus-within'), 'Expected editor focus-within ring');
      assert.ok(res.body.includes('prefers-reduced-motion'), 'Expected reduced motion support');
    }
    if (asset === '/web/app.js') {
      assert.ok(res.body.includes('answerable-workbench-draft-v1'), 'Expected draft persistence key');
      assert.ok(res.body.includes('sessionStorage.setItem'), 'Expected tab-scoped sessionStorage persistence');
      assert.equal(res.body.includes('groundTruth: gt'), false, 'Must not persist confidential groundTruth');
      assert.ok(res.body.includes('SAMPLE_ADVISORY'), 'Expected synthetic security advisory sample');
      assert.ok(res.body.includes('Ran PoC myself'), 'Expected 1-click attestation chips');
      assert.ok(res.body.includes('pass_defended'), 'Expected 3-state gate badge handling');
      assert.ok(res.body.includes('renderEmptyState'), 'Expected 1-click empty state starters');
      assert.ok(res.body.includes('undoClearBtn'), 'Expected undo clear behavior');
      assert.ok(res.body.includes('updateStaleNotice'), 'Expected stale scan indicator');
      assert.ok(res.body.includes('trapModalFocus'), 'Expected modal focus trap');
      assert.ok(res.body.includes('setBackgroundInert'), 'Expected modal background inert lock');
      assert.ok(res.body.includes('legacyCopyPlainText'), 'Expected clipboard fallback helper');
      assert.ok(res.body.includes('claim-edit-textarea'), 'Expected multiline claim edit textarea');
    }
  }

  // Per-item Stage A fix
  const fixOne = await invoke(
    'POST',
    '/api/apply-stage-a',
    {
      text: 'This is a robust and seamless update.',
      onlyMatch: { kind: 'tell', match: 'robust', suggestion: 'reliable' },
    },
    { host: '127.0.0.1:4321' },
  );
  assert.equal(fixOne.status, 200);
  const fixData = JSON.parse(fixOne.body) as { text: string; removedCount: number };
  assert.equal(fixData.text, 'This is a reliable and seamless update.');

  // Dismissed Stage A item allows gate to pass
  const analyzeRes = await invoke(
    'POST',
    '/api/analyze',
    {
      text: 'Verified GET /api/v2/invoices/1042 returns HTTP 200. This robust check works.',
      profile: 'finding',
    },
    { host: '127.0.0.1:4321' },
  );
  const analysis = JSON.parse(analyzeRes.body);
  assert.equal(analysis.tells.length, 1);

  const gateRes = await invoke(
    'POST',
    '/api/gate',
    {
      text: 'Verified GET /api/v2/invoices/1042 returns HTTP 200. This robust check works.',
      analysis,
      resolutions: [],
      dismissedStageA: ['tell:ai-tells.OverusedVocabulary:robust'],
    },
    { host: '127.0.0.1:4321' },
  );
  const gate = JSON.parse(gateRes.body) as { passed: boolean; tellsRemaining: number };
  assert.equal(gate.tellsRemaining, 0);
  assert.equal(gate.passed, true);

  // Ground Truth mismatch via /api/analyze
  const gtRes = await invoke(
    'POST',
    '/api/analyze',
    {
      text: 'Verified /api/v2/admin/export returns HTTP 200.',
      profile: 'finding',
      groundTruth: 'GET /api/v1/profile HTTP/1.1\nHTTP/1.1 403 Forbidden',
    },
    { host: '127.0.0.1:4321' },
  );
  assert.equal(gtRes.status, 200);
  const gtData = JSON.parse(gtRes.body) as { groundTruthUsed: boolean; claims: Array<{ groundTruthMismatch?: boolean }> };
  assert.equal(gtData.groundTruthUsed, true);
  assert.equal(gtData.claims[0]?.groundTruthMismatch, true);

  // SSRF guards on /api/settings and /api/ollama/models
  const badOllamaQuery = await invoke(
    'GET',
    '/api/ollama/models?baseUrl=' + encodeURIComponent('http://127.0.0.1@169.254.169.254'),
    undefined,
    { host: '127.0.0.1:4321' },
  );
  assert.equal(badOllamaQuery.status, 400);

  const badSettings = await invoke(
    'POST',
    '/api/settings',
    { provider: 'ollama', baseUrl: 'https://remote-host.example.com' },
    { host: '127.0.0.1:4321' },
  );
  assert.equal(badSettings.status, 400);
});
