import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { buildPages } from '../scripts/build-pages.ts';
import { handleUiRequest } from '../src/ui-server.ts';
import { computeDiffBlocks, computeWordDiff } from '../web/diff.js';

async function invokeUi(
  method: string,
  url: string,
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
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8'), headers: respHeaders };
}

test('computeDiffBlocks splits multi-paragraph deletions into distinct hunks and preserves byte-exact diff', () => {
  const original = [
    'First deleted paragraph with filler words.',
    'Second deleted paragraph with textbook fluff.',
    'Kept finding paragraph with endpoint /api/v1/items.',
  ].join('\n\n');
  const updated = 'Kept finding paragraph with endpoint /api/v1/items.';

  const blocks = computeDiffBlocks(original, updated);
  assert.equal(blocks.stats.changedBlocks, 2);
  assert.ok(blocks.stats.unchangedLines >= 1);

  const ops = computeWordDiff(original, updated);
  const rebuiltOrig = ops.filter((o) => o.type !== 'add').map((o) => o.text).join('');
  const rebuiltUpd = ops.filter((o) => o.type !== 'del').map((o) => o.text).join('');
  assert.equal(rebuiltOrig, original);
  assert.equal(rebuiltUpd, updated);
});

test('Wave B workbench HTML/CSS/JS preserve strict CSP and expose UX upgrades', async () => {
  const home = await invokeUi('GET', '/');
  assert.equal(home.status, 200);
  const csp = home.headers['content-security-policy'] ?? '';
  assert.ok(csp.includes("style-src 'self'"));
  assert.ok(csp.includes("script-src 'self'"));
  assert.equal(csp.includes("'unsafe-inline'"), false);
  assert.equal(/\sstyle=/.test(home.body), false, 'index.html must not contain inline style attributes');

  for (const id of [
    'compactTabs',
    'truncatedNotice',
    'showAllClaimsBtn',
    'stageAUndoBar',
    'stageAUndoBtn',
    'shortcutsBtn',
    'shortcutsBar',
  ]) {
    assert.ok(home.body.includes(`id="${id}"`), `Missing #${id}`);
  }

  const css = await invokeUi('GET', '/web/styles.css');
  assert.equal(css.status, 200);
  assert.ok(css.body.includes('word-break: break-word;'));
  assert.ok(css.body.includes('.compact-tabs'));
  assert.ok(css.body.includes('.card.resolved'));
  assert.ok(css.body.includes('position: sticky;\n  bottom: 0;'));

  const appJs = await invokeUi('GET', '/web/app.js');
  assert.equal(appJs.status, 200);
  assert.ok(appJs.body.includes('SAMPLE_FINDING_GT'));
  assert.ok(appJs.body.includes('SAMPLE_PR_DIFF'));
  assert.ok(appJs.body.includes('collapsedClaimIds'));
  assert.ok(appJs.body.includes('Mismatch: '));
});

test('buildPages emits clean subpath-safe static bundle with Wave B markup', () => {
  const outDir = mkdtempSync(join(tmpdir(), 'answerable-waveb-pages-'));
  try {
    buildPages(outDir);
    const html = readFileSync(join(outDir, 'index.html'), 'utf8');
    assert.ok(html.includes('id="compactTabs"'));
    assert.ok(html.includes('id="truncatedNotice"'));
    assert.equal(/(?:href|src)=["']\/(?:web|assets)\//.test(html), false);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
