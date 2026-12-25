import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { runClarityScan } from '../src/clarity-core.ts';
import { analyzeDraft, evaluateShipGate } from '../src/engine.ts';
import { resolveLlmConfig } from '../src/llm.ts';
import { applyResolutionsToDraft } from '../src/patcher.ts';
import { handleUiRequest } from '../src/ui-server.ts';
import {
  loadUserSettings,
  sanitizeSettingsForUi,
  saveUserSettings,
  validateLocalOllamaUrl,
} from '../src/user-settings.ts';
import { DEFAULT_AI_TELLS_DIR, loadRulesFromDir } from '../src/vale-runner.ts';

async function invokeUi(
  method: string,
  url: string,
  body?: unknown,
  headers: Record<string, string> = { host: '127.0.0.1:4321' },
): Promise<{ status: number; body: string }> {
  const chunks: Buffer[] = [];
  let status = 200;
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = headers;

  const res = {
    writableEnded: false,
    destroyed: false,
    writeHead(code: number) {
      status = code;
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
  if (body !== undefined) {
    (req as unknown as PassThrough).write(
      typeof body === 'string' ? body : JSON.stringify(body),
    );
  }
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8') };
}

test('per-provider API keys never leak across provider switches', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-keys-'));
  const cfgPath = join(dir, 'config.json');
  try {
    saveUserSettings({ provider: 'openai', model: 'gpt-4o-mini', apiKey: 'sk-openai-123' }, cfgPath);
    const switched = saveUserSettings({ provider: 'anthropic', model: 'claude-3-5-haiku-latest' }, cfgPath);
    assert.equal(switched.provider, 'anthropic');
    assert.equal(switched.apiKey, '');
    assert.equal(switched.apiKeys?.openai, 'sk-openai-123');
    assert.equal(switched.apiKeys?.anthropic, undefined);
    assert.equal(sanitizeSettingsForUi(switched).hasApiKey, false);

    // Switching back restores OpenAI's own key without losing it.
    const back = saveUserSettings({ provider: 'openai' }, cfgPath);
    assert.equal(back.apiKey, 'sk-openai-123');
    assert.equal(sanitizeSettingsForUi(back).hasApiKey, true);
    assert.equal(loadUserSettings(cfgPath).apiKey, 'sk-openai-123');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('cloud LLM lock and ANSWERABLE_ALLOWED_LLM_HOSTS policy enforcement', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-policy-'));
  const cfgPath = join(dir, 'config.json');
  const prevLock = process.env.ANSWERABLE_DISABLE_CLOUD_LLM;
  const prevHosts = process.env.ANSWERABLE_ALLOWED_LLM_HOSTS;
  const prevCfg = process.env.ANSWERABLE_USER_CONFIG;
  try {
    process.env.ANSWERABLE_USER_CONFIG = cfgPath;
    process.env.ANSWERABLE_DISABLE_CLOUD_LLM = '1';
    assert.throws(
      () => saveUserSettings({ provider: 'openai', apiKey: 'sk-blocked' }, cfgPath),
      /Cloud LLM providers are disabled/,
    );
    const resolved = resolveLlmConfig({ provider: 'anthropic', apiKey: 'sk-blocked' });
    assert.equal(resolved.provider, 'none');
    assert.equal(resolved.apiKey, undefined);
    assert.equal(sanitizeSettingsForUi(loadUserSettings(cfgPath)).cloudDisabled, true);

    process.env.ANSWERABLE_ALLOWED_LLM_HOSTS = 'vllm.corp.internal, 10.20.30.40';
    assert.equal(validateLocalOllamaUrl('http://vllm.corp.internal:11434').valid, true);
    assert.equal(validateLocalOllamaUrl('http://10.20.30.40:8000').valid, true);
    assert.equal(validateLocalOllamaUrl('http://evil.corp.internal:11434').valid, false);
    assert.equal(validateLocalOllamaUrl('http://user:pass@vllm.corp.internal:11434').valid, false);
  } finally {
    if (prevLock === undefined) delete process.env.ANSWERABLE_DISABLE_CLOUD_LLM;
    else process.env.ANSWERABLE_DISABLE_CLOUD_LLM = prevLock;
    if (prevHosts === undefined) delete process.env.ANSWERABLE_ALLOWED_LLM_HOSTS;
    else process.env.ANSWERABLE_ALLOWED_LLM_HOSTS = prevHosts;
    if (prevCfg === undefined) delete process.env.ANSWERABLE_USER_CONFIG;
    else process.env.ANSWERABLE_USER_CONFIG = prevCfg;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ui-server blocks cross-origin API GET, returns 413 on oversized body, and detects PR diffs', async () => {
  const crossOriginGet = await invokeUi('GET', '/api/ollama/models', undefined, {
    host: '127.0.0.1:4321',
    origin: 'https://evil.example',
  });
  assert.equal(crossOriginGet.status, 403);

  const crossSiteGet = await invokeUi('GET', '/api/ollama/models', undefined, {
    host: '127.0.0.1:4321',
    'sec-fetch-site': 'cross-site',
  });
  assert.equal(crossSiteGet.status, 403);

  const huge = 'a'.repeat(5 * 1024 * 1024 + 64);
  const tooBig = await invokeUi('POST', '/api/analyze', huge, { host: '127.0.0.1:4321' });
  assert.equal(tooBig.status, 413);

  const prRes = await invokeUi('POST', '/api/analyze', {
    text: 'This PR reduces p95 latency by 40% in checkout.',
    profile: 'pr',
    groundTruth: 'diff --git a/src/checkout.ts b/src/checkout.ts\n+const timeout = 5000;',
  });
  assert.equal(prRes.status, 200);
  const prData = JSON.parse(prRes.body) as {
    claims: Array<{ diffMismatch?: boolean }>;
  };
  assert.ok(prData.claims.some((c) => c.diffMismatch === true));
});

test('Ship Gate allows grounded woven metric edits, blocks injected CVEs with card reason, and catches manual Final Output slop', async () => {
  const draft = 'This PR reduces p95 latency by 40% in checkout. Tested in staging.';
  const analysis = await analyzeDraft(draft, { profile: 'pr' });
  const claim = analysis.claims[0];
  assert.ok(claim);

  // Legitimate grounded metric edit must pass (no deadlock).
  const groundedEdit = 'p95 dropped from 420ms to 310ms in a 500 rps staging run.';
  const groundedRes = [
    {
      claimId: claim.id,
      claimText: claim.text,
      resolution: 'woven' as const,
      answer: 'Measured in staging.',
      updatedText: groundedEdit,
    },
  ];
  const groundedPatched = applyResolutionsToDraft(draft, analysis.claims, groundedRes);
  const groundedGate = evaluateShipGate(groundedPatched, analysis, groundedRes);
  assert.equal(groundedGate.passed, true);
  assert.equal(groundedGate.gateStatus, 'pass_defended');

  // Injecting an unverified CVE via woven edit must fail and annotate the claim card.
  const cveEdit = 'This patch fixes CVE-2026-99999 for all customer accounts.';
  const cveRes = [
    {
      claimId: claim.id,
      claimText: claim.text,
      resolution: 'woven' as const,
      answer: 'updated',
      updatedText: cveEdit,
    },
  ];
  const cvePatched = applyResolutionsToDraft(draft, analysis.claims, cveRes);
  const cveGate = evaluateShipGate(cvePatched, analysis, cveRes);
  assert.equal(cveGate.passed, false);
  assert.equal(cveGate.claimStatuses[claim.id]?.valid, false);
  assert.match(cveGate.claimStatuses[claim.id]?.reason ?? '', /unverified claim/i);

  // Manual Final Output edit pasting AI slop or fake CVE must fail Ship Gate.
  const manualSlopGate = evaluateShipGate(groundedPatched, analysis, groundedRes, undefined, undefined, undefined, [], {
    manualText: 'Let us delve into this robust paradigm shift fixing CVE-2026-88888.',
  });
  assert.equal(manualSlopGate.passed, false);
});

test('runBloatScan and runClarityScan honor disabledRules and loadRulesFromDir caches results', () => {
  const bloatDraft =
    'In today\'s fast-paced digital landscape, access control is paramount. SQL injection is a web vulnerability that occurs when input is unvalidated.';
  assert.ok(runBloatScan(bloatDraft).length >= 1);
  assert.equal(runBloatScan(bloatDraft, undefined, { disabledRules: ['bloat.TextbookRambling'] }).length, 0);

  const longSentence =
    'Because the proxy forwards every incoming request directly to the internal backend service without checking the caller identity token or verifying tenant ownership headers, an attacker can retrieve invoices belonging to any other customer account across the entire deployment.';
  assert.ok(runClarityScan(longSentence).issues.length >= 1);
  assert.equal(
    runClarityScan(longSentence, { disabledRules: ['clarity.RunOnSentence'] }).issues.length,
    0,
  );

  const first = loadRulesFromDir(DEFAULT_AI_TELLS_DIR);
  const second = loadRulesFromDir(DEFAULT_AI_TELLS_DIR);
  assert.equal(first, second);
});
