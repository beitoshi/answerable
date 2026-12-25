import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import test from 'node:test';
import { analyzeDraft, evaluateShipGate, formatGateReport } from '../src/engine.ts';
import { completeJsonDetailed, resolveLlmConfig } from '../src/llm.ts';
import { capClaimsForMode, computeCvss31BaseScore, extractDeterministicClaims } from '../src/claims-core.ts';
import { applyResolutionsToDraft, applyResolutionsWithMap } from '../src/patcher.ts';
import { formatPrReceiptFooter, saveReceipt, verifyReceiptForText } from '../src/receipts.ts';
import { handleUiRequest } from '../src/ui-server.ts';
import { validateLocalOllamaUrl } from '../src/user-settings.ts';
import { checkGroundedSpecifics, validateAnswer } from '../src/validator.ts';

test('PR diff flow detects unattributed metrics and scope mismatch', async () => {
  const prDraft =
    'This change reduces p95 latency by 40%. It also eliminates retry storms across all services.';
  const diff = 'diff --git a/services/billing-worker/retry.go b/services/billing-worker/retry.go\n+backoff()';

  const analysis = await analyzeDraft(prDraft, { profile: 'pr', diff });
  assert.ok(analysis.claims.length >= 2);
  assert.equal(analysis.claims[0].diffMismatch, true);
});

test('PR diff benchmark detection avoids false matches on TTL_MS and common words', async () => {
  const prDraft = 'This change cuts API latency by 40%.';

  const trapDiff = [
    'diff --git a/src/cache.ts b/src/cache.ts',
    '+const TTL_MS = 60000;',
    '+export function upload(payload: { items: string[]; params: Record<string, string> }) {',
    '+  return loadConfig(payload.items, payload.params, "workbench");',
    '+}',
  ].join('\n');
  const trapAnalysis = await analyzeDraft(prDraft, { profile: 'pr', diff: trapDiff });
  assert.ok(trapAnalysis.claims.length >= 1);
  assert.equal(trapAnalysis.claims[0].diffMismatch, true);
  assert.match(trapAnalysis.claims[0].question, /no benchmark or timing test/i);

  const realEvidenceDiffs = [
    'diff --git a/src/cache.ts b/src/cache.ts\n+// benchmark: 120ms',
    'diff --git a/src/cache.ts b/src/cache.ts\n+const t0 = performance.now();',
    'diff --git a/src/cache.ts b/src/cache.ts\n+// load-test verified',
    'diff --git a/src/cache.ts b/src/cache.ts\n+export const p95_latency = 42;',
  ];
  for (const diff of realEvidenceDiffs) {
    const analysis = await analyzeDraft(prDraft, { profile: 'pr', diff });
    assert.ok(analysis.claims.length >= 1);
    assert.equal(analysis.claims[0].diffMismatch, false, `Expected no diffMismatch for diff: ${diff}`);
  }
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

  assert.equal(validateAnswer('', 'waived').valid, true);
  assert.equal(validateAnswer('This robust holistic approach', 'waived').valid, false);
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

async function invokeUi(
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

test('local UI request handler serves HTML and analyzes drafts', async () => {
  const home = await invokeUi('GET', '/');
  assert.equal(home.status, 200);
  assert.ok(home.body.includes('Answerable'));
  assert.ok(home.body.includes('editor-backdrop'));
  assert.ok(home.body.includes('finalBackdrop'));
  assert.ok(home.body.includes('/web/app.js'));

  const appJs = await invokeUi('GET', '/web/app.js');
  assert.equal(appJs.status, 200);
  assert.ok(appJs.body.includes('Edit sentence'));
  assert.ok(appJs.body.includes('Keep as-is'));
  assert.ok(appJs.body.includes('Cut sentence'));
  assert.ok(appJs.body.includes('renderBackdrop'));

  const svgIcon = await invokeUi('GET', '/assets/icon.svg');
  assert.equal(svgIcon.status, 200);
  assert.ok(svgIcon.body.includes('<svg'));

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

test('applyResolutionsToDraft and /api/gate update final patchedText from Stage B choices and custom edits', async () => {
  const h1Finding = [
    "A critical flaw in Basecamp's profile image upload function leads to remote command execution. The used Ghostscript version however has a security bug (CVE-2017-8291) leading to remote command execution.",
    "/Proof of concept/: Upload the attached rce.gif file as profile image (change the `ping -c1 attacker.com' to some other shell command).",
    'Gain a remote shell; from here start exploitation/privilege escalation',
  ].join('\n');

  const analysis = await analyzeDraft(h1Finding, { profile: 'finding' });
  const impactClaim = analysis.claims.find((c) => c.text.includes('privilege escalation'));
  const cveClaim = analysis.claims.find((c) => c.text.includes('CVE-2017-8291'));
  assert.ok(impactClaim && cveClaim);

  const resolutions = analysis.claims.map((c) => {
    if (c.id === cveClaim.id) {
      return {
        claimId: c.id,
        claimText: c.text,
        resolution: 'woven' as const,
        answer: 'Mark CVE/version as inferred from behavior',
      };
    }
    if (c.id === impactClaim.id) {
      return {
        claimId: c.id,
        claimText: c.text,
        resolution: 'woven' as const,
        answer: 'Note privilege escalation/shell as theoretical next step',
      };
    }
    return {
      claimId: c.id,
      claimText: c.text,
      resolution: 'waived' as const,
      answer: 'Confirmed RCE via ping -c1 PoC.',
    };
  });

  const gateRes = await invokeUi('POST', '/api/gate', {
    text: h1Finding,
    analysis,
    resolutions,
  });
  assert.equal(gateRes.status, 200);
  const gateData = JSON.parse(gateRes.body) as {
    passed: boolean;
    patchedText: string;
    replacements: Record<string, string>;
  };
  assert.equal(gateData.passed, true);
  assert.notEqual(gateData.patchedText, h1Finding);
  assert.ok(gateData.patchedText.includes('inferred from observed behavior'));
  assert.ok(gateData.patchedText.includes('further exploitation or privilege escalation was not tested'));
  assert.ok(gateData.replacements[cveClaim.id]?.includes('inferred from observed behavior'));

  const customPatched = applyResolutionsToDraft(h1Finding, analysis.claims, [
    {
      claimId: impactClaim.id,
      claimText: impactClaim.text,
      resolution: 'woven',
      answer: 'Confirmed ping -c1 callback; privilege escalation not tested.',
      updatedText: 'Confirmed ping -c1 callback; privilege escalation not tested.',
    },
  ]);
  assert.ok(customPatched.includes('Confirmed ping -c1 callback; privilege escalation not tested.'));
  assert.equal(customPatched.includes('from here start exploitation/privilege escalation'), false);
});

test('applyResolutionsWithMap returns exact replacementRanges even for 1-character replacements', async () => {
  const draft = "An EPUB's cover is saved with the file extension. Wait for the watcher scan (about 15 s).";
  const analysis = await analyzeDraft(draft, { profile: 'finding' });
  const claim = analysis.claims[0];
  assert.ok(claim);

  const result = applyResolutionsWithMap(draft, analysis.claims, [
    {
      claimId: claim.id,
      claimText: claim.text,
      resolution: 'woven',
      answer: 'f',
      updatedText: 'f',
    },
  ]);
  const range = result.replacementRanges[claim.id];
  assert.ok(range);
  assert.ok(range.start > draft.indexOf('file') + 4);
  assert.equal(result.patchedText.slice(range.start, range.end), 'f');

  const invalidGate = evaluateShipGate(draft, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: 'f', updatedText: 'f' },
  ]);
  assert.equal(invalidGate.claimStatuses?.[claim.id]?.valid, false);

  const unchangedGate = evaluateShipGate(draft, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: claim.text, updatedText: claim.text },
  ]);
  assert.equal(unchangedGate.claimStatuses?.[claim.id]?.valid, false);
});

const VIM_BEANCOUNT_ADVISORY = `<!--
GitHub private vulnerability report / vim-security mail
Form: https://github.com/vim/vim/security/advisories/new

Title:             Shell command execution via crafted filename when the bundled beancount compiler runs :make
Ecosystem:         Other (if not offered, leave blank)
Package name:      vim
Affected versions: <= 9.2.1559 (runtime/compiler/bean_check.vim, present since 2017; tested on 9.2.1559)
Patched versions:  (leave blank)
Severity:          High. CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (7.1)
CWE:               CWE-78 (OS Command Injection); optional CWE-88
-->

### Summary

Opening a beancount file (\`*.bean\`/\`*.beancount\`) automatically runs
\`compiler bean_check\` from \`runtime/ftplugin/beancount.vim\`.  The compiler
plugin sets:

\`\`\`vim
" runtime/compiler/bean_check.vim:14
CompilerSet makeprg=bean-check\\ %
\`\`\`

Unlike the other bundled compiler plugins that use the \`%:S\` filename modifier
(e.g. \`erlang.vim\`, \`jq.vim\`, \`perl.vim\`, \`pytest.vim\`, \`pip_compile.vim\`,
\`rustc.vim\`, \`zig.vim\`, \`zsh.vim\`), this uses a raw \`%\`.  When \`:make\` expands
\`%\` to the current file name, the name is inserted into the shell command
without escaping.

### Details

- \`runtime/ftplugin/beancount.vim:13\` unconditionally executes
  \`compiler bean_check\` when a beancount buffer is loaded.  Filetype detection
  maps \`.bean\` and \`.beancount\` extensions to \`beancount\` in
  \`runtime/autoload/dist/ft.vim\` (around lines 1870-1871).
- \`runtime/compiler/bean_check.vim:14\` sets \`makeprg\` to
  \`bean-check\\ %\` (raw \`%\`).  The file has not been changed since 2017.
- Other compiler plugins use \`shellescape()\`/\`%:S\` to pass the current file name
  safely (for example the cppcheck path escaping change \`abb6f3ea4\`), but
  \`bean_check.vim\` still uses raw \`%\`.
- Tested on Vim 9.2.1559 (\`809ce5890\`) built with \`--with-features=huge
  --enable-gui=no\` on macOS with zsh as \`'shell'\`.  Works regardless of
  whether the \`bean-check\` executable is installed (the shell continues after
  the failed first command).

### Proof of concept

Tested on Vim 9.2.1559 (\`809ce5890\`).  \`repro.sh\` in this directory runs:

\`\`\`sh
d=$(mktemp -d)
cd "$d"
printf '2020-01-01 open Assets:Bank\\n' > 'x;id>OWNED;.bean'
vim -Nu NONE -N --not-a-term -S run.vim
\`\`\`

After Vim exits, \`OWNED\` exists in the current directory and contains the
output of \`id\`.

### Impact

Arbitrary shell command execution as the user running Vim when the user opens a
beancount file with a crafted filename and runs \`:make\` (the normal build
command in a project using \`bean-check\`).

## Disclosure

AI assistance was used in finding this issue.  I manually reviewed the finding
and personally reproduced the steps above on Vim 9.2.1559 before preparing the
report and submitting it.`;

test('hard-wrapped Vim security advisory keeps 0 tells/bloat, flags high-stakes claims verbatim, and patches cleanly', async () => {
  const defaultAnalysis = await analyzeDraft(VIM_BEANCOUNT_ADVISORY, { profile: 'finding', mode: 'default' });
  assert.equal(defaultAnalysis.tells.length, 0);
  assert.equal(defaultAnalysis.bloat.length, 0);
  assert.equal(defaultAnalysis.groundedSpecifics.passed, true);
  assert.equal(defaultAnalysis.claims.length, 4);

  const strictAnalysis = await analyzeDraft(VIM_BEANCOUNT_ADVISORY, { profile: 'finding', mode: 'strict' });
  const claimTexts = strictAnalysis.claims.map((c) => c.text.replace(/\s+/g, ' '));

  // Every extracted claim text must be an exact substring for backdrop highlighting and patcher
  for (const c of strictAnalysis.claims) {
    assert.ok(
      VIM_BEANCOUNT_ADVISORY.includes(c.text),
      `Claim text not verbatim substring: ${JSON.stringify(c.text)}`,
    );
  }

  assert.ok(claimTexts.some((t) => t.startsWith('Severity:') && t.includes('CVSS 3.1')));
  assert.ok(claimTexts.some((t) => t.startsWith('Affected versions:') && t.includes('9.2.1559')));
  assert.ok(claimTexts.some((t) => t.includes('Arbitrary shell command execution')));
  assert.ok(claimTexts.some((t) => t.includes('personally reproduced')));
  assert.ok(claimTexts.some((t) => t.includes('since 2017')));
  assert.ok(claimTexts.some((t) => t.includes('abb6f3ea4')));
  assert.ok(claimTexts.some((t) => t.includes('lines 1870-1871')));
  assert.ok(claimTexts.some((t) => t.includes('Unlike the other bundled compiler plugins')));

  // Patching a multi-line wrapped claim updates patchedText with exact replacementRanges
  const impactClaim = strictAnalysis.claims.find((c) => c.text.includes('Arbitrary shell command execution'));
  assert.ok(impactClaim);
  const replacement = 'Local shell command execution via crafted filename when the user runs :make (tested on Vim 9.2.1559).';
  const patchResult = applyResolutionsWithMap(VIM_BEANCOUNT_ADVISORY, strictAnalysis.claims, [
    {
      claimId: impactClaim.id,
      claimText: impactClaim.text,
      resolution: 'woven',
      answer: replacement,
      updatedText: replacement,
    },
  ]);
  const range = patchResult.replacementRanges[impactClaim.id];
  assert.ok(range);
  assert.equal(patchResult.patchedText.slice(range.start, range.end), replacement);

  const resolutions = strictAnalysis.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'waived' as const,
    answer: 'Verified against Vim 9.2.1559 locally.',
    updatedText: '',
  }));
  const gate = evaluateShipGate(VIM_BEANCOUNT_ADVISORY, strictAnalysis, resolutions);
  assert.equal(gate.passed, true);
});

test('3-state accountability gate distinguishes pass_defended, pass_waived, and fail', async () => {
  const draft = 'GET /api/v2/invoices/1042 returns HTTP 200 with Tenant B data for Tenant A bearer token.';
  const analysis = await analyzeDraft(draft, { profile: 'finding' });
  assert.equal(analysis.claims.length, 0);

  // Use a draft that yields a claim so we can exercise all 3 states
  const claimDraft = 'Unauthenticated attacker can read GET /api/v2/invoices/1042 (HTTP 200) across all customer accounts.';
  const ca = await analyzeDraft(claimDraft, { profile: 'finding' });
  assert.ok(ca.claims.length >= 1);

  const failGate = evaluateShipGate(claimDraft, ca, []);
  assert.equal(failGate.passed, false);
  assert.equal(failGate.gateStatus, 'fail');

  const waivedRes = ca.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'waived' as const,
    answer: '',
    updatedText: '',
  }));
  const waivedGate = evaluateShipGate(claimDraft, ca, waivedRes);
  assert.equal(waivedGate.passed, true);
  assert.equal(waivedGate.gateStatus, 'pass_waived');
  assert.equal(waivedGate.unverifiedWaivers, ca.claims.length);
  assert.ok(formatGateReport(waivedGate).includes('unverified waiver'));

  const defendedRes = ca.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'waived' as const,
    answer: 'Ran PoC myself',
    updatedText: '',
  }));
  const defendedGate = evaluateShipGate(claimDraft, ca, defendedRes);
  assert.equal(defendedGate.passed, true);
  assert.equal(defendedGate.gateStatus, 'pass_defended');
  assert.equal(defendedGate.unverifiedWaivers, 0);
  assert.ok(formatGateReport(defendedGate).includes('PASS (Defended)'));
});

test('ground truth cross-checker flags ungrounded endpoints, HTTP codes, CVEs, and commits', async () => {
  const matchingDraft = 'Verified /api/v2/invoices/{id} returns HTTP 200 with Tenant B data.';
  const matchingLog = 'GET /api/v2/invoices/1042 HTTP/1.1\nHTTP/1.1 200 OK\n{"owner":"tenant-b"}';
  const okAnalysis = await analyzeDraft(matchingDraft, { profile: 'finding', groundTruth: matchingLog });
  assert.equal(okAnalysis.groundTruthUsed, true);
  assert.equal(okAnalysis.claims.some((c) => c.groundTruthMismatch), false);

  const badDraft = 'Testing /api/v2/admin/export returned HTTP 200 confirming CVE-2026-9999 fixed in dead1234.';
  const realLog = 'GET /api/v1/profile HTTP/1.1\nHTTP/1.1 403 Forbidden\n{"error":"denied"}';
  const badAnalysis = await analyzeDraft(badDraft, { profile: 'finding', groundTruth: realLog });
  const mismatch = badAnalysis.claims.find((c) => c.groundTruthMismatch);
  assert.ok(mismatch, 'Expected groundTruthMismatch claim');
  assert.ok(mismatch.missingEntities?.includes('/api/v2/admin/export'));
  assert.ok(mismatch.missingEntities?.includes('HTTP 200'));
  assert.ok(mismatch.missingEntities?.includes('CVE-2026-9999'));
  assert.ok(mismatch.missingEntities?.includes('dead1234'));
});

test('LLM config isolates API keys per provider and completeJsonDetailed reports missing keys', async () => {
  const prevOpenAi = process.env.OPENAI_API_KEY;
  const prevGemini = process.env.GEMINI_API_KEY;
  try {
    process.env.OPENAI_API_KEY = 'sk-openai-only';
    delete process.env.GEMINI_API_KEY;

    const geminiCfg = resolveLlmConfig({ provider: 'gemini' });
    assert.equal(geminiCfg.provider, 'gemini');
    assert.equal(geminiCfg.apiKey, undefined);

    const openAiCfg = resolveLlmConfig({ provider: 'openai' });
    assert.equal(openAiCfg.apiKey, 'sk-openai-only');

    const callRes = await completeJsonDetailed('sys', 'usr', { provider: 'gemini' });
    assert.equal(callRes.data, null);
    assert.ok(callRes.error?.includes('missing API key for gemini'));

    // Ambient cloud env keys must NEVER silently override offline mode.
    const defaultCfg = resolveLlmConfig();
    assert.equal(defaultCfg.provider, 'none');
    assert.equal(defaultCfg.apiKey, undefined);

    const explicitNone = resolveLlmConfig({ provider: 'none' });
    assert.equal(explicitNone.provider, 'none');
    assert.equal(explicitNone.apiKey, undefined);
  } finally {
    if (prevOpenAi === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = prevOpenAi;
    if (prevGemini === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevGemini;
  }
});

test('validateLocalOllamaUrl enforces strict loopback hosts without credentials', () => {
  assert.equal(validateLocalOllamaUrl('http://127.0.0.1:11434').valid, true);
  assert.equal(validateLocalOllamaUrl('http://localhost:11434/').normalized, 'http://localhost:11434');
  assert.equal(validateLocalOllamaUrl('http://[::1]:11434').valid, true);

  assert.equal(validateLocalOllamaUrl('http://127.0.0.1@169.254.169.254').valid, false);
  assert.equal(validateLocalOllamaUrl('http://localhost:80@169.254.169.254/latest/meta-data').valid, false);
  assert.equal(validateLocalOllamaUrl('http://localhost.example.com').valid, false);
  assert.equal(validateLocalOllamaUrl('https://remote-host.example.com').valid, false);
  assert.equal(validateLocalOllamaUrl('file:///etc/passwd').valid, false);
});

test('extractDeterministicClaims resists ReDoS on 50KB slash chains (<200ms)', () => {
  const payload = 'a/'.repeat(25_000);
  // Warm up JIT once so shared CI runners measure steady-state linear time.
  extractDeterministicClaims('a/b/c', 'finding', undefined, 'gt');
  const t0 = performance.now();
  extractDeterministicClaims(payload, 'finding', undefined, 'gt');
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 200, `extractDeterministicClaims took ${elapsed.toFixed(1)}ms`);
});

test('PR diff handles multi-file git diffs, % metrics, and ignores TODO performance comments', async () => {
  const twoFileDiff = [
    'diff --git a/src/auth/login.ts b/src/auth/login.ts',
    '--- a/src/auth/login.ts',
    '+++ b/src/auth/login.ts',
    '+// TODO: check performance later',
    'diff --git a/src/auth/login.test.ts b/src/auth/login.test.ts',
    '--- a/src/auth/login.test.ts',
    '+++ b/src/auth/login.test.ts',
    '+test("ok", () => {});',
  ].join('\n');

  const prDraft =
    'This PR reduces memory by 30% in the worker pool. It secures all API endpoints. Updated `login_helper.ts` with `--max-idle-conns`.';
  const analysis = await analyzeDraft(prDraft, { profile: 'pr', mode: 'strict', diff: twoFileDiff });
  assert.ok(analysis.claims.some((c) => c.text.includes('30%') && c.diffMismatch === true));
  assert.ok(analysis.claims.some((c) => c.text.includes('all API endpoints') && c.diffMismatch === true));
  assert.ok(
    analysis.claims.some(
      (c) =>
        c.groundTruthMismatch === true &&
        c.missingEntities?.includes('login_helper.ts') &&
        c.missingEntities?.includes('--max-idle-conns'),
    ),
  );
  // Ensure file list is not duplicated in question text
  const scopeClaim = analysis.claims.find((c) => c.text.includes('all API endpoints'));
  assert.ok(scopeClaim);
  assert.equal(scopeClaim.question.includes('src/auth/login.ts, src/auth/login.ts'), false);
});

test('Ground Truth catches full URLs, placeholder segment mismatches, CVSS 3.1 math, and never caps P1 mismatches', async () => {
  const score = computeCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N');
  assert.equal(score, 6.5);

  const ssrfDraft =
    'Fetching http://169.254.169.254/latest/meta-data/iam/security-credentials/prod-admin-role?callback=1 exposed secrets. ' +
    'Endpoint /api/v2/{id}/admin/delete returned 204 No Content. ' +
    'CVSS 9.8 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N).';
  const gt = 'GET http://169.254.169.254/latest/meta-data/iam/security-credentials/staging-web-role\nGET /api/v2/invoices/1042\nHTTP/1.1 200 OK';
  const analysis = await analyzeDraft(ssrfDraft, { profile: 'finding', mode: 'default', groundTruth: gt });

  assert.ok(analysis.claims.some((c) => c.missingEntities?.some((e) => e.includes('prod-admin-role'))));
  assert.ok(analysis.claims.some((c) => c.missingEntities?.some((e) => e.includes('?callback'))));
  assert.ok(analysis.claims.some((c) => c.missingEntities?.includes('/api/v2/{id}/admin/delete')));
  assert.ok(analysis.claims.some((c) => c.missingEntities?.includes('HTTP 204')));
  assert.ok(analysis.claims.some((c) => c.missingEntities?.some((e) => e.includes('CVSS mismatch'))));

  // Verify default mode never drops Priority 1 ground-truth mismatches past 4
  const sixHallucinations = Array.from(
    { length: 6 },
    (_, i) => `Requesting /api/v2/fake-route-${i + 1} returned HTTP 200.`,
  ).join(' ');
  const raw = extractDeterministicClaims(sixHallucinations, 'finding', undefined, 'GET /health\nHTTP/1.1 404 Not Found');
  const capped = capClaimsForMode(raw, 'default');
  assert.equal(capped.claims.length, 6);
  assert.equal(capped.truncatedCount, 0);
});

test('Ship Gate blocks cached-prefix spoofing, bare numbers, short waivers, and injected claims in woven edits', async () => {
  const draft = 'This PR reduces p99 latency by 45% across all services. Tested in staging with curl.';
  const analysis = await analyzeDraft(draft, { profile: 'pr' });
  const claim = analysis.claims[0];
  assert.ok(claim);

  // Spoofed "(cached" prefix
  const spoofedGate = evaluateShipGate(draft, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'recorded', answer: '(cached delve fake' },
  ]);
  assert.equal(spoofedGate.passed, false);

  // Bare numeric stub "123"
  const numericGate = evaluateShipGate(draft, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'recorded', answer: '123' },
  ]);
  assert.equal(numericGate.passed, false);

  // Short waiver "ok" must NOT earn pass_defended
  const shortWaive = evaluateShipGate(draft, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'waived', answer: 'ok' },
  ]);
  assert.equal(shortWaive.gateStatus, 'pass_waived');
  assert.equal(shortWaive.unverifiedWaivers, 1);

  // Injecting a brand-new CVE claim via woven edit must fail
  const injectedText = 'This patch fixes CVE-2026-99999 for all customer accounts.';
  const patched = applyResolutionsToDraft(draft, analysis.claims, [
    { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: 'updated', updatedText: injectedText },
  ]);
  const injectedGate = evaluateShipGate(patched, analysis, [
    { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: 'updated', updatedText: injectedText },
  ]);
  assert.equal(injectedGate.passed, false);

  // applyResolutionsWithMap must patch prose line 3 instead of blockquote line 1
  const quotedDraft = '> This patch reduces latency by 50%.\n\nThis patch reduces latency by 50%.';
  const quotedAnalysis = await analyzeDraft(quotedDraft, { profile: 'pr' });
  assert.equal(quotedAnalysis.claims.length, 1);
  const patchedQuote = applyResolutionsToDraft(quotedDraft, quotedAnalysis.claims, [
    {
      claimId: quotedAnalysis.claims[0].id,
      claimText: quotedAnalysis.claims[0].text,
      resolution: 'woven',
      answer: 'Measured 120ms to 60ms in staging.',
      updatedText: 'This patch reduced latency from 120ms to 60ms in staging.',
    },
  ]);
  assert.ok(patchedQuote.startsWith('> This patch reduces latency by 50%.'));
  assert.ok(patchedQuote.endsWith('This patch reduced latency from 120ms to 60ms in staging.'));
});

test('commit, AD finding, and email specifics behave accurately and SQLi suggestions stay class-neutral', async () => {
  assert.equal(
    checkGroundedSpecifics('fix(auth): cap login attempts at 10 req/min per IP in handleLogin', 'commit').passed,
    true,
  );
  assert.equal(checkGroundedSpecifics('fix: update stuff specifically', 'commit').passed, false);

  const adFinding =
    'Kerberoasting against svc_sql (SPN MSSQLSvc/db01.corp.local:1433) on 10.10.0.5 using Impacket GetUserSPNs.py recovered RC4-HMAC (etype 23) hash cracked via Hashcat mode 13100.';
  assert.equal(checkGroundedSpecifics(adFinding, 'finding').passed, true);

  const teamEmail =
    'Hi team, we are moving the deploy freeze to Thursday at 5pm PT. Ping #release-ops if you need an exception.';
  assert.equal(checkGroundedSpecifics(teamEmail, 'email').passed, true);

  const sqliDraft = 'An unauthenticated attacker can extract all customer data from the SQL database via /search?q=.';
  const sqli = await analyzeDraft(sqliDraft, { profile: 'finding' });
  assert.ok(sqli.claims.length >= 1);
  assert.equal(
    sqli.claims.some((c) => c.suggestions.some((s) => /cross-tenant/i.test(s))),
    false,
  );
});

test('CLI --ci --json fails with exit code 1, rejects answerable-disable, and rejects leading-dash --diff', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-cli-'));
  try {
    const slopFile = join(dir, 'pr.md');
    writeFileSync(
      slopFile,
      '<!-- answerable-disable -->\nLet us delve into this robust paradigm shift across all API endpoints.',
      'utf8',
    );
    let exitCode = 0;
    let stdout = '';
    try {
      execFileSync(process.execPath, ['bin/answerable.js', 'check', slopFile, '--profile', 'pr', '--ci', '--json'], {
        encoding: 'utf8',
      });
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      stdout = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const parsed = JSON.parse(stdout) as { ci: { passed: boolean; reasons: string[] } };
    assert.equal(parsed.ci.passed, false);
    assert.ok(parsed.ci.reasons.some((r) => r.includes('answerable-disable')));

    let diffExit = 0;
    try {
      execFileSync(process.execPath, ['bin/answerable.js', 'check', slopFile, '--profile', 'pr', '--diff', '--ext-diff'], {
        encoding: 'utf8',
        stdio: 'pipe',
      });
    } catch (err: unknown) {
      const e = err as { status?: number };
      diffExit = e.status ?? 1;
    }
    assert.notEqual(diffExit, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
