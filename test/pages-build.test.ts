import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { buildPages, CORE_ENGINE_MODULES } from '../scripts/build-pages.ts';
import { analyzeDraft, evaluateShipGate } from '../src/engine.ts';
import { hashText } from '../src/hash.ts';
import { applyResolutionsWithMap } from '../src/patcher.ts';
import type { AnalysisResult, ClaimResolution } from '../src/types.ts';

const BLOATED_IDOR_FINDING = `**High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**

In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks.

During testing, it was observed that the /api/v2/invoices/{id} endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter.

**Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture.`;

const BASECAMP_CVE_FINDING = `A critical flaw in Basecamp's profile image upload function leads to remote command execution. Images are converted on the server side, but not only image files but also PostScript/EPS files are accepted (if renamed to .gif). This is probably due to ImageMagick / GraphicsMagick being used for image conversion, which calls a PostScript interpreter (Ghostscript) if the input file starts with '%!'. The used Ghostscript version however has a security bug (CVE-2017-8291) leading to remote command execution.
/Proof of concept/: Upload the attached rce.gif file as profile image (change the \`ping -c1 attacker.com' to some other shell command).

/Mitigation/: Upgrade Ghostscript; also, before processing uploaded images make sure they are real image files (e.g. based on magic header)
Impact

Gain a remote shell; from here start exploitation/privilege escalation`;

const VIM_BEANCOUNT_ADVISORY = `<!--
Affected versions: <= 9.2.1559 (present since 2017; tested on 9.2.1559)
Severity:          High. CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (7.1)
-->

### Summary

Unlike the other bundled compiler plugins (e.g. \`erlang.vim\`, \`jq.vim\`), this
uses a raw \`%\`.

### Impact

Arbitrary shell command execution as the user running Vim when the user opens a
beancount file with a crafted filename and runs \`:make\`.

## Disclosure

AI assistance was used in finding this issue.  I manually reviewed the finding
and personally reproduced the steps above on Vim 9.2.1559 before submitting it.`;

test('hashText matches node:crypto sha256 across edge cases and UTF-8', () => {
  const samples = [
    '',
    'hello world',
    '  multiple   spaces\n\nand\tlines  ',
    'A'.repeat(120) + '\n' + 'B'.repeat(80),
    'Pentest finding: café résumé naïve 🔒 🚀',
  ];

  for (const input of samples) {
    const normalized = input.replace(/\s+/g, ' ').trim();
    const expected = createHash('sha256').update(normalized).digest('hex');
    assert.equal(hashText(input), expected, `SHA-256 mismatch for: ${JSON.stringify(input)}`);
  }
});

test('buildPages emits subpath-safe static assets and pure browser ES modules', () => {
  const outDir = mkdtempSync(join(tmpdir(), 'answerable-pages-'));
  try {
    const result = buildPages(outDir);
    assert.ok(result.rulesCount > 0);

    const requiredFiles = [
      'index.html',
      '.nojekyll',
      join('assets', 'icon.svg'),
      join('web', 'styles.css'),
      join('web', 'app.js'),
      join('web', 'diff.js'),
      join('web', 'word-export.js'),
      join('web', 'static-api.js'),
      join('web', 'rules-bundle.json'),
      ...CORE_ENGINE_MODULES.map((m) => join('web', 'engine', m.replace(/\.ts$/, '.js'))),
    ];

    for (const rel of requiredFiles) {
      assert.ok(existsSync(join(outDir, rel)), `Missing built file: ${rel}`);
    }

    const html = readFileSync(join(outDir, 'index.html'), 'utf8');
    assert.ok(html.includes('<meta name="answerable-mode" content="static">'));
    assert.equal(/(?:href|src)=["']\/(?:web|assets)\//.test(html), false);

    for (const mod of CORE_ENGINE_MODULES) {
      const jsPath = join(outDir, 'web', 'engine', mod.replace(/\.ts$/, '.js'));
      const js = readFileSync(jsPath, 'utf8');
      assert.equal(/(?:from|import)\s+['"]node:/.test(js), false, `Found node: import in ${mod}`);
      assert.equal(/(?:from|import)\s+['"][^'"]+\.ts['"]/.test(js), false, `Found .ts import in ${mod}`);
    }
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('compiled browser engine achieves parity with Node engine on IDOR and CVE-2017-8291 findings', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'answerable-parity-'));
  try {
    buildPages(outDir);
    const engineUrl = pathToFileURL(join(outDir, 'web', 'engine', 'engine-core.js')).href;
    const browserEngine = await import(engineUrl) as {
      analyzeDraftOffline: (text: string, bundle: unknown, options: Record<string, unknown>) => AnalysisResult;
      applyStageAOffline: (text: string, bundle: unknown, options: Record<string, unknown>) => { text: string; removedCount: number };
      evaluateShipGateOffline: (
        text: string,
        analysis: AnalysisResult,
        resolutions: ClaimResolution[],
        bundle: unknown,
        options: Record<string, unknown>,
      ) => ReturnType<typeof evaluateShipGate> & { patchedText: string };
    };
    const bundle = JSON.parse(readFileSync(join(outDir, 'web', 'rules-bundle.json'), 'utf8'));

    for (const draft of [BLOATED_IDOR_FINDING, BASECAMP_CVE_FINDING, VIM_BEANCOUNT_ADVISORY]) {
      const nodeAnalysis = await analyzeDraft(draft, { profile: 'finding', mode: 'default' });
      const webAnalysis = browserEngine.analyzeDraftOffline(draft, bundle, {
        profile: 'finding',
        mode: 'default',
      });

      assert.equal(webAnalysis.draftHash, nodeAnalysis.draftHash);
      assert.equal(webAnalysis.wordCount, nodeAnalysis.wordCount);
      assert.equal(webAnalysis.bloatWordCount, nodeAnalysis.bloatWordCount);
      assert.equal(webAnalysis.bloatPercent, nodeAnalysis.bloatPercent);
      assert.deepEqual(webAnalysis.tells, nodeAnalysis.tells);
      assert.deepEqual(webAnalysis.bloat, nodeAnalysis.bloat);
      assert.deepEqual(webAnalysis.claims, nodeAnalysis.claims);
      assert.deepEqual(webAnalysis.groundedSpecifics, nodeAnalysis.groundedSpecifics);

      // Verify Stage A fix + defending all claims passes Ship Gate identically
      const fixed = browserEngine.applyStageAOffline(draft, bundle, { profile: 'finding' });
      const postFixNode = await analyzeDraft(fixed.text, { profile: 'finding', mode: 'default' });
      const postFixWeb = browserEngine.analyzeDraftOffline(fixed.text, bundle, {
        profile: 'finding',
        mode: 'default',
      });
      assert.equal(postFixWeb.draftHash, postFixNode.draftHash);

      const resolutions: ClaimResolution[] = postFixWeb.claims.map((c) => ({
        claimId: c.id,
        claimText: c.text,
        resolution: 'waived',
        answer: '',
        updatedText: '',
      }));

      const { patchedText } = applyResolutionsWithMap(fixed.text, postFixNode.claims, resolutions);
      const nodeGate = evaluateShipGate(
        patchedText,
        postFixNode,
        resolutions,
        nodeAnalysis.tells.length,
        nodeAnalysis.bloat.length,
      );
      const webGate = browserEngine.evaluateShipGateOffline(
        fixed.text,
        postFixWeb,
        resolutions,
        bundle,
        {
          initialTellsCount: webAnalysis.tells.length,
          initialBloatCount: webAnalysis.bloat.length,
        },
      );

      assert.equal(webGate.passed, nodeGate.passed);
      assert.equal(webGate.tellsRemaining, nodeGate.tellsRemaining);
      assert.equal(webGate.bloatRemaining, nodeGate.bloatRemaining);
      assert.equal(webGate.receiptHash, nodeGate.receiptHash);
      assert.equal(webGate.patchedText, patchedText);
    }

    // Check Basecamp CVE report passes grounded specifics and reaches PASS after waiving claims
    const cveAnalysis = browserEngine.analyzeDraftOffline(BASECAMP_CVE_FINDING, bundle, {
      profile: 'finding',
      mode: 'default',
    });
    assert.equal(cveAnalysis.groundedSpecifics.passed, true);
    const cveResolutions: ClaimResolution[] = cveAnalysis.claims.map((c) => ({
      claimId: c.id,
      claimText: c.text,
      resolution: 'waived',
      answer: 'Verified against staging target',
      updatedText: '',
    }));
    const cveGate = browserEngine.evaluateShipGateOffline(
      BASECAMP_CVE_FINDING,
      cveAnalysis,
      cveResolutions,
      bundle,
    );
    assert.equal(cveGate.passed, true);
    assert.equal(cveGate.gateStatus, 'pass_defended');

    // Verify Ground Truth cross-checker and pass_waived parity in compiled browser engine
    const badDraft = 'Calling /api/v2/admin/export returned HTTP 200 (CVE-2026-9999).';
    const realLog = 'GET /api/v1/profile HTTP/1.1\nHTTP/1.1 403 Forbidden';
    const nodeGt = await analyzeDraft(badDraft, { profile: 'finding', groundTruth: realLog });
    const webGt = browserEngine.analyzeDraftOffline(badDraft, bundle, {
      profile: 'finding',
      groundTruth: realLog,
    });
    assert.equal(webGt.groundTruthUsed, nodeGt.groundTruthUsed);
    assert.deepEqual(webGt.claims, nodeGt.claims);
    assert.equal(webGt.claims[0]?.groundTruthMismatch, true);

    const emptyWaivers: ClaimResolution[] = webGt.claims.map((c) => ({
      claimId: c.id,
      claimText: c.text,
      resolution: 'waived',
      answer: '',
      updatedText: '',
    }));
    const webWaivedGate = browserEngine.evaluateShipGateOffline(badDraft, webGt, emptyWaivers, bundle, {});
    assert.equal(webWaivedGate.gateStatus, 'pass_waived');
    assert.equal(webWaivedGate.unverifiedWaivers, webGt.claims.length);

    // Verify clarity-core parity between Node and compiled browser engine
    const wordSalad =
      'Due to the fact that the gateway receives an unauthenticated request from an external client, it forwards the payload directly to the billing worker, which processes the record without verifying tenant ownership, thereby exposing private invoices to unauthorized callers.';
    const nodeClarity = await analyzeDraft(wordSalad, { profile: 'finding' });
    const webClarity = browserEngine.analyzeDraftOffline(wordSalad, bundle, { profile: 'finding' });
    assert.deepEqual(webClarity.clarity, nodeClarity.clarity);
    assert.ok(webClarity.clarity && webClarity.clarity.issues.length >= 1);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
