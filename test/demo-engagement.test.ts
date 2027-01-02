import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadPolicyFile } from '../src/config.ts';
import { analyzeDocxBuffer, annotateDocxBuffer } from '../src/docx.ts';
import type { EngagementScope } from '../src/types.ts';
import { readZip } from '../src/zip.ts';

test('demo-engagement kit runs end-to-end and catches tells, mismatches, policy, body leak, and footer NDA leak', async () => {
  const demoDir = 'examples/demo-engagement';
  const docxBuf = readFileSync(join(demoDir, 'draft-report.docx'));
  const scope = JSON.parse(readFileSync(join(demoDir, 'scope.json'), 'utf8')) as EngagementScope;
  const loadedPolicy = loadPolicyFile('rules/policies/pentest-consultancy.json');
  const burpXml = readFileSync(join(demoDir, 'evidence', 'burp-export.xml'), 'utf8');
  const nmapXml = readFileSync(join(demoDir, 'evidence', 'nmap-scan.xml'), 'utf8');

  const report = await analyzeDocxBuffer(docxBuf, {
    groundTruth: `${burpXml}\n\n${nmapXml}`,
    scope,
    policy: loadedPolicy.policy,
    config: loadedPolicy.config,
  });

  assert.equal(report.passed, false);
  assert.match(report.evidenceSummary ?? '', /Burp XML/);
  assert.match(report.evidenceSummary ?? '', /Nmap XML/);
  assert.ok(report.totals.tells >= 1, 'Expected AI tells in prose');
  assert.ok(report.totals.mismatches >= 2, `Expected CVSS + auth mismatches, got ${report.totals.mismatches}`);
  assert.ok(report.totals.scopeFindings >= 1, 'Expected body cross-client leak (globex.internal)');
  assert.ok(report.totals.headerFooterLeaks >= 1, 'Expected footer NDA leak (Globex)');
  assert.ok(report.totals.policyViolations >= 1, 'Expected banned term (hacker) violation');

  // Verify zero structural missing-section/metadata policy violations because table & numbered headings work.
  const structuralPolicyErrors = report.comments.filter(
    (c) => c.category === 'policy' && /missing-section|missing-metadata/.test(c.message),
  );
  assert.equal(structuralPolicyErrors.length, 0, `Unexpected structural errors: ${JSON.stringify(structuralPolicyErrors)}`);

  const annotated = annotateDocxBuffer(docxBuf, report.comments);
  const annotatedEntries = readZip(annotated);
  assert.ok(annotatedEntries.some((e) => e.name === 'word/comments.xml'));
  const docXml = annotatedEntries.find((e) => e.name === 'word/document.xml')!.data.toString('utf8');
  assert.ok(docXml.includes('<w:commentRangeStart '));

  // Verify CLI execution with directory --ground-truth produces valid annotated DOCX and JSON.
  const tmp = mkdtempSync(join(tmpdir(), 'answerable-demo-'));
  try {
    const outDocx = join(tmp, 'draft-report-qa.docx');
    let exitCode = 0;
    let stdout = '';
    try {
      stdout = execFileSync(
        'node',
        [
          'bin/answerable.js',
          'docx',
          join(demoDir, 'draft-report.docx'),
          '--annotate',
          outDocx,
          '--ground-truth',
          join(demoDir, 'evidence'),
          '--scope',
          join(demoDir, 'scope.json'),
          '--policy',
          'rules/policies/pentest-consultancy.json',
          '--ci',
          '--json',
        ],
        { encoding: 'utf8' },
      );
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      stdout = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const json = JSON.parse(stdout);
    assert.equal(json.passed, false);
    assert.equal(json.annotatedPath, outDocx);
    assert.ok(readFileSync(outDocx).length > 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
