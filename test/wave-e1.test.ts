import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { buildPages } from '../scripts/build-pages.ts';
import { loadPolicyFile } from '../src/config.ts';
import { auditPlatformExport, formatEngagementAuditSarif, parsePlatformExport } from '../src/connectors.ts';
import { analyzeDocxBuffer, annotateDocxBuffer } from '../src/docx.ts';
import { analyzeDraft, evaluateShipGate } from '../src/engine.ts';
import { evaluateFirmPolicy } from '../src/policy-core.ts';
import type { FirmPolicy } from '../src/types.ts';
import { readZip, writeZip } from '../src/zip.ts';

function wPara(text: string, style?: string): string {
  const escaped = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const pPr = style ? `<w:pPr><w:pStyle w:val="${style}"/></w:pPr>` : '';
  return `<w:p>${pPr}<w:r><w:t xml:space="preserve">${escaped}</w:t></w:r></w:p>`;
}

function buildDocx(bodyXml: string): Buffer {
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
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
    `<w:body>${bodyXml}</w:body></w:document>`;

  return writeZip([
    { name: '[Content_Types].xml', data: Buffer.from(ct, 'utf8') },
    { name: '_rels/.rels', data: Buffer.from(rels, 'utf8') },
    { name: 'word/document.xml', data: Buffer.from(documentXml, 'utf8') },
    { name: 'word/_rels/document.xml.rels', data: Buffer.from(docRels, 'utf8') },
  ]);
}

test('evaluateFirmPolicy checks sections with aliases, metadata, banned terms outside code, word bounds, and ground truth', () => {
  const policy: FirmPolicy = {
    requiredSections: ['Summary', 'Proof of Concept', 'Impact', 'Remediation'],
    requiredMetadata: ['severity', 'cvss', 'cwe', 'affected'],
    bannedTerms: [{ term: 'hacker', replacement: 'threat actor' }],
    minWordCount: 15,
    maxWordCount: 200,
    requireGroundTruth: true,
  };

  // Compliant finding using standard aliases (PoC, Mitigation) and "hacker" only inside fenced code
  const goodDraft = [
    '# SQL Injection on Invoices',
    'Severity: High. CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N (8.1). CWE-89. Affected: https://api.acme.local/api/v2/invoices.',
    '### Summary',
    'The sort parameter interpolates user input directly into SQL ORDER BY clauses.',
    '### PoC',
    '```sh',
    'curl "https://api.acme.local/api/v2/invoices?sort=hacker"',
    '```',
    '### Impact',
    'An authenticated user can extract database rows via boolean-based SQL injection.',
    '### Mitigation',
    'Map allowed sort keys to static column names.',
  ].join('\n');

  assert.equal(
    evaluateFirmPolicy(goodDraft, policy, { groundTruthUsed: true }).length,
    0,
  );

  // Missing sections/metadata, banned term in prose, below minWordCount, missing ground truth
  const badDraft = 'A hacker tested the endpoint.';
  const violations = evaluateFirmPolicy(badDraft, policy, { groundTruthUsed: false });
  assert.ok(violations.some((v) => v.ruleId === 'policy/banned-term' && v.suggestion === 'threat actor'));
  assert.ok(violations.some((v) => v.ruleId === 'policy/missing-section'));
  assert.ok(violations.some((v) => v.ruleId === 'policy/missing-metadata'));
  assert.ok(violations.some((v) => v.ruleId === 'policy/word-count'));
  assert.ok(violations.some((v) => v.ruleId === 'policy/ground-truth-required'));
});

test('Ship Gate enforces allowUnverifiedWaivers: false and bannedTerms', async () => {
  const policy: FirmPolicy = {
    bannedTerms: [{ term: '100% secure', replacement: 'reduces risk' }],
    allowUnverifiedWaivers: false,
  };

  const draft = 'The endpoint on /api/v1/login is tested on staging 2.4.1 and makes auth 100% secure.';
  const analysis = await analyzeDraft(draft, { profile: 'finding', policy });
  assert.ok((analysis.policyViolations?.length ?? 0) >= 1);

  const gateBanned = evaluateShipGate(draft, analysis, [], undefined, undefined, undefined, [], { policy });
  assert.equal(gateBanned.passed, false);
  assert.ok((gateBanned.policyViolationsRemaining ?? 0) >= 1);

  const cleanDraft = 'The endpoint on /api/v1/login was tested on staging 2.4.1.';
  const cleanAnalysis = await analyzeDraft(cleanDraft, { profile: 'finding', policy });
  assert.ok(cleanAnalysis.claims.length >= 1);

  const emptyWaivers = cleanAnalysis.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'waived' as const,
    answer: '',
  }));
  const gateBlocked = evaluateShipGate(
    cleanDraft,
    cleanAnalysis,
    emptyWaivers,
    undefined,
    undefined,
    undefined,
    [],
    { policy },
  );
  assert.equal(gateBlocked.passed, false);
  assert.ok((gateBlocked.unverifiedWaivers ?? 0) >= 1);

  const reasonedWaivers = cleanAnalysis.claims.map((c) => ({
    claimId: c.id,
    claimText: c.text,
    resolution: 'waived' as const,
    answer: 'Confirmed manually on staging build 2.4.1 during engagement.',
  }));
  const gateAllowed = evaluateShipGate(
    cleanDraft,
    cleanAnalysis,
    reasonedWaivers,
    undefined,
    undefined,
    undefined,
    [],
    { policy },
  );
  assert.equal(gateAllowed.passed, true);
});

test('loadPolicyFile resolves relative extraRulesDirs and enforces custom Vale YAML rule across docx, audit, and CLI', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-e1-'));
  try {
    const customRulesDir = join(dir, 'custom-rules');
    const policyPath = join(dir, 'firm-policy.json');
    const docxPath = join(dir, 'report.docx');
    const annotatedPath = join(dir, 'report-annotated.docx');
    const auditPath = join(dir, 'export.json');

    execFileSync('mkdir', ['-p', customRulesDir]);
    writeFileSync(
      join(customRulesDir, 'FirmBrand.yml'),
      [
        'extends: existence',
        'message: "Avoid internal codename \'%s\'."',
        'level: error',
        'ignorecase: true',
        'tokens:',
        '  - project phoenix',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      policyPath,
      JSON.stringify({
        name: 'Acme Sec QA Policy',
        extraRulesDirs: ['./custom-rules'],
        requiredSections: ['Summary', 'Remediation'],
        bannedTerms: [{ term: 'hacker', replacement: 'threat actor' }],
      }),
      'utf8',
    );

    const { policy, config } = loadPolicyFile(policyPath);
    assert.equal(config.extraRulesDirs?.[0], customRulesDir);

    // DOCX check + native Word Review Comment injection
    writeFileSync(
      docxPath,
      buildDocx(
        wPara('Summary', 'Heading1') +
          wPara('A hacker attacked project phoenix on /api/v1/login.') +
          wPara('Remediation', 'Heading1') +
          wPara('Restrict endpoint access and rotate tokens.'),
      ),
    );
    const docxReport = await analyzeDocxBuffer(readFileSync(docxPath), { policy, config });
    assert.equal(docxReport.passed, false);
    assert.ok(docxReport.totals.policyViolations >= 1);
    assert.ok(docxReport.totals.tells >= 1);
    const annotated = annotateDocxBuffer(readFileSync(docxPath), docxReport.comments);
    const commentsXml = new Map(readZip(annotated).map((e) => [e.name, e.data]))
      .get('word/comments.xml')!
      .toString('utf8');
    assert.ok(commentsXml.includes('[POLICY: policy/banned-term]'));
    assert.ok(commentsXml.includes('project phoenix'));

    // Platform audit + SARIF 2.1.0 output
    writeFileSync(
      auditPath,
      JSON.stringify({
        flaws: [
          {
            flaw_id: 'f1',
            title: 'IDOR Finding',
            description: 'A hacker accessed project phoenix records.',
            recommendations: 'Enforce ownership checks.',
          },
        ],
      }),
      'utf8',
    );
    const parsed = parsePlatformExport(readFileSync(auditPath));
    const auditReport = await auditPlatformExport(parsed, { policy, config });
    assert.equal(auditReport.passed, false);
    assert.ok(auditReport.totals.policyViolations >= 1);
    const sarif = JSON.parse(formatEngagementAuditSarif(auditReport, 'export.json')) as {
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'policy/banned-term'));

    // End-to-end CLI check --ci --policy
    const mdPath = join(dir, 'finding.md');
    writeFileSync(mdPath, '### Summary\nA hacker found an issue on /api/v1/test.', 'utf8');
    let exitCode = 0;
    let out = '';
    try {
      out = execFileSync(
        'node',
        ['bin/answerable.js', 'check', mdPath, '--profile', 'finding', '--policy', policyPath, '--ci', '--json'],
        { encoding: 'utf8' },
      );
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      out = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const parsedCli = JSON.parse(out) as { policyViolations: Array<{ ruleId: string }> };
    assert.ok(parsedCli.policyViolations.some((v) => v.ruleId === 'policy/banned-term'));
    assert.ok(parsedCli.policyViolations.some((v) => v.ruleId === 'policy/missing-section'));
    assert.ok(annotatedPath.endsWith('-annotated.docx'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('buildPages compiles policy-core.js cleanly with zero node: imports', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'answerable-wave-e1-pages-'));
  try {
    const result = buildPages(tmpDir);
    assert.ok(result.modules.includes('policy-core.js'));
    const js = readFileSync(join(tmpDir, 'web', 'engine', 'policy-core.js'), 'utf8');
    assert.equal(/(?:from|import)\s+['"]node:/.test(js), false);
    assert.equal(/\bBuffer\b/.test(js), false);

    const mod = await import(pathToFileURL(join(tmpDir, 'web', 'engine', 'policy-core.js')).href);
    const violations = mod.evaluateFirmPolicy('A hacker bypassed auth.', {
      bannedTerms: [{ term: 'hacker', replacement: 'threat actor' }],
    });
    assert.equal(violations.length, 1);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
