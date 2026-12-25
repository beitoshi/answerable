import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  auditPlatformExport,
  formatEngagementAuditMarkdown,
  formatEngagementAuditSarif,
  htmlToMarkdown,
  parseCsvRecords,
  parsePlatformExport,
} from '../src/connectors.ts';
import { writeZip } from '../src/zip.ts';

test('SysReptor JSON and ZIP auto-detect and catch tells, CVSS mismatch, Burp auth mismatch, and secret leaks', async () => {
  const fakeAwsKey = ['AKIA', 'Z7X8Y9W0', 'ABCD1234'].join('');
  const rawReq = [
    'GET /api/v2/invoices/42 HTTP/1.1',
    'Host: api.acme.local',
    'Authorization: Bearer sample-tok',
    '',
    '',
  ].join('\r\n');
  const burpXml =
    '<items><item><url>https://api.acme.local/api/v2/invoices/42</url><host>api.acme.local</host><port>443</port><status>200</status>' +
    `<request base64="true">${Buffer.from(rawReq).toString('base64')}</request>` +
    `<response base64="true">${Buffer.from('HTTP/1.1 200 OK\r\n\r\n{}').toString('base64')}</response></item></items>`;

  const sysReptorJson = JSON.stringify({
    format: 'projects/v1',
    name: 'Acme Q4 Web Pentest',
    findings: [
      {
        id: 'sr-1',
        data: {
          title: 'IDOR on Invoice API',
          severity: 'high',
          cvss: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (9.8)',
          affected_components: ['https://api.acme.local/api/v2/invoices/{id}'],
          summary: "In today's evolving digital landscape, we utilize robust controls.",
          description: 'An unauthenticated attacker can read /api/v2/invoices/{id} with HTTP 200.',
          proof_of_concept: `AWS_ACCESS_KEY_ID=${fakeAwsKey}`,
          recommendation: 'Enforce server-side ownership checks.',
        },
      },
      {
        id: 'sr-2',
        data: {
          title: 'Clean Authenticated IDOR Finding',
          severity: 'high',
          affected_components: ['https://api.acme.local/api/v2/invoices/{id}'],
          description: 'An authenticated caller reading /api/v2/invoices/{id} received HTTP 200 with another tenant record.',
          recommendation: 'Enforce tenant ownership checks on the invoice query.',
        },
      },
    ],
  });

  const parsedJson = parsePlatformExport(sysReptorJson);
  assert.equal(parsedJson.platform, 'sysreptor');
  assert.equal(parsedJson.engagementName, 'Acme Q4 Web Pentest');
  assert.equal(parsedJson.findings.length, 2);

  const zipBuf = writeZip([{ name: 'project.json', data: Buffer.from(sysReptorJson, 'utf8') }]);
  const parsedZip = parsePlatformExport(zipBuf);
  assert.equal(parsedZip.platform, 'sysreptor');
  assert.equal(parsedZip.findings.length, 2);

  const report = await auditPlatformExport(parsedZip, { groundTruth: burpXml });
  assert.equal(report.passed, false);
  assert.equal(report.failedFindings, 1);
  assert.equal(report.passedFindings, 1);
  assert.ok(report.totals.tells >= 2);
  assert.ok(report.totals.mismatches >= 2);
  assert.ok(report.totals.scopeFindings >= 1);
  assert.equal(report.evidenceSummary, 'Burp XML (1 request)');
});

test('PwnDoc JSON converts HTML PoC code blocks and catches synthetic JWT + cross-client NDA leaks', async () => {
  const fakeJwt = [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0',
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  ].join('.');

  const htmlPoc = `<p>Observed header on Globex staging:</p><pre><code>GET /api/v1/export HTTP/1.1\nAuthorization: Bearer ${fakeJwt}</code></pre>`;
  const md = htmlToMarkdown(htmlPoc);
  assert.ok(md.includes('```'));
  assert.ok(md.includes(fakeJwt));

  const pwndocJson = JSON.stringify({
    name: 'Acme API Audit',
    auditType: 'Web',
    findings: [
      {
        _id: 'pd-1',
        title: 'Excessive Data Exposure',
        cvssv3: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
        description: '<p>The endpoint returns sensitive customer data.</p>',
        poc: htmlPoc,
        remediation: '<p>Filter fields before serializing JSON responses.</p>',
      },
    ],
  });

  const parsed = parsePlatformExport(pwndocJson);
  assert.equal(parsed.platform, 'pwndoc');
  const report = await auditPlatformExport(parsed, {
    scope: { clientName: 'Acme', allowedDomains: ['acme.local'], forbiddenClients: ['Globex'] },
  });
  assert.equal(report.passed, false);
  assert.ok(report.totals.scopeFindings >= 2);
  assert.ok(report.findings[0].issues.some((i) => i.ruleId === 'answerable/unredacted_secret'));
  assert.ok(report.findings[0].issues.some((i) => i.ruleId === 'answerable/cross_client_leak'));
});

test('Dradis XML parses #[Field]# blocks and flags tells and CWE mismatch', async () => {
  const dradisXml = [
    '<?xml version="1.0"?>',
    '<dradis-template><issues><issue><id>101</id><text>',
    '#[Title]#\nSQL Injection in Search\n\n',
    '#[CWE]#\nCWE-79\n\n',
    '#[Description]#\nFurthermore, this SQL injection flaw utilizes unsanitized parameters under CWE-79.\n\n',
    '#[Solution]#\nUse parameterized queries.',
    '</text></issue></issues></dradis-template>',
  ].join('');

  const parsed = parsePlatformExport(dradisXml);
  assert.equal(parsed.platform, 'dradis');
  assert.equal(parsed.findings.length, 1);
  const report = await auditPlatformExport(parsed);
  assert.equal(report.passed, false);
  assert.ok(report.totals.tells >= 1);
  assert.ok(report.totals.mismatches >= 1);
});

test('PlexTrac JSON and RFC-4180 multi-line quoted CSV detect bloat, out-of-scope CIDR, duplicates, and empty bodies', async () => {
  const csv = [
    'title,severity,description,recommendations,affected_assets',
    '"Admin Panel Exposed","High","In order to achieve a robust security posture, note ""10.99.4.12""\nwas reachable without auth.","Restrict access to VPN.","10.99.4.12"',
    '"Admin Panel Exposed","High","Short.","Fix.","10.10.0.5"',
  ].join('\r\n');

  const rows = parseCsvRecords(csv);
  assert.equal(rows.length, 2);
  assert.ok(rows[0].description.includes('"10.99.4.12"\nwas reachable'));

  const parsedCsv = parsePlatformExport(csv);
  assert.equal(parsedCsv.platform, 'plextrac');
  const report = await auditPlatformExport(parsedCsv, {
    scope: { clientName: 'Acme', allowedCidrs: ['10.10.0.0/16'], forbiddenClients: ['10.99.0.0/16'] },
  });
  assert.equal(report.passed, false);
  assert.ok(report.totals.scopeFindings >= 1);
  assert.ok(report.crossFindingIssues.some((i) => i.ruleId === 'answerable/duplicate-finding'));
  assert.ok(report.crossFindingIssues.some((i) => i.ruleId === 'answerable/empty-finding'));

  // SARIF 2.1.0 & Markdown format checks
  const sarif = JSON.parse(formatEngagementAuditSarif(report, 'export.csv')) as {
    version: string;
    runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
  };
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'Answerable');
  assert.ok(sarif.runs[0].results.length >= 2);

  const md = formatEngagementAuditMarkdown(report, 'export.csv');
  assert.ok(md.includes('| Finding | Status | Tells |'));
  assert.ok(md.includes('Admin Panel Exposed'));

  // PlexTrac JSON format check
  const ptJson = JSON.stringify({
    flaws: [
      {
        flaw_id: 'pt-1',
        title: 'Weak TLS Cipher',
        description: 'Port 443 on app.acme.local negotiates TLS 1.0 with CBC ciphers.',
        recommendations: 'Disable TLS 1.0 and require TLS 1.2 or TLS 1.3.',
      },
    ],
  });
  const parsedPtJson = parsePlatformExport(ptJson);
  assert.equal(parsedPtJson.platform, 'plextrac');
  const cleanReport = await auditPlatformExport(parsedPtJson);
  assert.equal(cleanReport.passed, true);
});

test('CLI answerable audit supports --ci, --json, --sarif, and --markdown', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-d2-'));
  try {
    const dirtyPath = join(dir, 'dirty.json');
    const cleanPath = join(dir, 'clean.json');
    writeFileSync(
      dirtyPath,
      JSON.stringify({
        flaws: [
          {
            flaw_id: 'f1',
            title: 'Verbose Finding',
            description: 'We utilize robust validation across all endpoints to prevent errors.',
            recommendations: 'Keep input checks strict.',
          },
        ],
      }),
      'utf8',
    );
    writeFileSync(
      cleanPath,
      JSON.stringify({
        flaws: [
          {
            flaw_id: 'f2',
            title: 'Unauthenticated Redis',
            description: 'Redis on 10.10.1.25:6379 accepts unauthenticated INFO commands from the corporate VLAN.',
            recommendations: 'Bind Redis to loopback and enable ACL authentication.',
          },
        ],
      }),
      'utf8',
    );

    let exitCode = 0;
    let sarifOut = '';
    try {
      sarifOut = execFileSync(
        'node',
        ['bin/answerable.js', 'audit', dirtyPath, '--ci', '--sarif'],
        { encoding: 'utf8' },
      );
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      sarifOut = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const sarif = JSON.parse(sarifOut) as { version: string; runs: Array<{ results: unknown[] }> };
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length >= 1);

    const mdOut = execFileSync(
      'node',
      ['bin/answerable.js', 'audit', cleanPath, '--ci', '--markdown'],
      { encoding: 'utf8' },
    );
    assert.ok(mdOut.includes('Answerable Engagement Audit: PASS'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
