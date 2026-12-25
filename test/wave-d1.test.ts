import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { analyzeDocxBuffer, annotateDocxBuffer, extractDocxParagraphs } from '../src/docx.ts';
import { readZip, writeZip, type ZipEntry } from '../src/zip.ts';

function wPara(text: string, style?: string, extraRunXml = ''): string {
  const escaped = text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const pPr = style ? `<w:pPr><w:pStyle w:val="${style}"/></w:pPr>` : '';
  return `<w:p>${pPr}<w:r><w:t xml:space="preserve">${escaped}</w:t></w:r>${extraRunXml}</w:p>`;
}

function buildMinimalDocx(options: {
  bodyXml: string;
  footerXml?: string;
  existingCommentsXml?: string;
  extraEntries?: ZipEntry[];
}): Buffer {
  const ctParts = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
    '<Default Extension="xml" ContentType="application/xml"/>',
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>',
  ];
  if (options.existingCommentsXml) {
    ctParts.push(
      '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>',
    );
  }
  ctParts.push('</Types>');

  const relParts = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>',
  ];
  if (options.existingCommentsXml) {
    relParts.push(
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>',
    );
  }
  relParts.push('</Relationships>');

  const documentXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
    `<w:body>${options.bodyXml}</w:body></w:document>`;

  const entries: ZipEntry[] = [
    { name: '[Content_Types].xml', data: Buffer.from(ctParts.join(''), 'utf8') },
    {
      name: '_rels/.rels',
      data: Buffer.from(
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        'utf8',
      ),
    },
    { name: 'word/document.xml', data: Buffer.from(documentXml, 'utf8') },
    { name: 'word/_rels/document.xml.rels', data: Buffer.from(relParts.join(''), 'utf8') },
  ];

  if (options.footerXml) {
    entries.push({ name: 'word/footer1.xml', data: Buffer.from(options.footerXml, 'utf8') });
  }
  if (options.existingCommentsXml) {
    entries.push({ name: 'word/comments.xml', data: Buffer.from(options.existingCommentsXml, 'utf8') });
  }
  if (options.extraEntries) {
    entries.push(...options.extraEntries);
  }
  return writeZip(entries);
}

test('ZIP reader/writer round-trips stored, deflated, and UTF-8 entries and detects CRC corruption', () => {
  const largeText = 'answerable-ooxml-roundtrip-'.repeat(40);
  const entries: ZipEntry[] = [
    { name: 'tiny.txt', data: Buffer.from('ok', 'utf8') },
    { name: 'word/café.xml', data: Buffer.from(largeText, 'utf8') },
    { name: 'word/media/logo.png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
  ];

  const zipped = writeZip(entries);
  const unzipped = readZip(zipped);
  assert.equal(unzipped.length, 3);
  assert.equal(unzipped[0].name, 'tiny.txt');
  assert.equal(unzipped[0].compressionMethod, 0);
  assert.equal(unzipped[0].data.toString('utf8'), 'ok');
  assert.equal(unzipped[1].name, 'word/café.xml');
  assert.equal(unzipped[1].compressionMethod, 8);
  assert.equal(unzipped[1].data.toString('utf8'), largeText);
  assert.deepEqual(unzipped[2].data, entries[2].data);

  // Flip a byte inside the CRC/payload region and ensure readZip rejects it.
  const corrupted = Buffer.from(zipped);
  corrupted[14] ^= 0xff; // CRC-32 byte in local header is untouched by CD check, flip data byte:
  const cdStart = corrupted.readUInt32LE(corrupted.length - 6);
  corrupted[cdStart + 16] ^= 0xff; // Corrupt expected CRC in Central Directory
  assert.throws(() => readZip(corrupted), /CRC-32 mismatch/);

  assert.throws(() => readZip(Buffer.from('not a zip')), /too small|not found/);
});

test('extractDocxParagraphs ignores tracked deletions and skips non-leaf container paragraphs', () => {
  const xml =
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
    '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Finding 1</w:t></w:r></w:p>' +
    '<w:p><w:r><w:t>Active text</w:t></w:r><w:del><w:r><w:delText>Globex secret</w:delText></w:r></w:del></w:p>' +
    '<w:p><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Callout box</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r></w:p>' +
    '</w:body></w:document>';

  const paras = extractDocxParagraphs(xml);
  assert.equal(paras.length, 3);
  assert.equal(paras[0].isHeading, true);
  assert.equal(paras[0].headingLevel, 1);
  assert.equal(paras[1].text, 'Active text');
  assert.equal(paras[1].text.includes('Globex'), false);
  assert.equal(paras[2].text, 'Callout box');
});

test('analyzeDocxBuffer catches tells, Burp auth mismatch, CVSS mismatch, body secrets, and footer NDA leaks', async () => {
  const fakeAwsKey = ['AKIA', 'Z7X8Y9W0', 'ABCD1234'].join('');
  const rawReq = [
    'GET /api/v2/orders/99 HTTP/1.1',
    'Host: api.acme.local',
    'Authorization: Bearer sample-token-demo',
    '',
    '',
  ].join('\r\n');
  const rawRes = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"id":99}';
  const burpXml =
    '<items><item><url>https://api.acme.local/api/v2/orders/99</url><host>api.acme.local</host><port>443</port><status>200</status>' +
    `<request base64="true">${Buffer.from(rawReq).toString('base64')}</request>` +
    `<response base64="true">${Buffer.from(rawRes).toString('base64')}</response></item></items>`;

  const bodyXml = [
    wPara('Executive Summary', 'Heading1'),
    wPara("In today's evolving digital landscape, we utilize robust controls to protect assets."),
    wPara('Finding 1: IDOR on Orders', 'Heading1'),
    wPara('CVSS 3.1: CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (9.8).'),
    wPara('An unauthenticated attacker can read /api/v2/orders/{id} with HTTP 200.'),
    wPara('Finding 2: Leaked Key', 'Heading1'),
    wPara(`Observed AWS_ACCESS_KEY_ID=${fakeAwsKey} inside response output.`),
  ].join('');

  const footerXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
    wPara('Globex Confidential - Internal Draft') +
    '</w:ftr>';

  const docx = buildMinimalDocx({ bodyXml, footerXml });
  const report = await analyzeDocxBuffer(docx, {
    profile: 'finding',
    groundTruth: burpXml,
    scope: {
      clientName: 'Acme',
      allowedDomains: ['acme.com', '*.acme.local'],
      forbiddenClients: ['Globex'],
    },
  });

  assert.equal(report.passed, false);
  assert.equal(report.sections.length, 3);
  assert.ok(report.totals.tells >= 2, `Expected >= 2 tells, got ${report.totals.tells}`);
  assert.ok(report.totals.mismatches >= 2, `Expected >= 2 mismatches, got ${report.totals.mismatches}`);
  assert.ok(report.totals.scopeFindings >= 1, `Expected body secret leak, got ${report.totals.scopeFindings}`);
  assert.equal(report.totals.headerFooterLeaks, 1);
  assert.equal(report.headerFooterFindings[0].partName, 'word/footer1.xml');
  assert.equal(report.evidenceSummary, 'Burp XML (1 request)');
});

test('annotateDocxBuffer adds valid Word Review Comments, preserves media and existing human comments', async () => {
  const logoBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xde, 0xad, 0xbe, 0xef]);
  const bodyXml = [
    wPara('Finding 1', 'Heading1'),
    wPara('We utilize robust controls for api.acme.local.'),
  ].join('');

  // Case 1: Document with NO existing comments
  const freshDocx = buildMinimalDocx({
    bodyXml,
    extraEntries: [{ name: 'word/media/logo.png', data: logoBytes }],
  });
  const freshReport = await analyzeDocxBuffer(freshDocx, { profile: 'finding' });
  assert.ok(freshReport.comments.length >= 1);

  const annotatedFresh = annotateDocxBuffer(freshDocx, freshReport.comments);
  const freshParts = new Map(readZip(annotatedFresh).map((e) => [e.name, e.data]));
  assert.deepEqual(freshParts.get('word/media/logo.png'), logoBytes);

  const freshDocXml = freshParts.get('word/document.xml')!.toString('utf8');
  assert.ok(freshDocXml.includes('<w:commentRangeStart w:id="0"/>'));
  assert.ok(freshDocXml.includes('<w:commentRangeEnd w:id="0"/>'));
  assert.ok(freshDocXml.includes('<w:commentReference w:id="0"/>'));

  const freshCt = freshParts.get('[Content_Types].xml')!.toString('utf8');
  assert.equal((freshCt.match(/PartName="\/word\/comments\.xml"/g) ?? []).length, 1);

  const freshRels = freshParts.get('word/_rels/document.xml.rels')!.toString('utf8');
  assert.equal((freshRels.match(/Target="comments\.xml"/g) ?? []).length, 1);

  // Case 2: Document WITH pre-existing human comments (w:id="0" and w:id="1")
  const existingCommentsXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
    '<w:comment w:id="0" w:author="Lead Reviewer"><w:p><w:r><w:t>Human note 0</w:t></w:r></w:p></w:comment>' +
    '<w:comment w:id="1" w:author="Lead Reviewer"><w:p><w:r><w:t>Human note 1</w:t></w:r></w:p></w:comment>' +
    '</w:comments>';
  const existingDocx = buildMinimalDocx({
    bodyXml: wPara('Heading', 'Heading1') + wPara('We utilize a robust helper here.'),
    existingCommentsXml,
  });
  const existingReport = await analyzeDocxBuffer(existingDocx, { profile: 'finding' });
  const annotatedExisting = annotateDocxBuffer(existingDocx, existingReport.comments);
  const existingParts = new Map(readZip(annotatedExisting).map((e) => [e.name, e.data]));
  const mergedComments = existingParts.get('word/comments.xml')!.toString('utf8');
  assert.ok(mergedComments.includes('Human note 0'));
  assert.ok(mergedComments.includes('Human note 1'));
  assert.ok(mergedComments.includes('w:id="2"'));
  assert.ok(mergedComments.includes('w:author="Answerable QA"'));

  // Ensure <w:commentRangeStart/> is placed AFTER <w:pPr> on styled paragraphs.
  const headingDocx = buildMinimalDocx({
    bodyXml: wPara('We utilize robust headings', 'Heading1'),
  });
  const headingReport = await analyzeDocxBuffer(headingDocx, { profile: 'finding' });
  const annotatedHeading = annotateDocxBuffer(headingDocx, headingReport.comments);
  const headingXml = new Map(readZip(annotatedHeading).map((e) => [e.name, e.data]))
    .get('word/document.xml')!
    .toString('utf8');
  const pPrEnd = headingXml.indexOf('</w:pPr>');
  const cStart = headingXml.indexOf('<w:commentRangeStart');
  assert.ok(pPrEnd !== -1 && cStart > pPrEnd, 'commentRangeStart must follow </w:pPr>');

  // Ensure Content_Types and rels were NOT duplicated.
  const existingCt = existingParts.get('[Content_Types].xml')!.toString('utf8');
  assert.equal((existingCt.match(/PartName="\/word\/comments\.xml"/g) ?? []).length, 1);
  const existingRels = existingParts.get('word/_rels/document.xml.rels')!.toString('utf8');
  assert.equal((existingRels.match(/Target="comments\.xml"/g) ?? []).length, 1);
});

test('CLI answerable docx enforces --ci exit codes and writes --annotate output', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-d1-'));
  try {
    const dirtyPath = join(dir, 'dirty.docx');
    const annotatedPath = join(dir, 'annotated.docx');
    const cleanPath = join(dir, 'clean.docx');
    const scopePath = join(dir, 'scope.json');

    writeFileSync(
      scopePath,
      JSON.stringify({ clientName: 'Acme', allowedDomains: ['acme.local'], forbiddenClients: ['Globex'] }),
      'utf8',
    );
    writeFileSync(
      dirtyPath,
      buildMinimalDocx({
        bodyXml: wPara('Summary', 'Heading1') + wPara('We utilize robust helpers in production.'),
      }),
    );
    writeFileSync(
      cleanPath,
      buildMinimalDocx({
        bodyXml:
          wPara('SQL Injection on Invoices', 'Heading1') +
          wPara('The sort parameter on GET /api/v2/invoices permits SQL injection. Map allowed keys to static column names.'),
      }),
    );

    // Dirty report exits 1 in --ci mode and still writes annotated .docx + valid JSON.
    let exitCode = 0;
    let stdout = '';
    try {
      stdout = execFileSync(
        'node',
        ['bin/answerable.js', 'docx', dirtyPath, '--annotate', annotatedPath, '--scope', scopePath, '--ci', '--json'],
        { encoding: 'utf8' },
      );
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      exitCode = e.status ?? 1;
      stdout = e.stdout ?? '';
    }
    assert.equal(exitCode, 1);
    const parsed = JSON.parse(stdout) as { passed: boolean; annotatedPath: string; totals: { tells: number } };
    assert.equal(parsed.passed, false);
    assert.equal(parsed.annotatedPath, annotatedPath);
    assert.ok(parsed.totals.tells >= 1);
    const annotatedEntries = readZip(readFileSync(annotatedPath));
    assert.ok(annotatedEntries.some((e) => e.name === 'word/comments.xml'));

    // Clean report exits 0 in --ci mode.
    const cleanOut = execFileSync(
      'node',
      ['bin/answerable.js', 'docx', cleanPath, '--scope', scopePath, '--ci', '--json'],
      { encoding: 'utf8' },
    );
    const cleanParsed = JSON.parse(cleanOut) as { passed: boolean };
    assert.equal(cleanParsed.passed, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
