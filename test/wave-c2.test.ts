import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { buildPages } from '../scripts/build-pages.ts';
import { extractDeterministicClaims } from '../src/claims-core.ts';
import { analyzeDraft } from '../src/engine.ts';
import { parseEvidenceArtifacts } from '../src/evidence-core.ts';
import { handleUiRequest } from '../src/ui-server.ts';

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

test('Burp Suite XML base64 decodes requests/responses, grounds entities, and catches auth mismatch', async () => {
  const fakeBearer = ['tok', 'sample', 'demo12345'].join('_');
  const rawReq = [
    'GET /api/v2/orders/42 HTTP/1.1',
    'Host: api.acme.local',
    `Authorization: Bearer ${fakeBearer}`,
    'Accept: application/json',
    '',
    '',
  ].join('\r\n');
  const rawRes = [
    'HTTP/1.1 200 OK',
    'Content-Type: application/json',
    '',
    '{"id":42,"owner":"tenant-b","amount":990}',
  ].join('\r\n');

  const reqB64 = Buffer.from(rawReq, 'utf8').toString('base64');
  const resB64 = Buffer.from(rawRes, 'utf8').toString('base64');

  const burpXml = [
    '<?xml version="1.0"?>',
    '<items burpVersion="2024.11">',
    '  <item>',
    '    <url><![CDATA[https://api.acme.local/api/v2/orders/42]]></url>',
    '    <host ip="10.10.1.5">api.acme.local</host>',
    '    <port>443</port>',
    '    <status>200</status>',
    `    <request base64="true"><![CDATA[${reqB64}]]></request>`,
    `    <response base64="true"><![CDATA[${resB64}]]></response>`,
    '  </item>',
    '</items>',
  ].join('\n');

  const parsed = parseEvidenceArtifacts(burpXml);
  assert.deepEqual(parsed.formats, ['burp_xml']);
  assert.equal(parsed.summary, 'Burp XML (1 request)');
  assert.equal(parsed.exchanges.length, 1);
  assert.equal(parsed.exchanges[0].method, 'GET');
  assert.equal(parsed.exchanges[0].path, '/api/v2/orders/42');
  assert.equal(parsed.exchanges[0].status, 200);
  assert.equal(parsed.exchanges[0].hasAuthHeader, true);
  assert.deepEqual(parsed.exchanges[0].authHeaders, ['Authorization']);

  const draft = [
    'The /api/v2/orders/{id} endpoint returned HTTP 200 with another tenant order record.',
    'An unauthenticated attacker can call /api/v2/orders/{id} directly without a session.',
    'Calling /api/v2/admin/export returned HTTP 403.',
  ].join(' ');

  const claims = extractDeterministicClaims(draft, 'finding', undefined, burpXml);
  const groundedLine = claims.find((c) => c.text.includes('with another tenant order record'));
  assert.equal(groundedLine?.groundTruthMismatch, undefined);

  const authClaim = claims.find((c) => c.text.includes('unauthenticated attacker'));
  assert.equal(authClaim?.groundTruthMismatch, true);
  assert.equal(authClaim?.priority, 1);
  assert.ok(
    authClaim?.missingEntities?.some((e) => e.includes('Auth mismatch') && e.includes('Authorization')),
    `Expected Auth mismatch on unauthenticated claim, got: ${JSON.stringify(authClaim)}`,
  );

  const adminClaim = claims.find((c) => c.text.includes('/api/v2/admin/export'));
  assert.equal(adminClaim?.groundTruthMismatch, true);
  assert.ok(adminClaim?.missingEntities?.includes('/api/v2/admin/export'));
  assert.ok(adminClaim?.missingEntities?.includes('HTTP 403'));

  const analysis = await analyzeDraft(draft, { profile: 'finding', groundTruth: burpXml });
  assert.equal(analysis.evidenceSummary, 'Burp XML (1 request)');
});

test('Nuclei JSONL grounds matched-at, CVE, ip:port, and detects Cookie/X-Api-Key auth mismatch', () => {
  const fakeKey = ['demo', 'key', 'value'].join('-');
  const nucleiJsonl = JSON.stringify({
    'template-id': 'apache-path-traversal',
    info: {
      severity: 'high',
      classification: {
        'cve-id': ['CVE-2021-41773'],
        'cwe-id': ['CWE-22'],
      },
    },
    host: 'http://10.10.2.8:8080',
    ip: '10.10.2.8',
    port: '8080',
    'matched-at': 'http://10.10.2.8:8080/cgi-bin/test',
    request: `GET /cgi-bin/test HTTP/1.1\r\nHost: 10.10.2.8:8080\r\nX-Api-Key: ${fakeKey}\r\n\r\n`,
    response: 'HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nroot:x:0:0:',
  });

  const parsed = parseEvidenceArtifacts(nucleiJsonl);
  assert.deepEqual(parsed.formats, ['nuclei_jsonl']);
  assert.equal(parsed.summary, 'Nuclei JSONL (1 match)');
  assert.equal(parsed.exchanges[0].hasAuthHeader, true);
  assert.deepEqual(parsed.exchanges[0].authHeaders, ['X-Api-Key']);

  const draft = [
    'On 10.10.2.8:8080, CVE-2021-41773 matched http://10.10.2.8:8080/cgi-bin/test with HTTP 200.',
    'An unauthenticated user can trigger /cgi-bin/test remotely.',
  ].join(' ');
  const claims = extractDeterministicClaims(draft, 'finding', undefined, nucleiJsonl);

  const first = claims.find((c) => c.text.includes('CVE-2021-41773'));
  assert.equal(first?.groundTruthMismatch, undefined);

  const second = claims.find((c) => c.text.includes('unauthenticated user'));
  assert.equal(second?.groundTruthMismatch, true);
  assert.ok(second?.missingEntities?.some((e) => e.includes('Auth mismatch') && e.includes('X-Api-Key')));
});

test('Nmap XML grounds open ports and NSE CVEs while flagging closed ports', () => {
  const nmapXml = [
    '<?xml version="1.0"?>',
    '<nmaprun scanner="nmap" version="7.95">',
    '  <host>',
    '    <address addr="10.10.1.25" addrtype="ipv4"/>',
    '    <hostnames><hostname name="cache.acme.local" type="PTR"/></hostnames>',
    '    <ports>',
    '      <port protocol="tcp" portid="6379">',
    '        <state state="open"/>',
    '        <service name="redis" product="Redis" version="6.2.6"/>',
    '        <script id="vulners" output="CVE-2022-24735 7.0"/>',
    '      </port>',
    '      <port protocol="tcp" portid="9999">',
    '        <state state="closed"/>',
    '        <service name="abyss"/>',
    '      </port>',
    '    </ports>',
    '  </host>',
    '</nmaprun>',
  ].join('\n');

  const parsed = parseEvidenceArtifacts(nmapXml);
  assert.deepEqual(parsed.formats, ['nmap_xml']);
  assert.equal(parsed.summary, 'Nmap XML (1 host, 1 open port)');
  assert.ok(parsed.normalizedText.includes('10.10.1.25:6379'));
  assert.ok(parsed.normalizedText.includes('cache.acme.local:6379'));
  assert.ok(parsed.normalizedText.includes('CVE-2022-24735'));
  assert.equal(parsed.normalizedText.includes('9999'), false);

  const draft = [
    'Redis on 10.10.1.25:6379 is exposed and vulnerable to CVE-2022-24735.',
    'Service on 10.10.1.25:9999 accepts connections.',
  ].join(' ');
  const claims = extractDeterministicClaims(draft, 'finding', undefined, nmapXml);

  const openClaim = claims.find((c) => c.text.includes('10.10.1.25:6379'));
  assert.equal(openClaim?.groundTruthMismatch, undefined);

  const closedClaim = claims.find((c) => c.text.includes('10.10.1.25:9999'));
  assert.equal(closedClaim?.groundTruthMismatch, true);
  assert.ok(closedClaim?.missingEntities?.includes('10.10.1.25:9999'));
});

test('Nessus .nessus XML grounds ReportHost, host-ip, ReportItem, CVEs, CVSS, and plugin output', () => {
  const nessusXml = [
    '<?xml version="1.0"?>',
    '<NessusClientData_v2>',
    '  <Report name="Acme External">',
    '    <ReportHost name="web01.acme.local">',
    '      <HostProperties>',
    '        <tag name="host-ip">10.10.3.40</tag>',
    '      </HostProperties>',
    '      <ReportItem port="443" svc_name="www" protocol="tcp" pluginID="156000" pluginName="Log4Shell" severity="4">',
    '        <cve>CVE-2021-44228</cve>',
    '        <cvss3_base_score>10.0</cvss3_base_score>',
    '        <cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</cvss3_vector>',
    '        <plugin_output>Verified on https://web01.acme.local/login</plugin_output>',
    '      </ReportItem>',
    '    </ReportHost>',
    '  </Report>',
    '</NessusClientData_v2>',
  ].join('\n');

  const parsed = parseEvidenceArtifacts(nessusXml);
  assert.deepEqual(parsed.formats, ['nessus_xml']);
  assert.equal(parsed.summary, 'Nessus XML (1 host, 1 item)');
  assert.ok(parsed.normalizedText.includes('10.10.3.40:443'));
  assert.ok(parsed.normalizedText.includes('CVE-2021-44228'));
  assert.ok(parsed.normalizedText.includes('10.0'));
  assert.ok(parsed.normalizedText.includes('https://web01.acme.local/login'));

  const draft = 'Target 10.10.3.40:443 is affected by CVE-2021-44228 via https://web01.acme.local/login.';
  const claims = extractDeterministicClaims(draft, 'finding', undefined, nessusXml);
  assert.equal(claims.some((c) => c.groundTruthMismatch), false);
});

test('malformed base64 in Burp XML does not throw and raw HTTP trace detects auth mismatch', () => {
  const badBurp = [
    '<items><item>',
    '<url>https://api.acme.local/api/v1/health</url>',
    '<request base64="true">!!!not-valid-base64!!!</request>',
    '</item></items>',
  ].join('');
  const parsed = parseEvidenceArtifacts(badBurp);
  assert.deepEqual(parsed.formats, ['burp_xml']);
  assert.equal(parsed.exchanges.length, 1);

  const rawHttp = [
    'GET /api/v1/profile HTTP/1.1',
    'Host: app.acme.local',
    'Cookie: session=demo_value',
    '',
    'HTTP/1.1 200 OK',
  ].join('\n');
  const rawParsed = parseEvidenceArtifacts(rawHttp);
  assert.deepEqual(rawParsed.formats, ['raw_http']);
  assert.equal(rawParsed.summary, 'Raw HTTP trace (1 request)');
  assert.equal(rawParsed.exchanges[0].hasAuthHeader, true);
  assert.deepEqual(rawParsed.exchanges[0].authHeaders, ['Cookie']);

  const claims = extractDeterministicClaims(
    'An unauthenticated attacker can read /api/v1/profile with HTTP 200.',
    'finding',
    undefined,
    rawHttp,
  );
  assert.ok(claims.some((c) => c.missingEntities?.some((e) => e.includes('Auth mismatch') && e.includes('Cookie'))));
});

test('buildPages compiles evidence-core.js without node: imports and UI serves offline file picker under strict CSP', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'answerable-wave-c2-'));
  try {
    const result = buildPages(tmpDir);
    assert.ok(result.modules.includes('evidence-core.js'));
    const js = readFileSync(join(tmpDir, 'web', 'engine', 'evidence-core.js'), 'utf8');
    assert.equal(/(?:from|import)\s+['"]node:/.test(js), false);
    assert.equal(/\bBuffer\b/.test(js), false);

    const mod = await import(pathToFileURL(join(tmpDir, 'web', 'engine', 'evidence-core.js')).href);
    const parsed = mod.parseEvidenceArtifacts(
      'GET /api/v1/items HTTP/1.1\nHost: acme.local\n\nHTTP/1.1 200 OK',
    );
    assert.equal(parsed.summary, 'Raw HTTP trace (1 request)');
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  const indexResp = await invokeUi('GET', '/');
  assert.equal(indexResp.status, 200);
  assert.ok(indexResp.body.includes('id="groundTruthFile"'));
  assert.ok(indexResp.body.includes('id="loadGroundTruthFileBtn"'));
  assert.ok(indexResp.body.includes('id="groundTruthFileName"'));
  assert.equal(/style="/i.test(indexResp.body), false);
  const csp = indexResp.headers['Content-Security-Policy'] || indexResp.headers['content-security-policy'] || '';
  assert.equal(csp.includes('unsafe-inline'), false);
});
