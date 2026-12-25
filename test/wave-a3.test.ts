import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeCvss31BaseScore,
  cvssSeverityForScore,
  extractDeterministicClaims,
  validateCvss40Vector,
} from '../src/claims-core.ts';
import { runClarityScan } from '../src/clarity-core.ts';
import { checkGroundedSpecifics } from '../src/validator-core.ts';

test('CVSS 3.1 parser avoids reading version 3.1 as score, handles spaced advisory format, and checks multi-line metadata', () => {
  // Valid CVSS 3.1 format where "3.1" must NOT be mistaken for the score
  const validLine = 'CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)';
  const validClaims = extractDeterministicClaims(validLine, 'finding');
  assert.equal(
    validClaims.some((c) => c.missingEntities?.some((e) => e.startsWith('CVSS'))),
    false,
    `Unexpected CVSS mismatch: ${JSON.stringify(validClaims)}`,
  );

  // SAMPLE_ADVISORY spaced vector format with wrong stated score (7.1 vs 9.8)
  const advisoryMismatch = 'Severity: High. CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (9.8)';
  const advClaims = extractDeterministicClaims(advisoryMismatch, 'finding');
  assert.ok(
    advClaims.some((c) => c.missingEntities?.some((e) => e.includes('7.1') && e.includes('9.8'))),
    `Expected spaced CVSS mismatch, got: ${JSON.stringify(advClaims)}`,
  );
  assert.equal(computeCvss31BaseScore('CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N'), 7.1);

  // Score before vector
  const scoreFirst = 'CVSS 3.1: 9.8 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)';
  const sfClaims = extractDeterministicClaims(scoreFirst, 'finding');
  assert.ok(sfClaims.some((c) => c.missingEntities?.some((e) => e.includes('6.5'))));

  // Multi-line score and vector
  const multiLine = 'CVSS Score: 9.8\nCVSS Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N';
  const mlClaims = extractDeterministicClaims(multiLine, 'finding');
  assert.ok(mlClaims.some((c) => c.missingEntities?.some((e) => e.includes('CVSS mismatch'))));
});

test('CVSS 4.0 validation and qualitative severity-tier consistency', () => {
  assert.equal(cvssSeverityForScore(4.3), 'Medium');
  assert.equal(cvssSeverityForScore(9.0), 'Critical');

  // Invalid metric mixed from CVSS 3.1 into 4.0
  assert.match(
    validateCvss40Vector('CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') ?? '',
    /missing required metric/i,
  );
  // All-None impact with non-zero score
  assert.match(
    validateCvss40Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N', 5.0) ?? '',
    /zero impact/i,
  );
  // Full network unauthenticated high impact with Medium score 4.1
  assert.match(
    validateCvss40Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 4.1) ?? '',
    /Critical >= 9\.0/i,
  );

  const severityMismatch =
    'Critical Severity (CVSS 4.3, CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N).';
  const sevClaims = extractDeterministicClaims(severityMismatch, 'finding');
  assert.ok(
    sevClaims.some((c) => c.missingEntities?.some((e) => /severity mismatch/i.test(e))),
    `Expected severity mismatch, got: ${JSON.stringify(sevClaims)}`,
  );
});

test('offline CWE and OWASP Top 10 semantic checks catch mismatches and allow accurate tags', () => {
  const badCwe = 'Reflected Cross-Site Scripting in /search (CWE-89).';
  assert.ok(
    extractDeterministicClaims(badCwe, 'finding').some((c) =>
      c.missingEntities?.some((e) => /CWE mismatch/i.test(e)),
    ),
  );
  const goodCwe = 'SQL Injection in /search (CWE-89).';
  assert.equal(
    extractDeterministicClaims(goodCwe, 'finding').some((c) =>
      c.missingEntities?.some((e) => /CWE mismatch/i.test(e)),
    ),
    false,
  );

  const badOwaspNum = 'Mapped to OWASP A12:2021 in the report.';
  assert.ok(
    extractDeterministicClaims(badOwaspNum, 'finding').some((c) =>
      c.missingEntities?.some((e) => /OWASP mismatch/i.test(e)),
    ),
  );
  const badOwaspLabel = 'Categorized as OWASP A01:2021 (Injection).';
  assert.ok(
    extractDeterministicClaims(badOwaspLabel, 'finding').some((c) =>
      c.missingEntities?.some((e) => /OWASP mismatch/i.test(e)),
    ),
  );
  const goodOwasp = 'Categorized as OWASP A01:2021 (Broken Access Control).';
  assert.equal(
    extractDeterministicClaims(goodOwasp, 'finding').some((c) =>
      c.missingEntities?.some((e) => /OWASP mismatch/i.test(e)),
    ),
    false,
  );
});

test('Ground Truth fixes HTTP byte collisions, query param substrings, UUID/NTLM false commits, fenced comments, and plural attestations', () => {
  // "200 bytes" in a 403 log must NOT validate HTTP 200
  const httpClaim = extractDeterministicClaims(
    'Calling /api/admin returned HTTP 200.',
    'finding',
    undefined,
    'GET /api/admin HTTP/1.1\nHTTP/1.1 403 Forbidden\nContent-Length: 200 bytes',
  );
  assert.ok(httpClaim.some((c) => c.missingEntities?.includes('HTTP 200')));

  // Query param ?id must NOT match English word "valid"
  const paramClaim = extractDeterministicClaims(
    'Fetching http://app.local/orders?id=1 leaked records.',
    'finding',
    undefined,
    'GET http://app.local/orders HTTP/1.1\nResponse: valid request',
  );
  assert.ok(paramClaim.some((c) => c.missingEntities?.includes('?id')));

  // UUIDs and unlabeled 32-char NTLM hashes must NOT flag as missing commit hashes
  const uuidAndNtlm =
    'Request ID 550e8400-e29b-41d4-a716-446655440000 recovered hash 31d6cfe0d16ae931b73c59d7e0c089c0.';
  const hashClaims = extractDeterministicClaims(uuidAndNtlm, 'finding', undefined, 'no hashes here');
  assert.equal(
    hashClaims.some((c) => c.groundTruthMismatch),
    false,
    `Unexpected UUID/NTLM mismatch: ${JSON.stringify(hashClaims)}`,
  );

  // Advisory comment inside fenced code block must NOT be extracted
  const fencedAdvisory = '```html\n<!-- Severity: Critical -->\n```\nNormal paragraph with /health endpoint.';
  assert.equal(
    extractDeterministicClaims(fencedAdvisory, 'finding').some((c) => c.text.includes('Severity: Critical')),
    false,
  );

  // Plural consultancy attestation must be flagged
  const pluralAttest = extractDeterministicClaims('We verified that MFA can be bypassed on /login.', 'finding');
  assert.ok(pluralAttest.length >= 1);
});

test('Mobile/ADCS grounded specifics and ADCS/IAM clarity allowlist behave accurately', () => {
  const androidFinding =
    'In AndroidManifest.xml, android:allowBackup is true. Running adb backup -apk com.acme.wallet extracted wallet.db containing plaintext tokens.';
  assert.equal(checkGroundedSpecifics(androidFinding, 'finding').passed, true);

  const emptyPocClaim = 'The endpoint has a missing header. See Proof of Concept.';
  assert.equal(checkGroundedSpecifics(emptyPocClaim, 'finding').passed, false);

  const adcsProse =
    'The enrollment authority delegation allowed certificate elevation and identity compromise across federation services.';
  const fogIssues = runClarityScan(adcsProse).issues.filter((i) => i.rule === 'clarity.AbstractFog');
  assert.equal(fogIssues.length, 0, `Unexpected AbstractFog: ${JSON.stringify(fogIssues)}`);
});
