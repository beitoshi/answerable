import assert from 'node:assert/strict';
import test from 'node:test';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { applyQuickToneFixes, parseValeYaml, runTellScan } from '../src/vale-runner.ts';
import { applySingleStageAFix } from '../src/vale-core.ts';

test('parseValeYaml parses existence rules cleanly', () => {
  const rule = parseValeYaml(
    `extends: existence\nignorecase: true\nlevel: warning\nmessage: "Avoid '%s'"\ntokens:\n  - delve\n  - robust\n`,
    'TestRule',
  );
  assert.equal(rule.name, 'TestRule');
  assert.equal(rule.extends, 'existence');
  assert.equal(rule.ignorecase, true);
  assert.deepEqual(rule.tokens, ['delve', 'robust']);
});

test('runTellScan flags AI vocabulary, contrastive formulas, em-dash overuse, and runs under 200ms', () => {
  const sample = [
    "Let's delve into this robust update.",
    "It's not just a fix, it's a paradigm shift.",
    'First point — second point — third point.',
    '```js\nconst delve = true;\n```',
  ].join('\n');

  const t0 = performance.now();
  const tells = runTellScan(sample);
  const elapsedMs = performance.now() - t0;

  assert.ok(elapsedMs < 200, `Tell scan took ${elapsedMs}ms`);
  assert.ok(tells.some((t) => t.match.toLowerCase() === 'delve into'));
  assert.ok(tells.some((t) => t.match.toLowerCase() === 'robust'));
  assert.ok(tells.some((t) => t.category === 'formula'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.EmDashOveruse'));
  // Ensure code block 'delve' was not flagged and 'delve into' was not double-counted
  assert.equal(tells.filter((t) => t.match.toLowerCase().startsWith('delve')).length, 1);
});

test('runBloatScan and applyQuickToneFixes strip pentest textbook rambling', () => {
  const finding = [
    "In today's fast-paced digital landscape, safeguarding sensitive customer data is critical.",
    'Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an app lacks authorization checks.',
    'Sending GET /api/v2/invoices/1042 with a Tenant A token returned HTTP 200 with Tenant B invoice data.',
  ].join(' ');

  const tells = runTellScan(finding);
  const bloat = runBloatScan(finding);
  assert.ok(bloat.length >= 1);

  const fixed = applyQuickToneFixes(finding, tells, bloat);
  assert.equal(fixed.text.includes('OWASP Top 10'), false);
  assert.equal(fixed.text.includes('GET /api/v2/invoices/1042'), true);
});

test('runTellScan flags AI list-preface narration, semicolon split formulas, and filler transitions', () => {
  const sample = [
    'The first item closes the vulnerability; the rest reduce the impact if another file-serving bug appears:',
    '- Upgrade Ghostscript.',
    'Here is a breakdown of the recommendations:',
    'Furthermore, this serves as a reminder.',
  ].join('\n');

  const tells = runTellScan(sample);
  assert.ok(tells.some((t) => t.rule === 'ai-tells.ListLeadIn' && t.match.includes('The first item closes the vulnerability')));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.ListLeadIn' && t.match.includes('Here is a breakdown')));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.FormalTransitions' && t.match.toLowerCase() === 'furthermore,'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.CopulaAvoidance' && t.match.toLowerCase() === 'serves as a'));

  const cleaned = applyQuickToneFixes(sample, tells, []);
  assert.equal(cleaned.text.includes('The first item closes the vulnerability'), false);
  assert.ok(cleaned.text.includes('- Upgrade Ghostscript.'));
});

test('applyQuickToneFixes clears bloated IDOR sample in a single pass and preserves real claims', () => {
  const sampleFinding = `**High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**

In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. This allows malicious actors to bypass authorization and access resources directly, potentially leading to catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage.

During testing, it was observed that the /api/v2/invoices/{id} endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter. Furthermore, an attacker could leverage this flaw to modify or delete financial records at scale.

**Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture. Implement strict role-based access control (RBAC), migrate all identifiers to UUIDv4, deploy a Web Application Firewall (WAF) with custom anomaly detection rules, conduct regular security awareness training, and perform quarterly penetration tests.`;

  const tells = runTellScan(sampleFinding);
  const bloat = runBloatScan(sampleFinding);
  const fixed = applyQuickToneFixes(sampleFinding, tells, bloat);

  const remainingTells = runTellScan(fixed.text);
  const remainingBloat = runBloatScan(fixed.text);
  assert.equal(remainingTells.length, 0, `Remaining tells: ${JSON.stringify(remainingTells)}`);
  assert.equal(remainingBloat.length, 0, `Remaining bloat: ${JSON.stringify(remainingBloat)}`);
  assert.ok(
    fixed.text.includes('An attacker could use this flaw to modify or delete financial records at scale.'),
    `Unexpected fixed text: ${fixed.text}`,
  );
});

test('applySingleStageAFix strips trailing-comma formal transition and capitalizes next word', () => {
  const res = applySingleStageAFix('Furthermore, an attacker could read records.', {
    kind: 'tell',
    match: 'Furthermore,',
  });
  assert.equal(res.removedCount, 1);
  assert.equal(res.text, 'An attacker could read records.');
});

test('applyQuickToneFixes preserves code blocks, indentation, URLs, inline code, and ignored lines', () => {
  const sample = [
    'See the [fuzzing guide](../docs/robust-harness.md) for a robust setup.',
    'Visit https://example.com/robust for reference.',
    '',
    '```python',
    'def robust_check():',
    '    harness = load_harness()',
    '    return harness.unpack()',
    '```',
    '',
    '```http',
    'POST /api/v1/utilize HTTP/1.1',
    'X-Custom:    keep  spaces',
    '{"beacon": "active"}',
    '```',
    '',
    'Call `robust()` or `harness` directly.',
    '<!-- answerable-ignore -->',
    'This line intentionally mentions robust and harness.',
    '<!-- answerable-ignore -->',
    'SQL injection is listed in the OWASP Top 10.',
  ].join('\n');

  const tells = runTellScan(sample);
  const bloat = runBloatScan(sample);
  assert.equal(bloat.length, 0, 'Expected bloat ignored by answerable-ignore');

  const fixed = applyQuickToneFixes(sample, tells, bloat);
  assert.ok(fixed.text.includes('../docs/robust-harness.md'));
  assert.ok(fixed.text.includes('https://example.com/robust'));
  assert.ok(fixed.text.includes('    harness = load_harness()'));
  assert.ok(fixed.text.includes('    return harness.unpack()'));
  assert.ok(fixed.text.includes('POST /api/v1/utilize HTTP/1.1'));
  assert.ok(fixed.text.includes('X-Custom:    keep  spaces'));
  assert.ok(fixed.text.includes('{"beacon": "active"}'));
  assert.ok(fixed.text.includes('`robust()`'));
  assert.ok(fixed.text.includes('This line intentionally mentions robust and harness.'));
  assert.ok(fixed.text.includes('SQL injection is listed in the OWASP Top 10.'));
  // Prose tell IS still fixed!
  assert.ok(fixed.text.includes('for a reliable setup.'));
});

test('applyQuickToneFixes handles case-sensitive duplicates and version dots without truncation', () => {
  const dup = 'Robust checks ensure safety. Our robust parser handles errors cleanly.';
  const dupFixed = applyQuickToneFixes(dup, runTellScan(dup), []);
  assert.equal(dupFixed.text, 'Reliable checks ensure safety. Our reliable parser handles errors cleanly.');

  const versioned = 'OpenSSL v3.2 plays a crucial role in validating TLS certs on /api/v2/auth. Keep this sentence.';
  const vFixed = applyQuickToneFixes(versioned, runTellScan(versioned), runBloatScan(versioned));
  assert.equal(vFixed.text.includes('OpenSSL v3.'), false);
  assert.ok(vFixed.text.includes('Keep this sentence.'));
});

test('applySingleStageAFix respects code blocks and word boundaries (delve vs delved)', () => {
  const codeAbove = '```py\n# utilize this robust beacon\n```\nWe utilize this helper.';
  const res1 = applySingleStageAFix(codeAbove, {
    kind: 'tell',
    match: 'utilize',
    suggestion: 'use',
  });
  assert.ok(res1.text.includes('# utilize this robust beacon'));
  assert.ok(res1.text.includes('We use this helper.'));

  const subword = 'We delved into the trace. Now let us delve deeper.';
  const res2 = applySingleStageAFix(subword, {
    kind: 'tell',
    match: 'delve',
    suggestion: 'dig into',
  });
  assert.equal(res2.text, 'We delved into the trace. Now let us dig into deeper.');
});

test('Wave 3 AI rules catch curly apostrophes, inflections, uncontracted contrastives, and spare tech terms', () => {
  const curly = 'It\u2019s not just a bug, it\u2019s a design flaw. It is worth noting this could possibly leak.';
  const curlyTells = runTellScan(curly);
  assert.ok(curlyTells.some((t) => t.rule === 'ai-tells.ContrastiveFormula'));
  assert.ok(curlyTells.some((t) => t.rule === 'ai-tells.FillerPhrases'));
  assert.ok(curlyTells.some((t) => t.rule === 'ai-tells.StackedHedging'));

  const inflected = 'By leveraging a streamlined workflow and utilizing retries, it integrates seamlessly.';
  const infTells = runTellScan(inflected);
  assert.ok(infTells.some((t) => t.match.toLowerCase() === 'leveraging' && t.category === 'vocabulary'));
  assert.ok(infTells.some((t) => t.match.toLowerCase() === 'utilizing'));
  assert.ok(infTells.some((t) => t.match.toLowerCase() === 'seamlessly'));

  const xssBloat = 'Cross-Site Scripting (XSS) is a web security vulnerability that allows arbitrary script execution.';
  assert.ok(runBloatScan(xssBloat).length >= 1);

  // Overlapping "delve into" must not double-count "delve"
  const delve = runTellScan('We delve into the logs.');
  assert.equal(delve.length, 1);
  assert.equal(delve[0].match, 'delve into');

  // Clean technical prose, != operators, and grammatical "that that" / "had had" must not false-positive
  const cleanTech =
    'We built a fuzzing harness to unpack the archive and verify each leading underscore. ' +
    'The C2 beacon checks status != 0! Also flag != 1! Mode != 2! ' +
    'We confirmed that that host had had two restarts.';
  assert.equal(runTellScan(cleanTech).length, 0, JSON.stringify(runTellScan(cleanTech)));
});
