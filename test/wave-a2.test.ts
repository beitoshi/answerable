import assert from 'node:assert/strict';
import test from 'node:test';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { maskNonProse, parseIgnoreDirectives } from '../src/parser.ts';
import { applySingleStageAFix } from '../src/vale-core.ts';
import { applyQuickToneFixes, runTellScan } from '../src/vale-runner.ts';
import { markdownToPlainText, markdownToWordHtml } from '../web/word-export.js';

test('maskNonProse supports multi-backtick spans, indented code, arrow placeholders, and fenced directives', () => {
  const md = [
    'Use ``echo `id` && robust`` in bash.',
    'Pass <token from header -> observe 200 OK. Visible robust word.',
    '',
    '    const delve = "indented code";',
    '',
    '```html',
    '<!-- answerable-disable -->',
    '```',
    'Outside fence: delve here.',
  ].join('\n');

  const doc = maskNonProse(md);
  assert.equal(doc.masked.includes('echo'), false);
  assert.equal(doc.masked.includes('indented code'), false);
  assert.equal(doc.masked.includes('observe 200 OK'), true);
  assert.equal(doc.masked.includes('Visible robust word'), true);

  const dirs = parseIgnoreDirectives(md);
  assert.equal(dirs.ignoredLines.has(9), false, 'Directive inside fenced code block must not disable scanning');
});

test('Stage A protects ARNs, S3 URIs, FQDNs, vendor names, and real CVE findings', () => {
  const sample = [
    'Role arn:aws:iam::123456789012:role/streamline-deploy accesses s3://acme-catalyst/logs.',
    'Host dc01.pivotal.local and app com.acme.catalyst.app run behind Cisco Catalyst 9300.',
    'Azure AD Seamless SSO leaks tokens in landscape orientation.',
    'CVE-2024-21626 is a container escape vulnerability in runc 1.1.11 that allows an attacker on prod-k8s-01 to read /etc/shadow from the host.',
    'The following steps reproduce the SSRF:',
    'Below is the captured Burp request:',
  ].join('\n');

  const tells = runTellScan(sample);
  const bloat = runBloatScan(sample);
  assert.equal(tells.length, 0, `Unexpected tells: ${JSON.stringify(tells)}`);
  assert.equal(bloat.length, 0, `Unexpected bloat: ${JSON.stringify(bloat)}`);

  const fixed = applyQuickToneFixes(sample, tells, bloat);
  assert.equal(fixed.text, sample);
});

test('Stage A fixes comma spacing, certainty-preserving hedging, CopulaAvoidance, hyphen repetition, and single-item in order to', () => {
  const commaCase = 'During testing, it was observed that the /api/v2/invoices/{id} endpoint leaks data.';
  const commaFixed = applyQuickToneFixes(commaCase, runTellScan(commaCase), []);
  assert.equal(commaFixed.text.includes('During testing, the'), true, `Got: ${commaFixed.text}`);
  assert.equal(commaFixed.text.includes('testing,the'), false);

  const hedgeCase = 'There is a possibility that NTLMv1 is enabled on DC02.';
  const hedgeFixed = applyQuickToneFixes(hedgeCase, runTellScan(hedgeCase), []);
  assert.ok(/possibly/i.test(hedgeFixed.text), `Lost uncertainty: ${hedgeFixed.text}`);

  const copulaCase = 'The proxy cannot function as a security boundary.';
  const copulaFixed = applyQuickToneFixes(copulaCase, runTellScan(copulaCase), []);
  assert.equal(copulaFixed.text.includes('cannot are a'), false);
  assert.ok(copulaFixed.text.includes('work as a security boundary'));

  const hyphenCase = 'Azure AD single sign-on on the portal and browser add-on on macOS.';
  assert.equal(
    runTellScan(hyphenCase).filter((t) => t.rule === 'ai-tells.WordRepetition').length,
    0,
  );

  const singleInOrderTo = applySingleStageAFix('In order to exploit the flaw, send a POST.', {
    kind: 'tell',
    match: 'In order to',
  });
  assert.equal(singleInOrderTo.text, 'To exploit the flaw, send a POST.');
});

test('Word export preserves piped code spans in tables, wildcards, href stars, multi-backticks, and strips HTML comments', () => {
  const md = [
    '<!-- internal draft comment -->',
    'Allowed origins: *.acme.com and s3:* permissions.',
    'See [query](https://example.com/?a=*&b=*) for details.',
    'Run ``SELECT * FROM `users` `` safely.',
    '',
    '| Endpoint | Payload | Class |',
    '| --- | --- | --- |',
    '| `/api/ping` | `127.0.0.1 | id` | Command Injection |',
    '',
    '```html',
    '<!-- keep comment inside code -->',
    '```',
  ].join('\n');

  const html = markdownToWordHtml(md);
  assert.equal(html.includes('internal draft comment'), false);
  assert.ok(html.includes('&lt;!-- keep comment inside code --&gt;'));
  assert.ok(html.includes('*.acme.com'));
  assert.ok(html.includes('s3:*'));
  assert.ok(html.includes('href="https://example.com/?a=*&amp;b=*"'));
  assert.ok(html.includes('SELECT * FROM `users`'));
  assert.ok(html.includes('127.0.0.1 | id'));
  assert.ok(html.includes('Command Injection'));
  assert.ok(html.includes('overflow-wrap:anywhere'));

  const plain = markdownToPlainText(md);
  assert.equal(plain.includes('internal draft comment'), false);
  assert.ok(plain.includes('*.acme.com'));
  assert.ok(plain.includes('SELECT * FROM `users`'));
});
