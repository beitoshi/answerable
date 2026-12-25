import assert from 'node:assert/strict';
import test from 'node:test';
import { hashText, maskNonProse, offsetToLineCol, computeLineStarts } from '../src/parser.ts';

test('maskNonProse hides frontmatter, code blocks, inline code, URLs, and blockquotes while preserving offsets', () => {
  const input = [
    '---',
    'title: delve',
    '---',
    'Normal line with `delve` and https://example.com/delve/test.',
    '```ts',
    'const delve = "robust";',
    '```',
    '> Quoted delve text from someone else.',
    'Final delve line.',
  ].join('\n');

  const doc = maskNonProse(input);
  assert.equal(doc.masked.length, input.length);
  assert.equal(doc.masked.includes('robust'), false);
  assert.equal(doc.masked.includes('Quoted'), false);
  assert.equal(doc.masked.includes('https://'), false);
  assert.equal(doc.masked.includes('Final delve line.'), true);

  const idx = doc.masked.indexOf('Final delve line.');
  const pos = offsetToLineCol(computeLineStarts(input), idx);
  assert.equal(pos.line, 9);
  assert.equal(pos.column, 1);
});

test('hashText normalizes whitespace consistently', () => {
  assert.equal(hashText('hello   world\n'), hashText('  hello world '));
});

test('maskNonProse masks HTML tags while preserving offsets and surrounding prose', () => {
  const input = [
    '<picture>',
    '  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.jpg">',
    '  <img alt="robust banner" src="assets/banner-light.jpg" width="100%">',
    '</picture>',
    'Visible prose line with <br> tag.',
  ].join('\n');

  const doc = maskNonProse(input);
  assert.equal(doc.masked.length, input.length);
  assert.equal(doc.masked.includes('100%'), false);
  assert.equal(doc.masked.includes('robust'), false);
  assert.equal(doc.masked.includes('<br>'), false);
  assert.equal(doc.masked.includes('Visible prose line with'), true);

  const idx = doc.masked.indexOf('Visible prose line');
  const pos = offsetToLineCol(computeLineStarts(input), idx);
  assert.equal(pos.line, 5);
  assert.equal(pos.column, 1);
});

test('maskNonProse handles CRLF frontmatter, indented code fences, and relative link destinations', () => {
  const input = [
    '---',
    'title: robust paradigm',
    '---',
    '1. Send this request:',
    '   ```http',
    '   POST /api/v1/utilize HTTP/1.1',
    '   {"beacon": "active"}',
    '   ```',
    'See [fuzzing guide](../docs/robust-harness.md) for details.',
  ].join('\r\n');

  const doc = maskNonProse(input);
  assert.equal(doc.masked.length, input.length);
  assert.equal(doc.masked.includes('robust paradigm'), false);
  assert.equal(doc.masked.includes('utilize'), false);
  assert.equal(doc.masked.includes('beacon'), false);
  assert.equal(doc.masked.includes('../docs/robust-harness.md'), false);
  assert.equal(doc.masked.includes('fuzzing guide'), true);
});

test('maskNonProse runs in linear time on adversarial ReDoS inputs (<200ms)', () => {
  const payloads = [
    '<a' + ' '.repeat(50_000),
    '<!-- '.repeat(10_000),
    '```js\n'.repeat(5_000),
  ];
  // Warm up JIT once so shared CI runners measure steady-state linear time.
  maskNonProse('warmup text');
  for (const payload of payloads) {
    const t0 = performance.now();
    const doc = maskNonProse(payload);
    const elapsed = performance.now() - t0;
    assert.equal(doc.masked.length, payload.length);
    assert.ok(elapsed < 200, `maskNonProse took ${elapsed.toFixed(1)}ms on adversarial input`);
  }
});
