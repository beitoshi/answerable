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
