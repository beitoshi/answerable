import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runBenchmarkSuite } from '../scripts/benchmark.ts';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { runClarityScan } from '../src/clarity-core.ts';
import { applyQuickToneFixes, runTellScan } from '../src/vale-runner.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const HUMAN_DIR = join(THIS_DIR, 'corpus', 'human');
const SLOP_DIR = join(THIS_DIR, 'corpus', 'ai-slop');

test('benchmark: 0% false positives across human hard-negative corpus (<500ms)', () => {
  const files = readdirSync(HUMAN_DIR).filter((f) => f.endsWith('.md'));
  assert.ok(files.length >= 12);

  const loaded = files.map((file) => ({
    file,
    content: readFileSync(join(HUMAN_DIR, file), 'utf8'),
  }));
  // Warm up rule cache and JIT once before timing.
  runTellScan('warmup');
  runBloatScan('warmup');
  runClarityScan('warmup');

  const t0 = performance.now();
  let falsePositives = 0;

  for (const { file, content } of loaded) {
    const tells = runTellScan(content);
    const bloat = runBloatScan(content);
    const clarity = runClarityScan(content);
    if (tells.length > 0 || bloat.length > 0 || clarity.issues.length > 0) {
      falsePositives += 1;
      console.error(`False positive in ${file}:`, { tells, bloat, clarity: clarity.issues });
    }
  }

  const elapsedMs = performance.now() - t0;
  assert.equal(falsePositives, 0, `Expected 0 false positives on human corpus, got ${falsePositives}`);
  assert.ok(elapsedMs < 500, `Corpus scan took ${elapsedMs}ms (target <500ms)`);
});

test('benchmark: 100% recall across AI-slop corpus', () => {
  const files = readdirSync(SLOP_DIR).filter((f) => f.endsWith('.md'));
  assert.ok(files.length >= 8);

  for (const file of files) {
    const content = readFileSync(join(SLOP_DIR, file), 'utf8');
    const tells = runTellScan(content);
    const bloat = runBloatScan(content);
    assert.ok(
      tells.length > 0 || bloat.length > 0,
      `Expected tells or bloat to be flagged in AI-slop sample: ${file}`,
    );
  }
});

test('inline ignore directives suppress rules cleanly', () => {
  const text = [
    '<!-- answerable-ignore: OverusedVocabulary -->',
    'We need a robust parser here.',
    'This robust line is NOT ignored.',
    '<!-- answerable-disable -->',
    'Certainly! Let us delve into this tapestry.',
    '<!-- answerable-enable -->',
    'Final delve line is flagged.',
  ].join('\n');

  const tells = runTellScan(text);
  assert.equal(tells.filter((t) => t.line === 2).length, 0);
  assert.equal(tells.filter((t) => t.line === 3).length, 1);
  assert.equal(tells.filter((t) => t.line === 5).length, 0);
  assert.equal(tells.filter((t) => t.line === 7).length, 1);
});

test('config acceptVocab and disabledRules customize scanning', () => {
  const text = 'Furthermore, we need a robust check for this service.';
  const unfiltered = runTellScan(text);
  assert.ok(unfiltered.some((t) => t.rule === 'ai-tells.FormalTransitions'));
  assert.ok(unfiltered.some((t) => t.match.toLowerCase() === 'robust'));

  const filtered = runTellScan(text, {
    config: {
      disabledRules: ['ai-tells.FormalTransitions'],
      acceptVocab: ['robust'],
    },
  });
  assert.equal(filtered.length, 0);
});

test('substitution, occurrence, repetition, and commit-fluff rules work natively', () => {
  const text = 'We utilize the the API to streamline code — and — ship fast.';
  const tells = runTellScan(text, { profile: 'commit' });
  assert.ok(tells.some((t) => t.rule === 'ai-tells.OverusedVocabulary' && t.suggestion === 'use'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.WordRepetition' && t.suggestion === 'the'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.EmDashOveruse'));

  const commitFluff = runTellScan('comprehensive refactor to enhance overall quality', {
    profile: 'commit',
  });
  assert.ok(commitFluff.some((t) => t.rule === 'ai-tells.CommitFluff'));

  const fixed = applyQuickToneFixes('We utilize this robust helper.', runTellScan('We utilize this robust helper.'), []);
  assert.equal(fixed.text, 'We use this reliable helper.');
});

test('benchmark suite meets 5-pillar SLAs', () => {
  const card = runBenchmarkSuite();

  assert.equal(card.pillar1TellBloat.falsePositiveRate, 0, `P1 FP files: ${card.pillar1TellBloat.fpFiles.join(', ')}`);
  assert.ok(card.pillar1TellBloat.recall >= 0.9, `P1 recall: ${card.pillar1TellBloat.recall}`);

  assert.ok(card.pillar2ClarityAndFacts.f1 >= 0.85, `P2 F1: ${card.pillar2ClarityAndFacts.f1}`);
  assert.equal(card.pillar2ClarityAndFacts.factRetentionRate, 1, 'P2 fact retention must be 100%');

  assert.ok(card.pillar3GroundTruth.hallucinationCatchRate >= 0.9, `P3 catch: ${card.pillar3GroundTruth.hallucinationCatchRate}`);
  assert.ok(card.pillar3GroundTruth.falseAlarmRate <= 0.05, `P3 FA: ${card.pillar3GroundTruth.falseAlarmRate}`);

  assert.ok(card.pillar4AdversarialEvasion.evasionClaimCatchRate >= 0.85, `P4 catch: ${card.pillar4AdversarialEvasion.evasionClaimCatchRate}`);
  assert.equal(card.pillar4AdversarialEvasion.cleanProseFalseTellRate, 0, `P4 false tells: ${card.pillar4AdversarialEvasion.falseTellIds.join(', ')}`);

  assert.ok(card.pillar5Latency.scale['2000w'].p95Ms < 150, `2000w p95: ${card.pillar5Latency.scale['2000w'].p95Ms}ms`);
  assert.ok(card.pillar5Latency.scale['10000w'].p95Ms < 500, `10000w p95: ${card.pillar5Latency.scale['10000w'].p95Ms}ms`);
});
