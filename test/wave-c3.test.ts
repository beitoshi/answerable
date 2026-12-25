import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runBenchmarkSuite } from '../scripts/benchmark.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const CORPUS_PATH = join(THIS_DIR, 'corpus', 'pentest-corpus.json');

test('pentest-corpus.json has >= 100 unique cases across 10 domains and zero literal secret tokens', () => {
  const raw = readFileSync(CORPUS_PATH, 'utf8');
  const entries = JSON.parse(raw) as Array<{ id: string; domain: string; kind: string }>;

  assert.ok(entries.length >= 100, `Expected >= 100 cases, got ${entries.length}`);

  const ids = new Set(entries.map((e) => e.id));
  assert.equal(ids.size, entries.length, 'Corpus case IDs must be unique');

  const domains = new Set(entries.map((e) => e.domain));
  assert.ok(domains.size >= 10, `Expected >= 10 domains, got ${domains.size}`);

  // Ensure GitHub Secret Scanning never flags synthetic test tokens in the corpus JSON.
  const secretPatterns = [
    /AKIA[0-9A-Z]{16}/,
    /ASIA[0-9A-Z]{16}/,
    /eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\./,
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    /postgres:\/\/[^:\s"]+:\S+@/,
  ];
  for (const re of secretPatterns) {
    assert.equal(re.test(raw), false, `Corpus JSON must not contain literal secret matching ${re}`);
  }
});

test('benchmark Pillar 6 (100-case pentest corpus) meets strict quality and latency SLAs', () => {
  const card = runBenchmarkSuite();
  const p6 = card.pillar6PentestCorpus;

  assert.ok(p6.totalCases >= 100, `totalCases: ${p6.totalCases}`);
  assert.ok(p6.domainsCovered >= 10, `domainsCovered: ${p6.domainsCovered}`);
  assert.equal(p6.cleanHumanFpRate, 0, `P6 clean_human failures: ${p6.failures.join('; ')}`);
  assert.ok(p6.slopRecall >= 0.95, `P6 slopRecall: ${p6.slopRecall}`);
  assert.ok(p6.mismatchCatchRate >= 0.95, `P6 mismatchCatchRate: ${p6.mismatchCatchRate}`);
  assert.ok(p6.groundTruthFalseAlarmRate <= 0.02, `P6 groundTruthFalseAlarmRate: ${p6.groundTruthFalseAlarmRate}`);
  assert.equal(p6.scopeCatchRate, 1, `P6 scopeCatchRate: ${p6.scopeCatchRate}`);
  assert.equal(p6.scopeFalsePositiveRate, 0, `P6 scopeFalsePositiveRate: ${p6.scopeFalsePositiveRate}`);
  assert.ok(p6.elapsedMs < 1000, `P6 elapsedMs: ${p6.elapsedMs}ms (target <1000ms)`);
});
