import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { analyzeDraftOffline, type RuleBundle } from '../src/engine-core.ts';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { runClarityScan } from '../src/clarity-core.ts';
import type { Profile } from '../src/types.ts';
import { applyQuickToneFixes } from '../src/vale-core.ts';
import {
  DEFAULT_AI_TELLS_COMMITS_DIR,
  DEFAULT_AI_TELLS_DIR,
  DEFAULT_BLOAT_DIR,
  loadRulesFromDir,
  runTellScan,
} from '../src/vale-runner.ts';

interface ClarityCase {
  id: string;
  text: string;
  expectedRules: string[];
  criticalFacts?: string[];
}

interface GroundTruthCase {
  id: string;
  profile: Profile;
  hasHallucination: boolean;
  draft: string;
  groundTruth: string;
}

interface EvasionCase {
  id: string;
  profile: Profile;
  text: string;
  minClaims: number;
}

interface BenchmarkSuiteFixtures {
  clarityCases: ClarityCase[];
  groundTruthCases: GroundTruthCase[];
  evasionCases: EvasionCase[];
}

export interface BenchmarkScorecard {
  pillar1TellBloat: {
    humanDocs: number;
    slopDocs: number;
    falsePositives: number;
    falsePositiveRate: number;
    truePositives: number;
    recall: number;
    precision: number;
    f1: number;
    fpFiles: string[];
    missedSlopFiles: string[];
  };
  pillar2ClarityAndFacts: {
    cases: number;
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    factsChecked: number;
    factsRetained: number;
    factRetentionRate: number;
    misses: string[];
    falseAlarms: string[];
  };
  pillar3GroundTruth: {
    hallucinationCases: number;
    hallucinationsCaught: number;
    hallucinationCatchRate: number;
    cleanCases: number;
    falseAlarms: number;
    falseAlarmRate: number;
    missedIds: string[];
    falseAlarmIds: string[];
  };
  pillar4AdversarialEvasion: {
    cases: number;
    claimsFlaggedCases: number;
    evasionClaimCatchRate: number;
    cleanProseFalseTells: number;
    cleanProseFalseTellRate: number;
    missedIds: string[];
    falseTellIds: string[];
  };
  pillar5Latency: {
    corpusElapsedMs: number;
    scale: Record<
      '500w' | '2000w' | '10000w',
      { runs: number; medianMs: number; p95Ms: number }
    >;
  };
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const HUMAN_DIR = join(ROOT_DIR, 'test', 'corpus', 'human');
const SLOP_DIR = join(ROOT_DIR, 'test', 'corpus', 'ai-slop');
const SUITE_PATH = join(ROOT_DIR, 'test', 'corpus', 'benchmark-suite.json');

function loadBundle(): RuleBundle {
  return {
    aiTells: loadRulesFromDir(DEFAULT_AI_TELLS_DIR),
    aiTellsCommits: loadRulesFromDir(DEFAULT_AI_TELLS_COMMITS_DIR),
    bloat: loadRulesFromDir(DEFAULT_BLOAT_DIR),
  };
}

function safeDiv(num: number, den: number): number {
  return den === 0 ? 1 : num / den;
}

function f1Score(precision: number, recall: number): number {
  return precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
}

function percentile(values: number[], p: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

function generateSyntheticDoc(targetWords: number): string {
  const paragraph =
    'The worker reads the signed job payload from the queue and verifies the tenant identifier against the active workspace record. If the lookup succeeds, it writes the processed artifact to object storage and records the HTTP 200 status in the audit log. Operators can inspect failed jobs using the admin console.';
  const wordsPerPara = paragraph.split(/\s+/).length;
  const repeats = Math.max(1, Math.ceil(targetWords / wordsPerPara));
  const blocks: string[] = ['# Synthetic Load Test Document'];
  for (let i = 0; i < repeats; i += 1) {
    blocks.push(`## Section ${i + 1}\n\n${paragraph}`);
  }
  return blocks.join('\n\n');
}

function measureLatency(doc: string, bundle: RuleBundle, runs: number) {
  // Warm up JIT once before measuring.
  analyzeDraftOffline(doc, bundle, { profile: 'finding' });
  const samples: number[] = [];
  for (let i = 0; i < runs; i += 1) {
    const t0 = performance.now();
    analyzeDraftOffline(doc, bundle, { profile: 'finding' });
    samples.push(performance.now() - t0);
  }
  return {
    runs,
    medianMs: percentile(samples, 50),
    p95Ms: percentile(samples, 95),
  };
}

export function runBenchmarkSuite(): BenchmarkScorecard {
  const bundle = loadBundle();
  const fixtures = JSON.parse(readFileSync(SUITE_PATH, 'utf8')) as BenchmarkSuiteFixtures;

  // Pillar 1: Tell & Bloat Detection on Human vs AI-slop corpus
  const humanFiles = readdirSync(HUMAN_DIR)
    .filter((f) => f.endsWith('.md'))
    .sort();
  const slopFiles = readdirSync(SLOP_DIR)
    .filter((f) => f.endsWith('.md'))
    .sort();

  const corpusT0 = performance.now();
  const fpFiles: string[] = [];
  for (const file of humanFiles) {
    const content = readFileSync(join(HUMAN_DIR, file), 'utf8');
    const tells = runTellScan(content);
    const bloat = runBloatScan(content);
    const clarity = runClarityScan(content);
    if (tells.length > 0 || bloat.length > 0 || clarity.issues.length > 0) {
      fpFiles.push(file);
    }
  }

  const missedSlopFiles: string[] = [];
  let slopTp = 0;
  for (const file of slopFiles) {
    const content = readFileSync(join(SLOP_DIR, file), 'utf8');
    const profile: Profile = file.includes('pr-') || file.includes('commit-') ? 'pr' : 'finding';
    const tells = runTellScan(content, { profile });
    const bloat = runBloatScan(content);
    if (tells.length > 0 || bloat.length > 0) {
      slopTp += 1;
    } else {
      missedSlopFiles.push(file);
    }
  }
  const corpusElapsedMs = Number((performance.now() - corpusT0).toFixed(2));

  const p1Precision = safeDiv(slopTp, slopTp + fpFiles.length);
  const p1Recall = safeDiv(slopTp, slopFiles.length);

  // Pillar 2: Structural Clarity & Fact Retention
  let cTp = 0;
  let cFp = 0;
  let cFn = 0;
  let factsChecked = 0;
  let factsRetained = 0;
  const cMisses: string[] = [];
  const cFalseAlarms: string[] = [];

  for (const tc of fixtures.clarityCases) {
    const report = runClarityScan(tc.text);
    const hitRules = new Set(report.issues.map((i) => i.rule));
    if (tc.expectedRules.length > 0) {
      let matched = true;
      for (const expected of tc.expectedRules) {
        if (hitRules.has(expected)) {
          cTp += 1;
        } else {
          cFn += 1;
          matched = false;
        }
      }
      if (!matched) cMisses.push(tc.id);
    } else if (hitRules.size > 0) {
      cFp += 1;
      cFalseAlarms.push(`${tc.id} (${[...hitRules].join(', ')})`);
    }

    if (tc.criticalFacts && tc.criticalFacts.length > 0) {
      const tells = runTellScan(tc.text);
      const bloat = runBloatScan(tc.text);
      const fixed = applyQuickToneFixes(tc.text, tells, bloat).text;
      for (const fact of tc.criticalFacts) {
        factsChecked += 1;
        if (fixed.includes(fact)) factsRetained += 1;
      }
    }
  }

  const p2Precision = safeDiv(cTp, cTp + cFp);
  const p2Recall = safeDiv(cTp, cTp + cFn);

  // Pillar 3: Ground Truth Cross-Checker
  let gtHallucinations = 0;
  let gtCaught = 0;
  let gtClean = 0;
  let gtFalseAlarms = 0;
  const gtMissedIds: string[] = [];
  const gtFalseAlarmIds: string[] = [];

  for (const gc of fixtures.groundTruthCases) {
    const res = analyzeDraftOffline(gc.draft, bundle, {
      profile: gc.profile,
      groundTruth: gc.groundTruth,
      diff: gc.profile === 'pr' ? gc.groundTruth : undefined,
    });
    const flaggedMismatch = res.claims.some((c) => c.diffMismatch === true);

    if (gc.hasHallucination) {
      gtHallucinations += 1;
      if (flaggedMismatch) {
        gtCaught += 1;
      } else {
        gtMissedIds.push(gc.id);
      }
    } else {
      gtClean += 1;
      if (flaggedMismatch) {
        gtFalseAlarms += 1;
        gtFalseAlarmIds.push(gc.id);
      }
    }
  }

  // Pillar 4: Clean-Prose Adversarial Evasion
  let evClaimsCaught = 0;
  let evFalseTells = 0;
  const evMissedIds: string[] = [];
  const evFalseTellIds: string[] = [];

  for (const ec of fixtures.evasionCases) {
    const res = analyzeDraftOffline(ec.text, bundle, { profile: ec.profile });
    if (res.claims.length >= ec.minClaims) {
      evClaimsCaught += 1;
    } else {
      evMissedIds.push(ec.id);
    }
    if (res.tells.length > 0 || res.bloat.length > 0) {
      evFalseTells += 1;
      evFalseTellIds.push(ec.id);
    }
  }

  // Pillar 5: Latency & Scale
  const doc500 = generateSyntheticDoc(500);
  const doc2000 = generateSyntheticDoc(2000);
  const doc10000 = generateSyntheticDoc(10000);

  return {
    pillar1TellBloat: {
      humanDocs: humanFiles.length,
      slopDocs: slopFiles.length,
      falsePositives: fpFiles.length,
      falsePositiveRate: Number(safeDiv(fpFiles.length, humanFiles.length).toFixed(4)),
      truePositives: slopTp,
      recall: Number(p1Recall.toFixed(4)),
      precision: Number(p1Precision.toFixed(4)),
      f1: Number(f1Score(p1Precision, p1Recall).toFixed(4)),
      fpFiles,
      missedSlopFiles,
    },
    pillar2ClarityAndFacts: {
      cases: fixtures.clarityCases.length,
      tp: cTp,
      fp: cFp,
      fn: cFn,
      precision: Number(p2Precision.toFixed(4)),
      recall: Number(p2Recall.toFixed(4)),
      f1: Number(f1Score(p2Precision, p2Recall).toFixed(4)),
      factsChecked,
      factsRetained,
      factRetentionRate: Number(safeDiv(factsRetained, factsChecked).toFixed(4)),
      misses: cMisses,
      falseAlarms: cFalseAlarms,
    },
    pillar3GroundTruth: {
      hallucinationCases: gtHallucinations,
      hallucinationsCaught: gtCaught,
      hallucinationCatchRate: Number(safeDiv(gtCaught, gtHallucinations).toFixed(4)),
      cleanCases: gtClean,
      falseAlarms: gtFalseAlarms,
      falseAlarmRate: Number(safeDiv(gtFalseAlarms, gtClean).toFixed(4)),
      missedIds: gtMissedIds,
      falseAlarmIds: gtFalseAlarmIds,
    },
    pillar4AdversarialEvasion: {
      cases: fixtures.evasionCases.length,
      claimsFlaggedCases: evClaimsCaught,
      evasionClaimCatchRate: Number(safeDiv(evClaimsCaught, fixtures.evasionCases.length).toFixed(4)),
      cleanProseFalseTells: evFalseTells,
      cleanProseFalseTellRate: Number(safeDiv(evFalseTells, fixtures.evasionCases.length).toFixed(4)),
      missedIds: evMissedIds,
      falseTellIds: evFalseTellIds,
    },
    pillar5Latency: {
      corpusElapsedMs,
      scale: {
        '500w': measureLatency(doc500, bundle, 15),
        '2000w': measureLatency(doc2000, bundle, 10),
        '10000w': measureLatency(doc10000, bundle, 5),
      },
    },
  };
}

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function formatScorecard(card: BenchmarkScorecard): string {
  const lines = [
    'Answerable 5-Pillar Benchmark Scorecard',
    '=======================================',
    '',
    'Pillar 1: Tell & Bloat Detection (Corpus)',
    `  Human FP rate : ${pct(card.pillar1TellBloat.falsePositiveRate)} (${card.pillar1TellBloat.falsePositives}/${card.pillar1TellBloat.humanDocs}) [target: 0.0%]`,
    `  AI-slop recall: ${pct(card.pillar1TellBloat.recall)} (${card.pillar1TellBloat.truePositives}/${card.pillar1TellBloat.slopDocs}) [target: >=90.0%]`,
    `  Precision / F1: ${pct(card.pillar1TellBloat.precision)} / ${pct(card.pillar1TellBloat.f1)}`,
    '',
    'Pillar 2: Structural Clarity & Fact Retention',
    `  Precision / F1: ${pct(card.pillar2ClarityAndFacts.precision)} / ${pct(card.pillar2ClarityAndFacts.f1)} (TP=${card.pillar2ClarityAndFacts.tp}, FP=${card.pillar2ClarityAndFacts.fp}, FN=${card.pillar2ClarityAndFacts.fn}) [target F1: >=85.0%]`,
    `  Fact retention: ${pct(card.pillar2ClarityAndFacts.factRetentionRate)} (${card.pillar2ClarityAndFacts.factsRetained}/${card.pillar2ClarityAndFacts.factsChecked}) [target: 100.0%]`,
    '',
    'Pillar 3: Ground Truth Cross-Checker',
    `  Catch rate    : ${pct(card.pillar3GroundTruth.hallucinationCatchRate)} (${card.pillar3GroundTruth.hallucinationsCaught}/${card.pillar3GroundTruth.hallucinationCases}) [target: >=90.0%]`,
    `  False alarm   : ${pct(card.pillar3GroundTruth.falseAlarmRate)} (${card.pillar3GroundTruth.falseAlarms}/${card.pillar3GroundTruth.cleanCases}) [target: <=5.0%]`,
    '',
    'Pillar 4: Clean-Prose Adversarial Evasion',
    `  Claim catch   : ${pct(card.pillar4AdversarialEvasion.evasionClaimCatchRate)} (${card.pillar4AdversarialEvasion.claimsFlaggedCases}/${card.pillar4AdversarialEvasion.cases}) [target: >=85.0%]`,
    `  False tells   : ${pct(card.pillar4AdversarialEvasion.cleanProseFalseTellRate)} (${card.pillar4AdversarialEvasion.cleanProseFalseTells}/${card.pillar4AdversarialEvasion.cases}) [target: 0.0%]`,
    '',
    'Pillar 5: Latency & Scale',
    `  Corpus scan   : ${card.pillar5Latency.corpusElapsedMs} ms`,
    `  500w          : median ${card.pillar5Latency.scale['500w'].medianMs} ms | p95 ${card.pillar5Latency.scale['500w'].p95Ms} ms`,
    `  2000w         : median ${card.pillar5Latency.scale['2000w'].medianMs} ms | p95 ${card.pillar5Latency.scale['2000w'].p95Ms} ms [target: <150 ms]`,
    `  10000w        : median ${card.pillar5Latency.scale['10000w'].medianMs} ms | p95 ${card.pillar5Latency.scale['10000w'].p95Ms} ms [target: <500 ms]`,
  ];

  const details: string[] = [];
  if (card.pillar1TellBloat.fpFiles.length > 0) {
    details.push(`  P1 false positives: ${card.pillar1TellBloat.fpFiles.join(', ')}`);
  }
  if (card.pillar1TellBloat.missedSlopFiles.length > 0) {
    details.push(`  P1 missed slop: ${card.pillar1TellBloat.missedSlopFiles.join(', ')}`);
  }
  if (card.pillar2ClarityAndFacts.misses.length > 0) {
    details.push(`  P2 misses: ${card.pillar2ClarityAndFacts.misses.join(', ')}`);
  }
  if (card.pillar2ClarityAndFacts.falseAlarms.length > 0) {
    details.push(`  P2 false alarms: ${card.pillar2ClarityAndFacts.falseAlarms.join(', ')}`);
  }
  if (card.pillar3GroundTruth.missedIds.length > 0) {
    details.push(`  P3 missed hallucinations: ${card.pillar3GroundTruth.missedIds.join(', ')}`);
  }
  if (card.pillar3GroundTruth.falseAlarmIds.length > 0) {
    details.push(`  P3 false alarms: ${card.pillar3GroundTruth.falseAlarmIds.join(', ')}`);
  }
  if (card.pillar4AdversarialEvasion.missedIds.length > 0) {
    details.push(`  P4 missed evasion cases: ${card.pillar4AdversarialEvasion.missedIds.join(', ')}`);
  }
  if (card.pillar4AdversarialEvasion.falseTellIds.length > 0) {
    details.push(`  P4 false tells: ${card.pillar4AdversarialEvasion.falseTellIds.join(', ')}`);
  }

  if (details.length > 0) {
    lines.push('', 'Details', ...details);
  }

  return lines.join('\n');
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const scorecard = runBenchmarkSuite();
  if (process.argv.includes('--json')) {
    console.log(JSON.stringify(scorecard, null, 2));
  } else {
    console.log(formatScorecard(scorecard));
  }
}
