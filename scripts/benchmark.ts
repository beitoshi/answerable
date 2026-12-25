import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { analyzeDraftOffline, type RuleBundle } from '../src/engine-core.ts';
import { runBloatScan } from '../src/bloat-scanner.ts';
import { runClarityScan } from '../src/clarity-core.ts';
import type { EngagementScope, Profile } from '../src/types.ts';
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

interface PentestCorpusBurpItem {
  url: string;
  host: string;
  port: string;
  status: string;
  requestRaw: string;
  responseRaw: string;
}

interface PentestCorpusCase {
  id: string;
  domain: string;
  kind:
    | 'clean_human'
    | 'ai_slop'
    | 'ground_truth_mismatch'
    | 'ground_truth_clean'
    | 'metadata_mismatch'
    | 'scope_violation'
    | 'scope_clean';
  draft?: string;
  draftParts?: string[];
  groundTruth?: string;
  groundTruthBurpItem?: PentestCorpusBurpItem;
  scope?: EngagementScope;
  minClaims?: number;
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
  pillar6PentestCorpus: {
    totalCases: number;
    domainsCovered: number;
    cleanHumanCases: number;
    cleanHumanFalsePositives: number;
    cleanHumanFpRate: number;
    slopCases: number;
    slopCaught: number;
    slopRecall: number;
    mismatchCases: number;
    mismatchCaught: number;
    mismatchCatchRate: number;
    groundTruthCleanCases: number;
    groundTruthFalseAlarms: number;
    groundTruthFalseAlarmRate: number;
    scopeViolationCases: number;
    scopeViolationsCaught: number;
    scopeCatchRate: number;
    scopeCleanCases: number;
    scopeFalsePositives: number;
    scopeFalsePositiveRate: number;
    elapsedMs: number;
    failures: string[];
  };
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const HUMAN_DIR = join(ROOT_DIR, 'test', 'corpus', 'human');
const SLOP_DIR = join(ROOT_DIR, 'test', 'corpus', 'ai-slop');
const SUITE_PATH = join(ROOT_DIR, 'test', 'corpus', 'benchmark-suite.json');
const PENTEST_CORPUS_PATH = join(ROOT_DIR, 'test', 'corpus', 'pentest-corpus.json');

function buildCaseDraft(c: PentestCorpusCase): string {
  return Array.isArray(c.draftParts) ? c.draftParts.join('') : (c.draft ?? '');
}

function buildCaseGroundTruth(c: PentestCorpusCase): string | undefined {
  if (c.groundTruthBurpItem) {
    const item = c.groundTruthBurpItem;
    const reqB64 = Buffer.from(item.requestRaw, 'utf8').toString('base64');
    const resB64 = Buffer.from(item.responseRaw, 'utf8').toString('base64');
    return [
      '<?xml version="1.0"?>',
      '<items>',
      '  <item>',
      `    <url><![CDATA[${item.url}]]></url>`,
      `    <host>${item.host}</host>`,
      `    <port>${item.port}</port>`,
      `    <status>${item.status}</status>`,
      `    <request base64="true"><![CDATA[${reqB64}]]></request>`,
      `    <response base64="true"><![CDATA[${resB64}]]></response>`,
      '  </item>',
      '</items>',
    ].join('\n');
  }
  return c.groundTruth;
}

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

  // Pillar 6: 100-Case Multi-Domain Pentest Corpus
  const pentestCorpus = JSON.parse(readFileSync(PENTEST_CORPUS_PATH, 'utf8')) as PentestCorpusCase[];
  const domains = new Set<string>();
  const p6Failures: string[] = [];
  let p6CleanHuman = 0;
  let p6CleanHumanFp = 0;
  let p6Slop = 0;
  let p6SlopCaught = 0;
  let p6Mismatch = 0;
  let p6MismatchCaught = 0;
  let p6GtClean = 0;
  let p6GtFa = 0;
  let p6ScopeViol = 0;
  let p6ScopeCaught = 0;
  let p6ScopeClean = 0;
  let p6ScopeFp = 0;

  const p6T0 = performance.now();
  for (const pc of pentestCorpus) {
    domains.add(pc.domain);
    const draft = buildCaseDraft(pc);
    const groundTruth = buildCaseGroundTruth(pc);
    const res = analyzeDraftOffline(draft, bundle, {
      profile: 'finding',
      mode: 'strict',
      groundTruth,
      scope: pc.scope,
    });

    if (pc.kind === 'clean_human') {
      p6CleanHuman += 1;
      const styleIssues = res.tells.length + res.bloat.length + (res.clarity?.issues.length ?? 0);
      const minClaims = pc.minClaims ?? 0;
      if (styleIssues > 0 || res.claims.length < minClaims) {
        p6CleanHumanFp += 1;
        const reasons: string[] = [];
        if (res.tells.length > 0) reasons.push(`tells=[${res.tells.map((t) => `${t.rule}:${t.match}`).join(', ')}]`);
        if (res.bloat.length > 0) reasons.push(`bloat=[${res.bloat.map((b) => b.rule).join(', ')}]`);
        if ((res.clarity?.issues.length ?? 0) > 0) {
          reasons.push(`clarity=[${res.clarity!.issues.map((i) => `${i.rule}:${i.match}`).join(', ')}]`);
        }
        if (res.claims.length < minClaims) reasons.push(`claims=${res.claims.length}<${minClaims}`);
        p6Failures.push(`${pc.id} (clean_human): ${reasons.join(' ')}`);
      }
    } else if (pc.kind === 'ai_slop') {
      p6Slop += 1;
      if (res.tells.length > 0 || res.bloat.length > 0) {
        p6SlopCaught += 1;
      } else {
        p6Failures.push(`${pc.id} (ai_slop missed)`);
      }
    } else if (pc.kind === 'ground_truth_mismatch' || pc.kind === 'metadata_mismatch') {
      p6Mismatch += 1;
      if (res.claims.some((c) => c.groundTruthMismatch || c.diffMismatch)) {
        p6MismatchCaught += 1;
      } else {
        p6Failures.push(`${pc.id} (${pc.kind} missed)`);
      }
    } else if (pc.kind === 'ground_truth_clean') {
      p6GtClean += 1;
      if (res.claims.some((c) => c.groundTruthMismatch || c.diffMismatch)) {
        p6GtFa += 1;
        const details = res.claims
          .filter((c) => c.groundTruthMismatch || c.diffMismatch)
          .map((c) => c.missingEntities?.join(',') || c.question)
          .join('; ');
        p6Failures.push(`${pc.id} (ground_truth_clean FA): ${details}`);
      }
    } else if (pc.kind === 'scope_violation') {
      p6ScopeViol += 1;
      if ((res.scopeFindings?.length ?? 0) > 0) {
        p6ScopeCaught += 1;
      } else {
        p6Failures.push(`${pc.id} (scope_violation missed)`);
      }
    } else if (pc.kind === 'scope_clean') {
      p6ScopeClean += 1;
      if ((res.scopeFindings?.length ?? 0) > 0) {
        p6ScopeFp += 1;
        p6Failures.push(`${pc.id} (scope_clean FP): ${res.scopeFindings!.map((f) => `${f.category}:${f.redactedPreview}`).join(', ')}`);
      }
    }
  }
  const p6ElapsedMs = Number((performance.now() - p6T0).toFixed(2));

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
    pillar6PentestCorpus: {
      totalCases: pentestCorpus.length,
      domainsCovered: domains.size,
      cleanHumanCases: p6CleanHuman,
      cleanHumanFalsePositives: p6CleanHumanFp,
      cleanHumanFpRate: Number(safeDiv(p6CleanHumanFp, p6CleanHuman).toFixed(4)),
      slopCases: p6Slop,
      slopCaught: p6SlopCaught,
      slopRecall: Number(safeDiv(p6SlopCaught, p6Slop).toFixed(4)),
      mismatchCases: p6Mismatch,
      mismatchCaught: p6MismatchCaught,
      mismatchCatchRate: Number(safeDiv(p6MismatchCaught, p6Mismatch).toFixed(4)),
      groundTruthCleanCases: p6GtClean,
      groundTruthFalseAlarms: p6GtFa,
      groundTruthFalseAlarmRate: Number(safeDiv(p6GtFa, p6GtClean).toFixed(4)),
      scopeViolationCases: p6ScopeViol,
      scopeViolationsCaught: p6ScopeCaught,
      scopeCatchRate: Number(safeDiv(p6ScopeCaught, p6ScopeViol).toFixed(4)),
      scopeCleanCases: p6ScopeClean,
      scopeFalsePositives: p6ScopeFp,
      scopeFalsePositiveRate: Number(safeDiv(p6ScopeFp, p6ScopeClean).toFixed(4)),
      elapsedMs: p6ElapsedMs,
      failures: p6Failures,
    },
  };
}

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function formatScorecard(card: BenchmarkScorecard): string {
  const lines = [
    'Answerable 6-Pillar Benchmark Scorecard',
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
    '',
    `Pillar 6: Pentest Domain Corpus (${card.pillar6PentestCorpus.totalCases} cases, ${card.pillar6PentestCorpus.domainsCovered} domains, ${card.pillar6PentestCorpus.elapsedMs} ms)`,
    `  Human FP rate : ${pct(card.pillar6PentestCorpus.cleanHumanFpRate)} (${card.pillar6PentestCorpus.cleanHumanFalsePositives}/${card.pillar6PentestCorpus.cleanHumanCases}) [target: 0.0%]`,
    `  AI-slop recall: ${pct(card.pillar6PentestCorpus.slopRecall)} (${card.pillar6PentestCorpus.slopCaught}/${card.pillar6PentestCorpus.slopCases}) [target: >=95.0%]`,
    `  Mismatch catch: ${pct(card.pillar6PentestCorpus.mismatchCatchRate)} (${card.pillar6PentestCorpus.mismatchCaught}/${card.pillar6PentestCorpus.mismatchCases}) [target: >=95.0%]`,
    `  GT false alarm: ${pct(card.pillar6PentestCorpus.groundTruthFalseAlarmRate)} (${card.pillar6PentestCorpus.groundTruthFalseAlarms}/${card.pillar6PentestCorpus.groundTruthCleanCases}) [target: <=2.0%]`,
    `  Scope/Sec gate: ${pct(card.pillar6PentestCorpus.scopeCatchRate)} (${card.pillar6PentestCorpus.scopeViolationsCaught}/${card.pillar6PentestCorpus.scopeViolationCases}) catch | ${pct(card.pillar6PentestCorpus.scopeFalsePositiveRate)} (${card.pillar6PentestCorpus.scopeFalsePositives}/${card.pillar6PentestCorpus.scopeCleanCases}) FP`,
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
  if (card.pillar6PentestCorpus.failures.length > 0) {
    details.push(...card.pillar6PentestCorpus.failures.map((f) => `  P6 failure: ${f}`));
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
