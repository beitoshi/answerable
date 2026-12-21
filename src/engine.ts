import { runBloatScan } from './bloat-scanner.ts';
import { extractAndTriageClaimsDetailed } from './claims.ts';
import { clarityKeyForIssue, runClarityScan } from './clarity-core.ts';
import { loadConfig, type AnswerableConfig } from './config.ts';
import { countWords, hashText } from './parser.ts';
import { computeSuggestionPatch } from './patcher.ts';
import type {
  AnalysisResult,
  ClaimResolution,
  DefenseReceipt,
  LlmConfig,
  Mode,
  Profile,
  ShipGateReport,
} from './types.ts';
import { checkGroundedSpecifics, validateAnswer } from './validator.ts';

import { stageAKeyForBloat, stageAKeyForTell } from './vale-core.ts';
import { runTellScan } from './vale-runner.ts';

export { stageAKeyForBloat, stageAKeyForTell };

export interface AnalyzeOptions {
  profile?: Profile;
  mode?: Mode;
  diff?: string;
  groundTruth?: string;
  llmConfig?: LlmConfig;
  existingReceipt?: DefenseReceipt | null;
  config?: AnswerableConfig;
  dismissedStageA?: string[];
}

export async function analyzeDraft(text: string, options: AnalyzeOptions = {}): Promise<AnalysisResult> {
  const config = options.config ?? loadConfig();
  const profile: Profile = options.profile ?? config.profile ?? 'doc';
  const mode: Mode = options.mode ?? config.mode ?? 'default';
  const dismissed = new Set(options.dismissedStageA ?? []);
  const tells = runTellScan(text, { profile, config }).filter(
    (t) => !dismissed.has(stageAKeyForTell(t)),
  );
  const bloat = runBloatScan(text).filter(
    (b) => !dismissed.has(stageAKeyForBloat(b)),
  );
  const { claims: rawClaims, llmWarning } = await extractAndTriageClaimsDetailed(text, {
    profile,
    mode,
    diff: options.diff,
    groundTruth: options.groundTruth,
    llmConfig: options.llmConfig,
  });

  const claims = rawClaims.map((c) => {
    const quickRewrites: Array<{ label: string; text: string }> = [];
    for (const sug of c.suggestions) {
      const patch = computeSuggestionPatch(c.text, sug);
      if (
        patch.action === 'replace' &&
        patch.updatedText !== c.text &&
        !sug.toLowerCase().startsWith('replace with') &&
        !sug.toLowerCase().startsWith('update to ')
      ) {
        quickRewrites.push({ label: sug, text: patch.updatedText });
      }
    }

    const cached = options.existingReceipt?.claims?.[c.id];
    const withRewrites = { ...c, quickRewrites };
    if (!cached) return withRewrites;
    return {
      ...withRewrites,
      cachedResolution: {
        claimId: c.id,
        claimText: c.text,
        resolution: cached.resolution,
        answer: '(cached from previous run)',
      },
    };
  });

  const wordCount = countWords(text);
  const bloatWordCount = bloat.reduce((sum, b) => sum + countWords(b.sentence), 0);
  const bloatPercent = wordCount > 0 ? Math.min(100, Math.round((bloatWordCount / wordCount) * 100)) : 0;
  const groundedSpecifics = checkGroundedSpecifics(text, profile);
  const rawClarity = runClarityScan(text);
  const clarity = {
    metrics: rawClarity.metrics,
    issues: rawClarity.issues.filter((i) => !dismissed.has(clarityKeyForIssue(i))),
  };

  return {
    profile,
    mode,
    draftHash: hashText(text),
    wordCount,
    bloatWordCount,
    bloatPercent,
    tells,
    bloat,
    claims,
    groundedSpecifics,
    clarity,
    groundTruthUsed: Boolean((options.groundTruth || options.diff || '').trim()),
    ...(llmWarning ? { llmWarning } : {}),
  };
}

export function evaluateShipGate(
  text: string,
  analysis: AnalysisResult,
  resolutions: ClaimResolution[],
  initialTellsCount: number = analysis.tells.length,
  initialBloatCount: number = analysis.bloat.length,
  config: AnswerableConfig = loadConfig(),
  dismissedStageA: string[] = [],
): ShipGateReport {
  const dismissed = new Set(dismissedStageA);
  const currentTells = runTellScan(text, { profile: analysis.profile, config }).filter(
    (t) => !dismissed.has(stageAKeyForTell(t)),
  );
  const currentBloat = runBloatScan(text).filter(
    (b) => !dismissed.has(stageAKeyForBloat(b)),
  );

  const counts = {
    woven: 0,
    recorded: 0,
    softened: 0,
    waived: 0,
    unsupported: 0,
  };

  const resolutionById = new Map<string, ClaimResolution>();
  for (const r of resolutions) {
    resolutionById.set(r.claimId, r);
  }

  const claimStatuses: Record<string, { valid: boolean; reason?: string }> = {};
  let unverifiedWaivers = 0;

  for (const claim of analysis.claims) {
    const res = resolutionById.get(claim.id) ?? claim.cachedResolution;
    if (!res) {
      counts.unsupported += 1;
      claimStatuses[claim.id] = {
        valid: false,
        reason: 'Pick Edit sentence, Keep as-is, or Cut sentence.',
      };
      continue;
    }
    if (res.resolution === 'woven' && res.updatedText && res.updatedText.trim() === claim.text.trim()) {
      counts.unsupported += 1;
      claimStatuses[claim.id] = {
        valid: false,
        reason: 'Edit the sentence above or switch to Keep as-is.',
      };
      continue;
    }
    if (!res.answer.startsWith('(cached')) {
      const check = validateAnswer(res.updatedText || res.answer, res.resolution);
      if (!check.valid) {
        counts.unsupported += 1;
        claimStatuses[claim.id] = { valid: false, reason: check.reason };
        continue;
      }
      if (res.resolution === 'waived' && !(res.answer || '').trim()) {
        unverifiedWaivers += 1;
      }
    }
    claimStatuses[claim.id] = { valid: true };
    counts[res.resolution] += 1;
  }

  const groundedSpecifics = checkGroundedSpecifics(text, analysis.profile, resolutions);
  const passed =
    currentTells.length === 0 &&
    currentBloat.length === 0 &&
    counts.unsupported === 0 &&
    groundedSpecifics.passed;
  const gateStatus: ShipGateReport['gateStatus'] = !passed
    ? 'fail'
    : unverifiedWaivers > 0
      ? 'pass_waived'
      : 'pass_defended';

  const rawClarity = runClarityScan(text);
  const clarityRemaining = rawClarity.issues.filter(
    (i) => !dismissed.has(clarityKeyForIssue(i)),
  ).length;

  return {
    passed,
    profile: analysis.profile,
    tellsRemaining: currentTells.length,
    tellsFixed: Math.max(0, initialTellsCount - currentTells.length),
    bloatRemaining: currentBloat.length,
    bloatFixed: Math.max(0, initialBloatCount - currentBloat.length),
    claimsTriaged: analysis.claims.length,
    counts,
    groundedSpecifics,
    claimStatuses,
    unverifiedWaivers,
    gateStatus,
    clarityRemaining,
    clarityMetrics: rawClarity.metrics,
    receiptHash: passed ? hashText(text) : undefined,
  };
}

export function formatGateReport(report: ShipGateReport): string {
  const verdict =
    report.gateStatus === 'pass_defended'
      ? 'PASS (Defended)'
      : report.gateStatus === 'pass_waived'
        ? `PASS (${report.unverifiedWaivers} unverified waiver${report.unverifiedWaivers === 1 ? '' : 's'})`
        : report.passed
          ? 'PASS'
          : 'FAIL';
  const lines = [
    `Answerable Ship Gate: ${verdict} (profile: ${report.profile})`,
    `- Tells remaining: ${report.tellsRemaining} (${report.tellsFixed} fixed)`,
    `- Bloat remaining: ${report.bloatRemaining} (${report.bloatFixed} cut)`,
    `- Claims triaged: ${report.claimsTriaged} (${report.counts.woven} woven, ${report.counts.recorded} recorded, ${report.counts.softened} softened, ${report.counts.waived} waived, ${report.counts.unsupported} unsupported)`,
    `- Grounded specifics: ${report.groundedSpecifics.passed ? 'PASS' : 'FAIL'} (${report.groundedSpecifics.detail})`,
  ];
  if (report.receiptHash) {
    lines.push(`- Receipt: sha256:${report.receiptHash.slice(0, 12)}...`);
  }
  return lines.join('\n');
}
