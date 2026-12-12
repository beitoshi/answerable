import { runBloatScan } from './bloat-scanner.ts';
import { extractAndTriageClaims } from './claims.ts';
import { countWords, hashText } from './parser.ts';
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

import { runTellScan } from './vale-runner.ts';

export interface AnalyzeOptions {
  profile?: Profile;
  mode?: Mode;
  diff?: string;
  llmConfig?: LlmConfig;
  existingReceipt?: DefenseReceipt | null;
}

export async function analyzeDraft(text: string, options: AnalyzeOptions = {}): Promise<AnalysisResult> {
  const profile: Profile = options.profile ?? 'doc';
  const mode: Mode = options.mode ?? 'default';
  const tells = runTellScan(text);
  const bloat = runBloatScan(text);
  const rawClaims = await extractAndTriageClaims(text, {
    profile,
    mode,
    diff: options.diff,
    llmConfig: options.llmConfig,
  });

  const claims = rawClaims.map((c) => {
    const cached = options.existingReceipt?.claims?.[c.id];
    if (!cached) return c;
    return {
      ...c,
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
  };
}

export function evaluateShipGate(
  text: string,
  analysis: AnalysisResult,
  resolutions: ClaimResolution[],
  initialTellsCount: number = analysis.tells.length,
  initialBloatCount: number = analysis.bloat.length,
): ShipGateReport {
  const currentTells = runTellScan(text);
  const currentBloat = runBloatScan(text);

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

  for (const claim of analysis.claims) {
    const res = resolutionById.get(claim.id) ?? claim.cachedResolution;
    if (!res) {
      counts.unsupported += 1;
      continue;
    }
    if (!res.answer.startsWith('(cached')) {
      const check = validateAnswer(res.answer, res.resolution);
      if (!check.valid) {
        counts.unsupported += 1;
        continue;
      }
    }
    counts[res.resolution] += 1;
  }

  const groundedSpecifics = checkGroundedSpecifics(text, analysis.profile, resolutions);
  const passed =
    currentTells.length === 0 &&
    currentBloat.length === 0 &&
    counts.unsupported === 0 &&
    groundedSpecifics.passed;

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
    receiptHash: passed ? hashText(text) : undefined,
  };
}

export function formatGateReport(report: ShipGateReport): string {
  const verdict = report.passed ? 'PASS' : 'FAIL';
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
