import { runBloatScan } from './bloat-scanner.ts';
import { extractAndTriageClaimsDetailed } from './claims.ts';
import { clarityKeyForIssue, runClarityScan } from './clarity-core.ts';
import { loadConfig, type AnswerableConfig } from './config.ts';
import { evaluateShipGateCore, redactSecretsInText, scanScopeAndSecrets } from './engine-core.ts';
import { parseEvidenceArtifacts } from './evidence-core.ts';
import { countWords, hashText } from './parser.ts';
import { evaluateFirmPolicy } from './policy-core.ts';
import { computeSuggestionPatch } from './patcher.ts';
import type {
  AnalysisResult,
  ClaimResolution,
  DefenseReceipt,
  EngagementScope,
  FirmPolicy,
  LlmConfig,
  Mode,
  Profile,
  ShipGateReport,
} from './types.ts';
import { checkGroundedSpecifics, validateAnswer } from './validator.ts';

import { stageAKeyForBloat, stageAKeyForTell } from './vale-core.ts';
import { runTellScan } from './vale-runner.ts';

export { redactSecretsInText, scanScopeAndSecrets, stageAKeyForBloat, stageAKeyForTell };

export interface AnalyzeOptions {
  profile?: Profile;
  mode?: Mode;
  diff?: string;
  groundTruth?: string;
  scope?: EngagementScope;
  policy?: FirmPolicy;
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
  const bloat = runBloatScan(text, undefined, config).filter(
    (b) => !dismissed.has(stageAKeyForBloat(b)),
  );
  const { claims: rawClaims, truncatedClaims, llmWarning } = await extractAndTriageClaimsDetailed(text, {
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
        fromReceipt: true,
      },
    };
  });

  const wordCount = countWords(text);
  const bloatWordCount = bloat.reduce((sum, b) => sum + countWords(b.sentence), 0);
  const bloatPercent = wordCount > 0 ? Math.min(100, Math.round((bloatWordCount / wordCount) * 100)) : 0;
  const mismatchedSentences = claims
    .filter((c) => c.groundTruthMismatch || c.diffMismatch)
    .map((c) => c.text);
  const groundedSpecifics = checkGroundedSpecifics(text, profile, [], mismatchedSentences);
  const rawClarity = runClarityScan(text, { disabledRules: config.disabledRules });
  const clarity = {
    metrics: rawClarity.metrics,
    issues: rawClarity.issues.filter((i) => !dismissed.has(clarityKeyForIssue(i))),
  };
  const scopeFindings = scanScopeAndSecrets(text, { profile, scope: options.scope });
  const groundTruthUsed = Boolean((options.groundTruth || options.diff || '').trim());
  const policyViolations = evaluateFirmPolicy(text, options.policy ?? config.policy, {
    groundTruthUsed,
    profile,
  });
  const evidenceSummary = options.groundTruth?.trim()
    ? parseEvidenceArtifacts(options.groundTruth).summary || undefined
    : undefined;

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
    ...(scopeFindings.length > 0 ? { scopeFindings } : {}),
    ...(policyViolations.length > 0 ? { policyViolations } : {}),
    groundTruthUsed,
    ...(evidenceSummary ? { evidenceSummary } : {}),
    ...(truncatedClaims > 0 ? { truncatedClaims } : {}),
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
  extra: { diff?: string; groundTruth?: string; scope?: EngagementScope; policy?: FirmPolicy; manualText?: string } = {},
): ShipGateReport {
  const isManualText = typeof extra.manualText === 'string';
  const targetText = isManualText ? extra.manualText! : text;
  return evaluateShipGateCore(
    targetText,
    analysis,
    resolutions,
    {
      scanTells: (sample: string) => runTellScan(sample, { profile: analysis.profile, config }),
      scanBloat: (sample: string) => runBloatScan(sample, undefined, config),
      validateAnswer: (answer, resolution) => validateAnswer(answer, resolution, config),
      scanClarity: (sample: string) =>
        runClarityScan(sample, { disabledRules: config.disabledRules }),
    },
    {
      initialTellsCount,
      initialBloatCount,
      dismissedStageA,
      diff: extra.diff,
      groundTruth: extra.groundTruth,
      scope: extra.scope,
      policy: extra.policy ?? config.policy,
      isManualText,
    },
  );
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
  if ((report.scopeFindingsRemaining ?? 0) > 0) {
    lines.push(`- Scope & secret guard: FAIL (${report.scopeFindingsRemaining} finding(s) remaining)`);
  }
  if ((report.policyViolationsRemaining ?? 0) > 0) {
    lines.push(`- Policy gate: FAIL (${report.policyViolationsRemaining} violation(s) remaining)`);
  }
  if (report.receiptHash) {
    lines.push(`- Receipt: sha256:${report.receiptHash.slice(0, 12)}...`);
  }
  return lines.join('\n');
}
