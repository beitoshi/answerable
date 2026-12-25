import { capClaimsForMode, extractDeterministicClaims } from './claims-core.ts';
import { clarityKeyForIssue, runClarityScan } from './clarity-core.ts';
import { parseEvidenceArtifacts } from './evidence-core.ts';
import { countWords, hashText } from './parser.ts';
import { evaluateFirmPolicy } from './policy-core.ts';
import {
  applyResolutionsWithMap,
  computeSuggestionPatch,
  type PatchedDraftResult,
} from './patcher.ts';
import { redactSecretsInText, scanScopeAndSecrets } from './scope-core.ts';
import type {
  AnalysisResult,
  BloatMatch,
  Claim,
  ClaimResolution,
  ClarityReport,
  EngagementScope,
  FirmPolicy,
  Mode,
  Profile,
  ResolutionType,
  ShipGateReport,
  TellMatch,
} from './types.ts';

export { redactSecretsInText, scanScopeAndSecrets };
import {
  applyQuickToneFixes,
  applySingleStageAFix,
  scanBloatWithRules,
  scanTellsWithRules,
  stageAKeyForBloat,
  stageAKeyForTell,
  type ValeRule,
} from './vale-core.ts';
import {
  checkGroundedSpecifics,
  validateAnswerWithScanner,
  type ValidationResult,
} from './validator-core.ts';

export interface GateScanners {
  scanTells: (text: string) => TellMatch[];
  scanBloat: (text: string) => BloatMatch[];
  validateAnswer: (answer: string, resolution: ResolutionType) => ValidationResult;
  scanClarity: (text: string) => ClarityReport;
}

export interface GateCoreOptions {
  initialTellsCount?: number;
  initialBloatCount?: number;
  dismissedStageA?: string[];
  diff?: string;
  groundTruth?: string;
  scope?: EngagementScope;
  policy?: FirmPolicy;
  isManualText?: boolean;
}

function isBlockingInjectedClaim(claim: Claim): boolean {
  return Boolean(
    claim.groundTruthMismatch ||
      claim.diffMismatch ||
      claim.category === 'cve' ||
      claim.category === 'exploit' ||
      claim.category === 'scope',
  );
}

export function evaluateShipGateCore(
  text: string,
  analysis: AnalysisResult,
  resolutions: ClaimResolution[],
  scanners: GateScanners,
  options: GateCoreOptions = {},
): ShipGateReport {
  const dismissed = new Set(options.dismissedStageA ?? []);
  const initialTellsCount = options.initialTellsCount ?? analysis.tells.length;
  const initialBloatCount = options.initialBloatCount ?? analysis.bloat.length;

  const currentTells = scanners
    .scanTells(text)
    .filter((t) => !dismissed.has(stageAKeyForTell(t)));
  const currentBloat = scanners
    .scanBloat(text)
    .filter((b) => !dismissed.has(stageAKeyForBloat(b)));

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
    const isVerifiedCached = res.fromReceipt === true && claim.cachedResolution === res;
    if (!isVerifiedCached) {
      const check = scanners.validateAnswer(res.updatedText || res.answer, res.resolution);
      if (!check.valid) {
        counts.unsupported += 1;
        claimStatuses[claim.id] = { valid: false, reason: check.reason };
        continue;
      }
      if (res.resolution === 'waived' && (res.answer || '').trim().length < 4) {
        unverifiedWaivers += 1;
      }
    }
    claimStatuses[claim.id] = { valid: true };
    counts[res.resolution] += 1;
  }

  // Re-scan final text with diff/groundTruth so woven edits and manual Final Output edits cannot sneak in unverified claims.
  const hasWovenEdit = resolutions.some(
    (r) => r.resolution === 'woven' && r.updatedText && r.updatedText.trim().length > 0,
  );
  if (hasWovenEdit || options.isManualText) {
    const rescanned = extractDeterministicClaims(
      text,
      analysis.profile,
      options.diff,
      options.groundTruth,
    );
    const originalIds = new Set(analysis.claims.map((orig) => orig.id));
    const originalTexts = new Set(analysis.claims.map((orig) => orig.text.trim()));
    const flaggedIds = new Set<string>();

    for (const c of rescanned) {
      if (!isBlockingInjectedClaim(c)) continue;
      if (originalIds.has(c.id)) continue;

      const matchingWoven = resolutions.find(
        (r) =>
          r.resolution === 'woven' &&
          r.updatedText &&
          r.updatedText.trim() !== r.claimText.trim() &&
          (c.text.includes(r.updatedText.trim()) || r.updatedText.includes(c.text)),
      );

      if (matchingWoven) {
        if (!flaggedIds.has(matchingWoven.claimId)) {
          flaggedIds.add(matchingWoven.claimId);
          if (claimStatuses[matchingWoven.claimId]?.valid) {
            counts.woven = Math.max(0, counts.woven - 1);
            counts.unsupported += 1;
          }
          claimStatuses[matchingWoven.claimId] = {
            valid: false,
            reason: `Edit introduced an unverified claim: ${c.question}`,
          };
        }
        continue;
      }

      if (options.isManualText && !originalTexts.has(c.text.trim())) {
        counts.unsupported += 1;
      }
    }
  }

  const mismatchedSentences = analysis.claims
    .filter(
      (c) =>
        (c.groundTruthMismatch || c.diffMismatch) &&
        !resolutions.some(
          (r) => r.claimId === c.id && (r.resolution === 'softened' || r.resolution === 'waived'),
        ),
    )
    .map((c) => c.text);
  const groundedSpecifics = checkGroundedSpecifics(
    text,
    analysis.profile,
    resolutions,
    mismatchedSentences,
  );
  const currentScopeFindings = scanScopeAndSecrets(text, {
    profile: analysis.profile,
    scope: options.scope,
  });
  const currentPolicyViolations = evaluateFirmPolicy(text, options.policy, {
    groundTruthUsed: Boolean((options.groundTruth || options.diff || '').trim() || analysis.groundTruthUsed),
    profile: analysis.profile,
  });
  const policyErrorCount = currentPolicyViolations.filter((v) => v.severity === 'error').length;
  const waiversBlocked =
    options.policy?.allowUnverifiedWaivers === false && unverifiedWaivers > 0;
  const passed =
    currentTells.length === 0 &&
    currentBloat.length === 0 &&
    counts.unsupported === 0 &&
    currentScopeFindings.length === 0 &&
    policyErrorCount === 0 &&
    !waiversBlocked &&
    groundedSpecifics.passed;
  const gateStatus: ShipGateReport['gateStatus'] = !passed
    ? 'fail'
    : unverifiedWaivers > 0
      ? 'pass_waived'
      : 'pass_defended';

  const rawClarity = scanners.scanClarity(text);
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
    scopeFindingsRemaining: currentScopeFindings.length,
    policyViolationsRemaining: policyErrorCount,
    gateStatus,
    clarityRemaining,
    clarityMetrics: rawClarity.metrics,
    receiptHash: passed ? hashText(text) : undefined,
  };
}

export interface RuleBundle {
  aiTells: ValeRule[];
  aiTellsCommits: ValeRule[];
  bloat: ValeRule[];
}

function selectTellRules(bundle: RuleBundle, profile: Profile): ValeRule[] {
  if (profile === 'commit' || profile === 'pr') {
    return [...bundle.aiTells, ...bundle.aiTellsCommits];
  }
  return bundle.aiTells;
}

export function analyzeDraftOffline(
  text: string,
  bundle: RuleBundle,
  options: {
    profile?: Profile;
    mode?: Mode;
    diff?: string;
    groundTruth?: string;
    scope?: EngagementScope;
    policy?: FirmPolicy;
    dismissedStageA?: string[];
  } = {},
): AnalysisResult {
  const profile: Profile = options.profile ?? 'finding';
  const mode: Mode = options.mode ?? 'default';
  const dismissed = new Set(options.dismissedStageA ?? []);
  const tellRules = selectTellRules(bundle, profile);

  const tells = scanTellsWithRules(text, tellRules).filter(
    (t) => !dismissed.has(stageAKeyForTell(t)),
  );
  const bloat = scanBloatWithRules(text, bundle.bloat).filter(
    (b) => !dismissed.has(stageAKeyForBloat(b)),
  );
  const allDeterministicClaims = extractDeterministicClaims(
    text,
    profile,
    options.diff,
    options.groundTruth,
  );
  const capped = capClaimsForMode(allDeterministicClaims, mode);
  const rawClaims = capped.claims;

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
    return { ...c, quickRewrites };
  });

  const wordCount = countWords(text);
  const bloatWordCount = bloat.reduce((sum, b) => sum + countWords(b.sentence), 0);
  const bloatPercent = wordCount > 0 ? Math.min(100, Math.round((bloatWordCount / wordCount) * 100)) : 0;
  const mismatchedSentences = claims
    .filter((c) => c.groundTruthMismatch || c.diffMismatch)
    .map((c) => c.text);
  const groundedSpecifics = checkGroundedSpecifics(text, profile, [], mismatchedSentences);
  const rawClarity = runClarityScan(text);
  const clarity = {
    metrics: rawClarity.metrics,
    issues: rawClarity.issues.filter((i) => !dismissed.has(clarityKeyForIssue(i))),
  };
  const scopeFindings = scanScopeAndSecrets(text, { profile, scope: options.scope });
  const groundTruthUsed = Boolean((options.groundTruth || options.diff || '').trim());
  const policyViolations = evaluateFirmPolicy(text, options.policy, {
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
    ...(capped.truncatedCount > 0 ? { truncatedClaims: capped.truncatedCount } : {}),
  };
}

export function applyStageAOffline(
  text: string,
  bundle: RuleBundle,
  options: {
    profile?: Profile;
    dismissedStageA?: string[];
    onlyMatch?: {
      kind: 'tell' | 'bloat' | 'clarity';
      match: string;
      sentence?: string;
      suggestion?: string;
      offset?: number;
    };
  } = {},
): { text: string; removedCount: number } {
  if (options.onlyMatch) {
    return applySingleStageAFix(text, options.onlyMatch);
  }
  const profile: Profile = options.profile ?? 'finding';
  const dismissed = new Set(options.dismissedStageA ?? []);
  const tells = scanTellsWithRules(text, selectTellRules(bundle, profile)).filter(
    (t) => !dismissed.has(stageAKeyForTell(t)),
  );
  const bloat = scanBloatWithRules(text, bundle.bloat).filter(
    (b) => !dismissed.has(stageAKeyForBloat(b)),
  );
  return applyQuickToneFixes(text, tells, bloat);
}

export function evaluateShipGateOffline(
  text: string,
  analysis: AnalysisResult,
  resolutions: ClaimResolution[],
  bundle: RuleBundle,
  options: {
    initialTellsCount?: number;
    initialBloatCount?: number;
    dismissedStageA?: string[];
    diff?: string;
    groundTruth?: string;
    scope?: EngagementScope;
    policy?: FirmPolicy;
    manualText?: string;
  } = {},
): ShipGateReport & PatchedDraftResult {
  const { patchedText, replacements, replacementRanges } = applyResolutionsWithMap(
    text,
    analysis?.claims ?? [],
    resolutions ?? [],
  );

  const isManualText = typeof options.manualText === 'string';
  const targetText = isManualText ? options.manualText! : patchedText;
  const tellRules = selectTellRules(bundle, analysis.profile);
  const tellScanFn = (sample: string) => scanTellsWithRules(sample, tellRules);

  const report = evaluateShipGateCore(
    targetText,
    analysis,
    resolutions ?? [],
    {
      scanTells: tellScanFn,
      scanBloat: (sample: string) => scanBloatWithRules(sample, bundle.bloat),
      validateAnswer: (answer, resolution) =>
        validateAnswerWithScanner(answer, resolution, tellScanFn),
      scanClarity: (sample: string) => runClarityScan(sample),
    },
    {
      initialTellsCount: options.initialTellsCount,
      initialBloatCount: options.initialBloatCount,
      dismissedStageA: options.dismissedStageA,
      diff: options.diff,
      groundTruth: options.groundTruth,
      scope: options.scope,
      policy: options.policy,
      isManualText,
    },
  );

  return {
    ...report,
    patchedText,
    replacements,
    replacementRanges,
  };
}
