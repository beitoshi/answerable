import { capClaimsForMode, extractDeterministicClaims } from './claims-core.ts';
import { clarityKeyForIssue, runClarityScan } from './clarity-core.ts';
import { countWords, hashText } from './parser.ts';
import {
  applyResolutionsWithMap,
  computeSuggestionPatch,
  type PatchedDraftResult,
} from './patcher.ts';
import type {
  AnalysisResult,
  ClaimResolution,
  Mode,
  Profile,
  ShipGateReport,
} from './types.ts';
import {
  applyQuickToneFixes,
  applySingleStageAFix,
  scanBloatWithRules,
  scanTellsWithRules,
  stageAKeyForBloat,
  stageAKeyForTell,
  type ValeRule,
} from './vale-core.ts';
import { checkGroundedSpecifics, validateAnswerWithScanner } from './validator-core.ts';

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
  } = {},
): ShipGateReport & PatchedDraftResult {
  const { patchedText, replacements, replacementRanges } = applyResolutionsWithMap(
    text,
    analysis?.claims ?? [],
    resolutions ?? [],
  );

  const dismissed = new Set(options.dismissedStageA ?? []);
  const initialTellsCount = options.initialTellsCount ?? analysis.tells.length;
  const initialBloatCount = options.initialBloatCount ?? analysis.bloat.length;

  const currentTells = scanTellsWithRules(
    patchedText,
    selectTellRules(bundle, analysis.profile),
  ).filter((t) => !dismissed.has(stageAKeyForTell(t)));
  const currentBloat = scanBloatWithRules(patchedText, bundle.bloat).filter(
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
  const tellScanFn = (sample: string) => scanTellsWithRules(sample, bundle.aiTells);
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
      const check = validateAnswerWithScanner(res.updatedText || res.answer, res.resolution, tellScanFn);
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

  const hasWovenEdit = resolutions.some((r) => r.resolution === 'woven' && r.updatedText && r.updatedText.trim().length > 0);
  if (hasWovenEdit) {
    const injectedClaims = extractDeterministicClaims(patchedText, analysis.profile).filter((c) => {
      if (analysis.claims.some((orig) => orig.id === c.id)) return false;
      const inEditedText = resolutions.some(
        (r) =>
          r.resolution === 'woven' &&
          r.updatedText &&
          r.updatedText.trim() !== r.claimText.trim() &&
          (c.text.includes(r.updatedText.trim()) || r.updatedText.includes(c.text)),
      );
      return inEditedText && c.priority <= 2;
    });
    if (injectedClaims.length > 0) {
      counts.unsupported += injectedClaims.length;
    }
  }

  const mismatchedSentences = analysis.claims
    .filter((c) => (c.groundTruthMismatch || c.diffMismatch) && !resolutions.some((r) => r.claimId === c.id && (r.resolution === 'softened' || r.resolution === 'waived')))
    .map((c) => c.text);
  const groundedSpecifics = checkGroundedSpecifics(patchedText, analysis.profile, resolutions, mismatchedSentences);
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

  const rawClarity = runClarityScan(patchedText);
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
    receiptHash: passed ? hashText(patchedText) : undefined,
    patchedText,
    replacements,
    replacementRanges,
  };
}
