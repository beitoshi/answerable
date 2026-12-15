import type { Claim, ClaimResolution } from './types.ts';

export interface PatchSuggestionResult {
  action: 'keep' | 'cut' | 'replace';
  updatedText: string;
}

function appendNoteBeforePunctuation(sentence: string, note: string): string {
  const m = sentence.match(/^([\s\S]*?)([.!?]+)?$/);
  const body = (m?.[1] ?? sentence).trimEnd();
  const punct = m?.[2] ?? '';
  return `${body} (${note})${punct}`;
}

/**
 * Computes a deterministic draft edit for a Stage B quick-action suggestion chip.
 */
export function computeSuggestionPatch(claimText: string, suggestion: string): PatchSuggestionResult {
  const lower = suggestion.trim().toLowerCase();

  if (
    lower.startsWith('cut') ||
    lower.startsWith('remove the') ||
    lower.startsWith('drop ')
  ) {
    return { action: 'cut', updatedText: '' };
  }

  if (
    lower.startsWith('confirmed') ||
    lower.startsWith('demonstrated directly') ||
    lower.startsWith('keep cvss') ||
    lower.startsWith('keep as-is') ||
    lower.startsWith('keep clearly marked') ||
    lower.startsWith('keep as requested') ||
    lower.startsWith('keep with')
  ) {
    return { action: 'keep', updatedText: claimText };
  }

  if (lower.includes('inferred from behavior')) {
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'inferred from observed behavior'),
    };
  }

  if (lower.includes('theoretical next step')) {
    if (/from here start exploitation\/privilege escalation/i.test(claimText)) {
      return {
        action: 'replace',
        updatedText: claimText.replace(
          /from here start exploitation\/privilege escalation/i,
          'further exploitation or privilege escalation was not tested',
        ),
      };
    }
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'theoretical next step; not tested'),
    };
  }

  if (lower.includes('write/delete methods were not tested')) {
    return {
      action: 'replace',
      updatedText: 'Write and delete methods (PUT/DELETE) were not tested.',
    };
  }

  if (lower.includes('recalculate cvss')) {
    if (/cvss\s*\d+(?:\.\d+)?/i.test(claimText)) {
      return {
        action: 'replace',
        updatedText: claimText.replace(
          /(cvss\s*\d+(?:\.\d+)?)/i,
          '$1 (recalculate for verified vector)',
        ),
      };
    }
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'recalculate CVSS for verified vector'),
    };
  }

  if (lower.includes('remove numeric cvss')) {
    return {
      action: 'replace',
      updatedText: claimText
        .replace(/\s*\(cvss\s*\d+(?:\.\d+)?\)/gi, '')
        .replace(/\bcvss\s*\d+(?:\.\d+)?\s*/gi, '')
        .trim(),
    };
  }

  if (lower.includes('authenticated cross-tenant read only')) {
    return {
      action: 'replace',
      updatedText: claimText.replace(
        /any unauthenticated attacker/i,
        'an authenticated user (cross-tenant read only)',
      ),
    };
  }

  if (lower.includes('server-side ownership checks')) {
    return {
      action: 'replace',
      updatedText:
        'Enforce server-side authorization and tenant ownership checks on the affected endpoint before returning records.',
    };
  }

  if (lower.includes('lower or clarify severity')) {
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'verify severity against target impact'),
    };
  }

  if (lower.includes('narrow impact to what was actually executed')) {
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'scoped to executed PoC'),
    };
  }

  return {
    action: 'replace',
    updatedText: appendNoteBeforePunctuation(claimText, suggestion.trim()),
  };
}

export interface PatchedDraftResult {
  patchedText: string;
  replacements: Record<string, string>;
}

/**
 * Applies Stage B claim resolutions to the draft text and returns both the
 * updated text and a claimId -> replacementText map for UI highlighting.
 */
export function applyResolutionsWithMap(
  draftText: string,
  claims: Claim[],
  resolutions: ClaimResolution[],
): PatchedDraftResult {
  let updated = draftText;
  const replacements: Record<string, string> = {};
  const claimMap = new Map<string, Claim>();
  for (const c of claims) {
    claimMap.set(c.id, c);
  }

  for (const res of resolutions) {
    const claim = claimMap.get(res.claimId);
    const targetText = claim?.text ?? res.claimText;
    if (!targetText || !updated.includes(targetText)) continue;

    if (res.resolution === 'recorded' || res.resolution === 'waived') {
      continue;
    }

    if (res.resolution === 'softened' && (!res.updatedText || !res.updatedText.trim())) {
      updated = updated.replace(targetText, '');
      replacements[res.claimId] = '';
      continue;
    }

    if (res.updatedText && res.updatedText.trim() !== targetText.trim()) {
      const nextText = res.updatedText.trim();
      updated = updated.replace(targetText, nextText);
      replacements[res.claimId] = nextText;
      continue;
    }

    if (res.resolution === 'woven' && res.answer.trim()) {
      const patch = computeSuggestionPatch(targetText, res.answer);
      if (patch.action === 'cut') {
        updated = updated.replace(targetText, '');
        replacements[res.claimId] = '';
      } else if (patch.action === 'replace' && patch.updatedText !== targetText) {
        updated = updated.replace(targetText, patch.updatedText);
        replacements[res.claimId] = patch.updatedText;
      }
    }
  }

  const patchedText = updated
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return { patchedText, replacements };
}

/**
 * Applies Stage B claim resolutions to the draft text so Copy for Word / Copy Markdown
 * reflects every cut, narrowed claim, and user adjustment.
 */
export function applyResolutionsToDraft(
  draftText: string,
  claims: Claim[],
  resolutions: ClaimResolution[],
): string {
  return applyResolutionsWithMap(draftText, claims, resolutions).patchedText;
}
