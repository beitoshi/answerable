import { maskNonProse } from './parser.ts';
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
    lower.startsWith('verified') ||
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
    // Keep text untouched so internal TODO notes never leak into client-facing reports.
    return { action: 'keep', updatedText: claimText };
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

  if (lower.includes('narrow to tested version only')) {
    if (/^affected\s+versions?\s*:/i.test(claimText)) {
      const testedMatch = claimText.match(/tested\s+on\s+([^)]+?)\)?$/i);
      const label = testedMatch ? `${testedMatch[1].trim()} (tested build only)` : 'tested build only';
      return {
        action: 'replace',
        updatedText: claimText.replace(/^(affected\s+versions?\s*:).*$/i, `$1 ${label}`),
      };
    }
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'verified on tested build only'),
    };
  }

  if (lower.includes('remove unverified commit hash or line number')) {
    const stripped = claimText
      .replace(/\s*\(around\s+lines?\s+\d+(?:\s*[-–]\s*\d+)?\)/gi, '')
      .replace(/\s*\(`?[0-9a-f]{7,40}`?\)/gi, '')
      .replace(/[ \t]{2,}/g, ' ')
      .trim();
    if (stripped !== claimText.trim()) {
      return { action: 'replace', updatedText: stripped };
    }
    return {
      action: 'replace',
      updatedText: appendNoteBeforePunctuation(claimText, 'verify reference in source'),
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

export interface ReplacementRange {
  start: number;
  end: number;
  text: string;
}

export interface PatchedDraftResult {
  patchedText: string;
  replacements: Record<string, string>;
  replacementRanges: Record<string, ReplacementRange>;
}

interface PendingEdit {
  claimId: string;
  origStart: number;
  origEnd: number;
  nextText: string;
}

/**
 * Applies Stage B claim resolutions to the draft text and returns the updated text
 * plus exact character offsets (replacementRanges) for UI highlighting.
 */
export function applyResolutionsWithMap(
  draftText: string,
  claims: Claim[],
  resolutions: ClaimResolution[],
): PatchedDraftResult {
  const replacements: Record<string, string> = {};
  const replacementRanges: Record<string, ReplacementRange> = {};
  const claimMap = new Map<string, Claim>();
  for (const c of claims) {
    claimMap.set(c.id, c);
  }

  const doc = maskNonProse(draftText);
  const pending: PendingEdit[] = [];
  for (const res of resolutions) {
    const claim = claimMap.get(res.claimId);
    const targetText = claim?.text ?? res.claimText;
    if (!targetText) continue;
    let origStart = -1;
    if (
      typeof claim?.offset === 'number' &&
      draftText.slice(claim.offset, claim.offset + targetText.length) === targetText
    ) {
      origStart = claim.offset;
    } else {
      origStart = doc.masked.indexOf(targetText);
      if (origStart === -1) origStart = draftText.indexOf(targetText);
    }
    if (origStart === -1) continue;
    const origEnd = origStart + targetText.length;

    if (res.resolution === 'recorded' || res.resolution === 'waived') {
      continue;
    }

    let nextText: string | null = null;
    if (res.resolution === 'softened' && (!res.updatedText || !res.updatedText.trim())) {
      nextText = '';
    } else if (res.updatedText && res.updatedText.trim() !== targetText.trim()) {
      nextText = res.updatedText.trim();
    } else if (res.resolution === 'woven' && res.answer.trim()) {
      const patch = computeSuggestionPatch(targetText, res.answer);
      if (patch.action === 'cut') {
        nextText = '';
      } else if (patch.action === 'replace' && patch.updatedText !== targetText) {
        nextText = patch.updatedText;
      }
    }

    // Preserve leading Markdown list marker when replacing a bulleted line
    if (nextText && nextText.length > 0) {
      const markerMatch = targetText.match(/^([ \t]*(?:[-*+]|\d+\.)[ \t]+)/);
      if (markerMatch && !/^[ \t]*(?:[-*+]|\d+\.)[ \t]+/.test(nextText)) {
        nextText = markerMatch[1] + nextText;
      }
    }

    if (nextText !== null) {
      pending.push({ claimId: res.claimId, origStart, origEnd, nextText });
    }
  }

  pending.sort((a, b) => a.origStart - b.origStart);

  // Assemble sequentially so every recorded { start, end } is 100% exact
  let out = '';
  let cursor = 0;
  for (const edit of pending) {
    if (edit.origStart < cursor) continue; // skip overlapping
    let prefix = draftText.slice(cursor, edit.origStart);
    if (edit.nextText === '') {
      // Avoid leaving double spaces when cutting a sentence
      if (prefix.endsWith(' ') && draftText[edit.origEnd] === ' ') {
        prefix = prefix.slice(0, -1);
      }
    }
    out += prefix;
    const start = out.length;
    out += edit.nextText;
    const end = out.length;
    replacements[edit.claimId] = edit.nextText;
    replacementRanges[edit.claimId] = { start, end, text: edit.nextText };
    cursor = edit.origEnd;
  }
  out += draftText.slice(cursor);

  // Trim only trailing whitespace so start offsets remain valid; trim leading whitespace and adjust offsets if needed
  const leadingSpaces = out.length - out.trimStart().length;
  const patchedText = out.trim();
  if (leadingSpaces > 0) {
    for (const key of Object.keys(replacementRanges)) {
      const r = replacementRanges[key];
      r.start = Math.max(0, r.start - leadingSpaces);
      r.end = Math.max(0, r.end - leadingSpaces);
    }
  }

  return { patchedText, replacements, replacementRanges };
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
