import { hashText, maskNonProse, offsetToLineCol } from './parser.ts';
import type { Claim, Mode, Profile } from './types.ts';

interface SentenceItem {
  text: string;
  offset: number;
  line: number;
}

const HEADING_RE = /^#{1,6}\s+/;
const LIST_ITEM_RE = /^\s*(?:[-*+]|\d+\.)\s+/;
const LABEL_LINE_RE = /^(?:\/?[A-Z][A-Za-z0-9 /_-]{1,24}\/?:\s)/;
const ABBREVIATION_END_RE = /(?:^|[\s(])(?:e\.g|i\.e|vs|etc)\.$/i;
const ADVISORY_FIELD_RE = /^(?:Affected\s+versions?|Severity|CVSS|CWE)\s*:/i;
const ADVISORY_LEAVE_BLANK_RE = /^\(\s*leave\s+blank\s*\)$/i;

function splitBlockIntoSentences(
  original: string,
  masked: string,
  lineStarts: number[],
  blockStart: number,
  blockEnd: number,
): SentenceItem[] {
  const items: SentenceItem[] = [];
  let sentStart = blockStart;

  const pushSlice = (rawStart: number, rawEnd: number) => {
    let s = rawStart;
    let e = rawEnd;
    while (s < e && /\s/.test(original[s])) s += 1;
    while (e > s && /\s/.test(original[e - 1])) e -= 1;
    if (e - s < 15) return;
    const raw = original.slice(s, e);
    if (HEADING_RE.test(raw) && !/\b(cvss|high|critical|medium|low|\d+%)\b/i.test(raw)) return;
    const pos = offsetToLineCol(lineStarts, s);
    items.push({ text: raw, offset: s, line: pos.line });
  };

  let i = blockStart;
  while (i < blockEnd) {
    const ch = masked[i];
    if (ch === '.' || ch === '!' || ch === '?') {
      let end = i + 1;
      while (end < blockEnd && (masked[end] === '.' || masked[end] === '!' || masked[end] === '?')) {
        end += 1;
      }
      const nextIsBoundary = end >= blockEnd || /\s/.test(masked[end]);
      if (nextIsBoundary) {
        const before = masked.slice(sentStart, end);
        const isAbbrev = ch === '.' && ABBREVIATION_END_RE.test(before);
        if (!isAbbrev) {
          pushSlice(sentStart, end);
          sentStart = end;
        }
      }
      i = end;
      continue;
    }
    i += 1;
  }

  if (sentStart < blockEnd) {
    pushSlice(sentStart, blockEnd);
  }
  return items;
}

function extractAdvisoryCommentItems(text: string, lineStarts: number[]): SentenceItem[] {
  const items: SentenceItem[] = [];
  const commentRe = /<!--[\s\S]*?-->/g;
  for (const m of text.matchAll(commentRe)) {
    const comment = m[0];
    if (/answerable/i.test(comment)) continue;
    const baseOffset = m.index ?? 0;
    const innerStart = baseOffset + 4;
    const innerEnd = baseOffset + comment.length - 3;
    const inner = text.slice(innerStart, innerEnd);

    let cursor = innerStart;
    for (const rawLine of inner.split('\n')) {
      const lineLen = rawLine.length;
      const trimmed = rawLine.trim();
      if (ADVISORY_FIELD_RE.test(trimmed)) {
        const colonIdx = trimmed.indexOf(':');
        const value = colonIdx === -1 ? '' : trimmed.slice(colonIdx + 1).trim();
        if (value && !ADVISORY_LEAVE_BLANK_RE.test(value)) {
          const leadSpaces = rawLine.length - rawLine.trimStart().length;
          const absOffset = cursor + leadSpaces;
          const pos = offsetToLineCol(lineStarts, absOffset);
          items.push({ text: trimmed, offset: absOffset, line: pos.line });
        }
      }
      cursor += lineLen + 1;
    }
  }
  return items;
}

function splitProseSentences(text: string, profile: Profile): SentenceItem[] {
  const doc = maskNonProse(text);
  const items: SentenceItem[] = [];

  if (profile === 'finding') {
    items.push(...extractAdvisoryCommentItems(doc.original, doc.lineStarts));
  }

  const lines = doc.original.split('\n');
  let blockStart = -1;
  let blockEnd = -1;
  let prevTrimmed = '';
  let prevWasHeading = false;
  let prevWasLabel = false;

  const flushBlock = () => {
    if (blockStart !== -1 && blockEnd > blockStart) {
      items.push(...splitBlockIntoSentences(doc.original, doc.masked, doc.lineStarts, blockStart, blockEnd));
    }
    blockStart = -1;
    blockEnd = -1;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const start = doc.lineStarts[i];
    const lineLen = lines[i].length;
    const end = start + lineLen;
    const maskedLine = doc.masked.slice(start, end);
    const trimmed = maskedLine.trim();

    if (!trimmed) {
      flushBlock();
      prevTrimmed = '';
      prevWasHeading = false;
      prevWasLabel = false;
      continue;
    }

    const isHeading = HEADING_RE.test(trimmed);
    const isListItem = LIST_ITEM_RE.test(maskedLine);
    const isLabel = LABEL_LINE_RE.test(trimmed);
    const isIndented = /^[ \t]+/.test(maskedLine);
    const prevWasShortStandalone =
      prevTrimmed.length > 0 && prevTrimmed.length < 25 && !/[.,;:]$/.test(prevTrimmed);

    const startNewBlock =
      blockStart === -1 ||
      isHeading ||
      isListItem ||
      isLabel ||
      prevWasHeading ||
      prevWasShortStandalone ||
      (prevWasLabel && !isIndented);

    if (startNewBlock) {
      flushBlock();
      blockStart = start;
    }
    blockEnd = end;
    prevTrimmed = trimmed;
    prevWasHeading = isHeading;
    prevWasLabel = isLabel;
  }

  flushBlock();
  return items;
}

export function capForMode(mode: Mode): number {
  if (mode === 'quick') return 2;
  if (mode === 'strict') return 50;
  return 4;
}

function checkDiffSupport(sentence: string, diff?: string): { mentionedInDiff: boolean; diffSummaryNote: string } {
  if (!diff || !diff.trim()) {
    return { mentionedInDiff: true, diffSummaryNote: '' };
  }
  const lowerDiff = diff.toLowerCase();
  const hasBenchmark =
    /(?:^|[^a-z])(?:benchmarks?|bench|perf(?:ormance)?|latency|load[-_\s]?tests?)(?:$|[^a-z])|\b\d+(?:\.\d+)?\s*ms\b/.test(
      lowerDiff,
    );
  if (/\b(\d+%|\d+\s*ms|latency|throughput|faster|slower)\b/i.test(sentence) && !hasBenchmark) {
    return {
      mentionedInDiff: false,
      diffSummaryNote: 'The git diff has no benchmark or timing test.',
    };
  }
  if (/\b(all services|all endpoints|all api|entire platform|every)\b/i.test(sentence)) {
    const fileMatches = [...diff.matchAll(/^(?:\+\+\+|diff --git a\/)\s*(?:b\/)?([^\s]+)/gm)].map((m) => m[1]);
    if (fileMatches.length > 0 && fileMatches.length <= 3) {
      return {
        mentionedInDiff: false,
        diffSummaryNote: `The diff only touches ${fileMatches.join(', ')}.`,
      };
    }
  }
  return { mentionedInDiff: true, diffSummaryNote: '' };
}

function hasCommitHash(text: string): boolean {
  const matches = text.match(/\b[0-9a-f]{7,40}\b/gi);
  if (!matches) return false;
  return matches.some((token) => /[0-9]/.test(token) && /[a-f]/i.test(token));
}

function hasFileLineRef(text: string): boolean {
  for (const m of text.matchAll(/\S+/g)) {
    const token = m[0].replace(/^[`"'(\[]+/, '').replace(/[`"'),.;!?\]}]+$/, '');
    const colonIdx = token.lastIndexOf(':');
    if (colonIdx <= 2 || colonIdx === token.length - 1) continue;
    const linePart = token.slice(colonIdx + 1);
    if (!/^\d+$/.test(linePart)) continue;
    const filePart = token.slice(0, colonIdx);
    const dotIdx = filePart.lastIndexOf('.');
    if (dotIdx <= 0 || dotIdx === filePart.length - 1) continue;
    const ext = filePart.slice(dotIdx + 1);
    if (!/^[a-z0-9]{1,8}$/i.test(ext)) continue;
    if (/^[a-z0-9_./-]+$/i.test(filePart)) return true;
  }
  return false;
}

function checkGroundTruthEntities(
  sentence: string,
  evidence?: string,
): { missingEntities: string[]; note: string } {
  if (!evidence || !evidence.trim()) {
    return { missingEntities: [], note: '' };
  }
  const lowerEv = evidence.toLowerCase();
  const missing: string[] = [];
  const seen = new Set<string>();
  const addMissing = (entity: string) => {
    const key = entity.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      missing.push(entity);
    }
  };

  // 1. API endpoints / URL paths (e.g. /api/v2/invoices/{id} or /api/v2/admin/export)
  const matchedEndpointKeys = new Set<string>();
  for (const m of sentence.matchAll(/(?:^|[\s(`"'])(\/[a-z0-9_.-]+(?:\/[a-z0-9_.{}:<>-]+)+)/gi)) {
    const rawPath = m[1].replace(/[.,;:!?)'"]+$/, '');
    if (rawPath.startsWith('//')) continue;
    const lowerPath = rawPath.toLowerCase();
    // Skip paths that are obviously closing HTML or simple regex/note markers
    if (/^\/[a-z]+\s/.test(rawPath)) continue;
    matchedEndpointKeys.add(lowerPath.replace(/^\/+/, ''));

    if (lowerEv.includes(lowerPath)) continue;
    const placeholderIdx = lowerPath.search(/[\{\<:]/);
    if (placeholderIdx > 1) {
      const prefix = lowerPath.slice(0, placeholderIdx).replace(/\/+$/, '');
      if (prefix.length >= 2 && lowerEv.includes(prefix)) continue;
    }
    addMissing(rawPath);
  }

  // 2. HTTP status codes (e.g. HTTP 200 -> matches HTTP/1.1 200, HTTP/2 200, status 200)
  for (const m of sentence.matchAll(/\bHTTP\s*([1-5]\d{2})\b/gi)) {
    const code = m[1];
    const codeRe = new RegExp(`(?:http(?:/[12](?:\\.\\d)?)?\\s+${code}|status\\s*[:=]?\\s*${code})\\b`, 'i');
    if (!codeRe.test(evidence)) {
      addMissing(`HTTP ${code}`);
    }
  }

  // 3. CVEs
  for (const m of sentence.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) {
    if (!lowerEv.includes(m[0].toLowerCase())) {
      addMissing(m[0].toUpperCase());
    }
  }

  // 4. Commit hashes (7-40 hex chars with at least one digit and one a-f letter)
  for (const m of sentence.matchAll(/\b[0-9a-f]{7,40}\b/gi)) {
    const token = m[0];
    if (/[0-9]/.test(token) && /[a-f]/i.test(token)) {
      if (!lowerEv.includes(token.toLowerCase())) {
        addMissing(token);
      }
    }
  }

  // 5. Repo file paths (e.g. runtime/compiler/bean_check.vim) using linear-time tokenization
  for (const m of sentence.matchAll(/\S+/g)) {
    const rawFile = m[0].replace(/^[`"'(\[]+/, '').replace(/[`"'),.;:!?\]}]+$/, '');
    if (!rawFile.includes('/') || rawFile.startsWith('/') || rawFile.includes('://')) continue;
    const segments = rawFile.split('/');
    if (segments.length < 2 || segments.length > 13) continue;
    if (!segments.every((seg) => seg.length > 0 && /^[a-z0-9_.-]+$/i.test(seg))) continue;
    if (!/\.[a-z0-9]{1,8}$/i.test(segments[segments.length - 1])) continue;
    const lowerFile = rawFile.toLowerCase();
    if (matchedEndpointKeys.has(lowerFile)) continue;
    if (lowerEv.includes(lowerFile)) continue;
    if (lowerEv.includes(segments.slice(-2).join('/').toLowerCase())) continue;
    addMissing(rawFile);
  }

  return {
    missingEntities: missing,
    note: missing.length > 0 ? `Not found in pasted ground truth: ${missing.slice(0, 3).join(', ')}.` : '',
  };
}

export function extractDeterministicClaims(
  text: string,
  profile: Profile,
  diff?: string,
  groundTruth?: string,
): Claim[] {
  const sentences = splitProseSentences(text, profile);
  const evidence = [diff, groundTruth].filter((s) => s && s.trim()).join('\n').trim();
  const claims: Claim[] = [];
  const seenIds = new Set<string>();

  for (const item of sentences) {
    const s = item.text;
    const normalized = s.replace(/\s+/g, ' ');
    const id = hashText(s).slice(0, 16);
    if (seenIds.has(id)) continue;

    const gtCheck = checkGroundTruthEntities(normalized, evidence || undefined);
    const diffCheck = checkDiffSupport(normalized, evidence || undefined);
    const hasMetric = /(?:\b\d+(?:\.\d+)?%(?!\w)|\b(?:\d+\s*(?:ms|s|rps|x)|cvss\s*\d+(?:\.\d+)?)\b)/i.test(normalized);
    const hasCveOrSeverity =
      profile === 'finding' &&
      /\b(?:cve-\d{4}-\d{4,7}|cwe-\d+|(?:critical|high)\s+(?:flaw|severity|vulnerability))\b|^(?:affected\s+versions?|severity)\s*:/i.test(normalized);
    const hasHumanAttestation =
      profile === 'finding' &&
      /\b(?:i\s+(?:manually|personally)\s+(?:reviewed|verified|reproduced|tested)|personally\s+reproduced|tested\s+on\s+[a-z0-9._-]+\s+\d|works\s+regardless\s+of\s+whether)\b/i.test(normalized);
    const hasScope = /\b(all services|all endpoints|all api|all customer|entire platform|unauthenticated|zero downtime|zero latency|eliminates|modify or delete|at scale)\b/i.test(normalized);
    const hasExploitImpact =
      profile === 'finding' &&
      /\b(?:(?:remote|arbitrary)\s+(?:shell\s+)?(?:command|code)\s+execution|shell\s+command\s+execution|(?:os\s+)?command\s+injection|rce|remote shell|privilege escalation|account takeover|arbitrary file)\b/i.test(normalized);
    const hasCausal = /\b(reduces|improves|prevents|guarantees|faster than|only check)\b/i.test(normalized);
    const hasSpeculativeCause =
      profile === 'finding' &&
      /\b(?:probably due to|likely caused by|appears to use|presumably)\b/i.test(normalized);
    const hasVerifiableCitation =
      profile === 'finding' &&
      (/\b(?:present\s+since|not\s+been\s+changed\s+since|unchanged\s+since|introduced\s+in)\s+(?:19|20)\d{2}\b/i.test(normalized) ||
        /\b(?:around\s+)?lines?\s+\d+(?:\s*[-–]\s*\d+)?\b/i.test(normalized) ||
        hasFileLineRef(normalized) ||
        hasCommitHash(normalized) ||
        /\bunlike\s+(?:the\s+)?other\b/i.test(normalized));
    const hasFindingRemediation =
      profile === 'finding' && /\b(waf|uuidv4|rbac|quarterly|awareness training)\b/i.test(normalized);

    let category: Claim['category'] | null = null;
    let priority = 99;
    let question = '';
    let suggestions: string[] = [];

    if (gtCheck.missingEntities.length > 0) {
      category = 'assertion';
      priority = 1;
      question = `Not found in your pasted ground truth (${gtCheck.missingEntities.slice(0, 3).join(', ')}). Did you verify "${normalized.slice(0, 70)}..."?`;
      suggestions = [
        'Replace with exact value from ground truth',
        'Cut the unverified detail',
        'Keep as-is with source',
      ];
    } else if (hasMetric || hasCveOrSeverity) {
      category = 'metric';
      priority = diffCheck.mentionedInDiff ? (hasCveOrSeverity ? 1 : 2) : 1;
      if (profile === 'finding' && /cvss/i.test(normalized)) {
        question = 'Was this CVSS score calculated for the verified exploit vector, or did the AI pick a number?';
        suggestions = [
          'Recalculate CVSS for the verified vector',
          'Remove numeric CVSS and state verified severity',
          'Keep CVSS as verified',
        ];
      } else if (profile === 'finding' && /^affected\s+versions?\s*:/i.test(normalized)) {
        question = `Did you verify the exact affected version range and history in "${normalized.slice(0, 75)}..."?`;
        suggestions = [
          'Verified version range in source/git history',
          'Narrow to tested version only',
          'Cut unverified version history',
        ];
      } else if (hasCveOrSeverity) {
        question = `Did you verify this exact CVE/version and severity on the target in "${normalized.slice(0, 70)}..."?`;
        suggestions = [
          'Confirmed exact CVE/version on target',
          'Mark CVE/version as inferred from behavior',
          'Lower or clarify severity',
        ];
      } else {
        question = diffCheck.diffSummaryNote
          ? `${diffCheck.diffSummaryNote} Where does the number in "${normalized.slice(0, 70)}..." come from?`
          : `What is your source or measurement for the number in "${normalized.slice(0, 70)}..."?`;
        suggestions = [
          'Replace with exact observed measurement',
          'Cut the unverified number',
          'Keep as-is with source',
        ];
      }
    } else if (hasHumanAttestation) {
      category = 'assertion';
      priority = 1;
      question = `This claims you personally verified or reproduced the bug ("${normalized.slice(0, 75)}..."). Did you actually run it yourself?`;
      suggestions = [
        'Confirmed: ran PoC myself on this exact build',
        'Update to match the exact environment I tested',
        'Cut unverified reproduction claim',
      ];
    } else if (hasScope || hasExploitImpact) {
      category = 'scope';
      priority = diffCheck.mentionedInDiff ? (hasExploitImpact ? 1 : 2) : 1;
      if (profile === 'finding' && /unauthenticated|modify or delete|all customer/i.test(normalized)) {
        question = `Verify access & impact: did you actually confirm "${normalized.slice(0, 80)}..." during testing?`;
        suggestions = [
          'Narrow to authenticated cross-tenant read only',
          'Note that write/delete methods were not tested',
          'Confirmed as written in testing',
        ];
      } else if (hasExploitImpact) {
        question = `Did you directly demonstrate "${normalized.slice(0, 75)}..." during testing, or is part of it theoretical?`;
        suggestions = [
          'Demonstrated directly in PoC',
          'Note privilege escalation/shell as theoretical next step',
          'Narrow impact to what was actually executed',
        ];
      } else {
        question = diffCheck.diffSummaryNote
          ? `${diffCheck.diffSummaryNote} Why does this apply so broadly?`
          : `Can you back up the broad scope in "${normalized.slice(0, 70)}..."?`;
        suggestions = [
          'Narrow scope to the tested target only',
          'Cut the overclaim',
          'Keep as-is with reason',
        ];
      }
    } else if (hasSpeculativeCause) {
      category = 'causal';
      priority = 2;
      question = `This speculates about the backend stack ("${normalized.slice(0, 70)}..."). Can you confirm it, or should it stay clearly marked as inferred?`;
      suggestions = [
        'Keep clearly marked as inferred from behavior',
        'Confirmed exact backend component',
        'Cut speculative root cause',
      ];
    } else if (hasVerifiableCitation) {
      category = 'assertion';
      priority = 2;
      question = `Did you verify the exact file path, line number, commit hash, or comparison in "${normalized.slice(0, 75)}..." against the repo?`;
      suggestions = [
        'Verified exact reference in source/git log',
        'Remove unverified commit hash or line number',
        'Cut unverified comparison',
      ];
    } else if (hasCausal) {
      category = 'causal';
      priority = 3;
      question = `What evidence backs the causal/comparative claim: "${normalized.slice(0, 75)}..."?`;
      suggestions = [
        'Narrow to observed behavior',
        'Cut this claim',
        'Keep with supporting context',
      ];
    } else if (hasFindingRemediation) {
      category = 'remediation';
      priority = 4;
      question = `Does the client actually need every control in "${normalized.slice(0, 75)}...", or is that generic filler?`;
      suggestions = [
        'Narrow to server-side ownership checks on the affected endpoint',
        'Cut generic compliance/WAF filler',
        'Keep as requested by client',
      ];
    }

    if (category) {
      seenIds.add(id);
      claims.push({
        id,
        text: s,
        category,
        priority,
        question,
        suggestions,
        line: item.line,
        diffMismatch: !diffCheck.mentionedInDiff || gtCheck.missingEntities.length > 0,
        ...(gtCheck.missingEntities.length > 0
          ? { groundTruthMismatch: true, missingEntities: gtCheck.missingEntities }
          : {}),
      });
    }
  }

  claims.sort((a, b) => a.priority - b.priority || a.line - b.line);
  return claims;
}
