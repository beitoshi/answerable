import { hashText, maskNonProse, offsetToLineCol } from './parser.ts';
import type { Claim, Mode, Profile } from './types.ts';

interface SentenceItem {
  text: string;
  offset: number;
  line: number;
}

const HEADING_RE = /^#{1,6}\s+/;
const LIST_ITEM_RE = /^\s*(?:[-*+]|\d+\.)\s+/;
const LABEL_LINE_RE = /^(?:\*{1,2})?\/?[A-Z][A-Za-z0-9 /_-]{1,24}\/?(?:\*{1,2})?:\s/;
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
    if (
      HEADING_RE.test(raw) &&
      !/\b(?:cvss|high|critical|medium|low|cve-\d{4}-\d+|cwe-\d+)\b|\b\d+%|\/[a-z0-9_.-]+\/[a-z0-9_.{}/-]+/i.test(raw)
    ) {
      return;
    }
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
    const strippedForLabel = trimmed.replace(/^\*{1,2}/, '');
    const isLabel = LABEL_LINE_RE.test(trimmed) || LABEL_LINE_RE.test(strippedForLabel);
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

/**
 * Caps claims for UI/mode while NEVER dropping Priority 1 ground-truth or diff mismatches.
 */
export function capClaimsForMode(
  claims: Claim[],
  mode: Mode,
): { claims: Claim[]; truncatedCount: number } {
  const cap = capForMode(mode);
  const pinned: Claim[] = [];
  const rest: Claim[] = [];
  for (const c of claims) {
    if (c.groundTruthMismatch || c.diffMismatch) {
      pinned.push(c);
    } else {
      rest.push(c);
    }
  }
  const remainingSlots = Math.max(0, cap - pinned.length);
  const kept = [...pinned, ...rest.slice(0, remainingSlots)];
  const truncatedCount = Math.max(0, claims.length - kept.length);
  return { claims: kept, truncatedCount };
}

function extractDiffFileNames(diff: string): string[] {
  const files = new Set<string>();
  for (const m of diff.matchAll(/^diff --git a\/\S+ b\/([^\s]+)/gm)) {
    if (m[1] && m[1] !== '/dev/null') files.add(m[1]);
  }
  if (files.size === 0) {
    for (const m of diff.matchAll(/^\+\+\+\s+(?:b\/)?([^\s]+)/gm)) {
      if (m[1] && m[1] !== '/dev/null') files.add(m[1]);
    }
  }
  return [...files];
}

function diffHasBenchmarkEvidence(diff: string): boolean {
  const lower = diff.toLowerCase();
  const files = extractDiffFileNames(diff);
  if (files.some((f) => /(?:^|\/)(?:bench|benchmark|perf|load[-_]?test)[^/]*$/i.test(f))) {
    return true;
  }
  // Require real benchmark/timing markers; ignore comment lines containing TODO/FIXME notes.
  const codeLines = lower
    .split('\n')
    .filter((line) => !/^[+-]?\s*(?:\/\/|#|\*|\/\*)/.test(line) || (!/\b(?:todo|fixme)\b/i.test(line) && /\b(?:benchmark|load[-_\s]?test)\b/i.test(line)))
    .join('\n');
  return /(?:^|[^a-z])(?:benchmarks?|bench|performance\.now\s*\(|hyperfine|autocannon|wrk|k6|b\.n|load[-_\s]?tests?|p(?:50|95|99)_latency)(?:$|[^a-z])|\b\d+(?:\.\d+)?\s*ms\b/.test(
    codeLines,
  );
}

function checkDiffSupport(sentence: string, diff?: string): { mentionedInDiff: boolean; diffSummaryNote: string } {
  if (!diff || !diff.trim()) {
    return { mentionedInDiff: true, diffSummaryNote: '' };
  }
  const hasBenchmark = diffHasBenchmarkEvidence(diff);
  const claimsPerfMetric =
    /(?:\b\d+(?:\.\d+)?%(?!\w)|\b(?:\d+(?:\.\d+)?\s*(?:ms|rps|x)|latency|throughput|faster|slower|twofold|threefold|in half|times faster|memory|cpu)\b)/i.test(
      sentence,
    );
  if (claimsPerfMetric && !hasBenchmark) {
    return {
      mentionedInDiff: false,
      diffSummaryNote: 'The git diff has no benchmark or timing test.',
    };
  }
  if (/\b(all services|all microservices|all endpoints|all api|entire platform|every service|100%\s+backwards?\s+compatible|every)\b/i.test(sentence)) {
    const fileMatches = extractDiffFileNames(diff);
    if (fileMatches.length > 0 && fileMatches.length <= 3) {
      return {
        mentionedInDiff: false,
        diffSummaryNote: `The diff only touches ${fileMatches.join(', ')}.`,
      };
    }
  }
  return { mentionedInDiff: true, diffSummaryNote: '' };
}

function roundUpCvss(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function computeCvss31BaseScore(vector: string): number | null {
  const m = vector.match(/CVSS:3\.[01]\/([A-Z:/]+)/i);
  if (!m) return null;
  const parts: Record<string, string> = {};
  for (const pair of m[1].toUpperCase().split('/')) {
    const [k, v] = pair.split(':');
    if (k && v) parts[k] = v;
  }
  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };
  const s = parts.S;
  if (s !== 'U' && s !== 'C') return null;
  const prMap: Record<string, number> =
    s === 'U'
      ? { N: 0.85, L: 0.62, H: 0.27 }
      : { N: 0.85, L: 0.68, H: 0.5 };
  const av = avMap[parts.AV];
  const ac = acMap[parts.AC];
  const pr = prMap[parts.PR];
  const ui = uiMap[parts.UI];
  const c = ciaMap[parts.C];
  const i = ciaMap[parts.I];
  const a = ciaMap[parts.A];
  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    s === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = s === 'U' ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  return roundUpCvss(raw);
}

function hasCommitHash(text: string): boolean {
  const matches = text.match(/\b[0-9a-f]{7,40}\b/gi);
  if (!matches) return false;
  return matches.some((token) => /[0-9]/.test(token) && /[a-f]/i.test(token));
}

function isHostOrIpPort(filePart: string, linePart: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(filePart)) return true;
  const port = Number(linePart);
  if (/\.(?:internal|local|corp|lan|example|com|net|org|io|dev|prod|staging)$/i.test(filePart)) {
    return true;
  }
  if (port > 10000 && !filePart.includes('/')) return true;
  return false;
}

function hasFileLineRef(text: string): boolean {
  for (const m of text.matchAll(/\S+/g)) {
    const token = m[0].replace(/^[`"'(\[]+/, '').replace(/[`"'),.;!?\]}]+$/, '');
    const colonIdx = token.lastIndexOf(':');
    if (colonIdx <= 2 || colonIdx === token.length - 1) continue;
    const linePart = token.slice(colonIdx + 1);
    if (!/^\d+$/.test(linePart)) continue;
    const filePart = token.slice(0, colonIdx);
    if (isHostOrIpPort(filePart, linePart)) continue;
    const dotIdx = filePart.lastIndexOf('.');
    if (dotIdx <= 0 || dotIdx === filePart.length - 1) continue;
    const ext = filePart.slice(dotIdx + 1);
    if (!/^[a-z0-9]{1,8}$/i.test(ext)) continue;
    if (/^[a-z0-9_./-]+$/i.test(filePart)) return true;
  }
  return false;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function matchesTemplatePath(templatePath: string, evidenceLower: string): boolean {
  const clean = templatePath.toLowerCase().split('?')[0];
  if (evidenceLower.includes(clean)) return true;
  const segments = clean.split('/').filter(Boolean);
  if (segments.length < 2) return false;
  const hasPlaceholder = segments.some((seg) => /^\{.+\}$|^<.+>$|^:[a-z0-9_]+$/i.test(seg));
  if (!hasPlaceholder) return false;
  const regexStr =
    '/' +
    segments
      .map((seg) => (/^\{.+\}$|^<.+>$|^:[a-z0-9_]+$/i.test(seg) ? '[^/\\s?#]+' : escapeRegExp(seg)))
      .join('/');
  try {
    return new RegExp(regexStr, 'i').test(evidenceLower);
  } catch {
    return false;
  }
}

function checkGroundTruthEntities(
  sentence: string,
  evidence?: string,
  profile: Profile = 'finding',
): { missingEntities: string[]; note: string } {
  const missing: string[] = [];
  const seen = new Set<string>();
  const addMissing = (entity: string) => {
    const key = entity.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      missing.push(entity);
    }
  };

  // 0. Deterministic CVSS 3.1 vector vs stated numeric score math check
  const cvssVecMatch = sentence.match(/CVSS:3\.[01]\/[A-Z0-9:/]+/i);
  const cvssScoreMatch = sentence.match(/\bCVSS(?:\s*3\.[01])?\s*(?:score\s*[:=]?\s*)?(\d+(?:\.\d+)?)\b/i);
  if (cvssVecMatch && cvssScoreMatch) {
    const computed = computeCvss31BaseScore(cvssVecMatch[0]);
    const stated = Number(cvssScoreMatch[1]);
    if (computed !== null && Number.isFinite(stated) && Math.abs(computed - stated) > 0.1) {
      addMissing(`CVSS mismatch (stated ${stated}, vector computes to ${computed.toFixed(1)})`);
    }
  }

  if (!evidence || !evidence.trim()) {
    return {
      missingEntities: missing,
      note: missing.length > 0 ? missing.join('; ') : '',
    };
  }
  const lowerEv = evidence.toLowerCase();
  const matchedEndpointKeys = new Set<string>();

  // 1a. Full URLs (host, port, path, and query param names)
  for (const m of sentence.matchAll(/https?:\/\/[^\s)`"'>\]]+/gi)) {
    const rawUrl = m[0].replace(/[.,;:!?)'"]+$/, '');
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    if (!lowerEv.includes(rawUrl.toLowerCase())) {
      const hostPort = parsed.host.toLowerCase();
      if (!lowerEv.includes(hostPort)) {
        addMissing(parsed.host);
      }
      if (parsed.pathname && parsed.pathname.length > 1 && !matchesTemplatePath(parsed.pathname, lowerEv)) {
        addMissing(parsed.pathname);
      }
      for (const param of parsed.searchParams.keys()) {
        if (!lowerEv.includes(param.toLowerCase())) {
          addMissing(`?${param}`);
        }
      }
    }
    if (parsed.pathname && parsed.pathname.length > 1) {
      matchedEndpointKeys.add(parsed.pathname.toLowerCase().replace(/^\/+/, ''));
    }
  }

  // 1b. API endpoints / URL paths (segment-by-segment placeholder matching)
  for (const m of sentence.matchAll(/(?:^|[\s(`"'])(\/[a-z0-9_.-]+(?:\/[a-z0-9_.{}:<>-]+)+)/gi)) {
    const rawPath = m[1].replace(/[.,;:!?)'"]+$/, '');
    if (rawPath.startsWith('//')) continue;
    const lowerPath = rawPath.toLowerCase();
    if (/^\/[a-z]+\s/.test(rawPath)) continue;
    matchedEndpointKeys.add(lowerPath.replace(/^\/+/, ''));

    if (matchesTemplatePath(rawPath, lowerEv)) continue;
    addMissing(rawPath);
  }

  // 2. HTTP status codes (supports HTTP 200, HTTP/1.1 204, status 403, 204 No Content, 403 Forbidden)
  for (const m of sentence.matchAll(/\b(?:HTTP\s*([1-5]\d{2})|([1-5]\d{2})\s+(?:OK|Created|No Content|Moved|Found|Bad Request|Unauthorized|Forbidden|Not Found|Internal Server Error|Bad Gateway|Service Unavailable))\b/gi)) {
    const code = m[1] || m[2];
    const codeRe = new RegExp(`(?:http(?:/[12](?:\\.\\d)?)?\\s+${code}|status\\s*[:=]?\\s*${code}|\\b${code}\\s+[A-Za-z])`, 'i');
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

  // 6. IPv4:port tokens (e.g. 10.0.1.50:6379)
  for (const m of sentence.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b/g)) {
    if (!lowerEv.includes(m[0].toLowerCase())) {
      addMissing(m[0]);
    }
  }

  // 7. PR-specific backticked bare filenames, CLI flags, and UPPER_SNAKE env vars
  if (profile === 'pr') {
    for (const m of sentence.matchAll(/`([^`\n]+)`/g)) {
      const inner = m[1].trim();
      if (/^[a-z0-9_.-]+\.(?:ts|tsx|js|jsx|mjs|cjs|go|py|rs|java|rb|sh|yml|yaml|json|md|sql|c|h|cpp)$/i.test(inner)) {
        if (!lowerEv.includes(inner.toLowerCase())) addMissing(inner);
      } else if (/^--[a-z][a-z0-9-]{2,}$/i.test(inner)) {
        if (!lowerEv.includes(inner.toLowerCase())) addMissing(inner);
      } else if (/^[A-Z][A-Z0-9]*_[A-Z0-9_]{2,}$/.test(inner)) {
        if (!lowerEv.includes(inner.toLowerCase())) addMissing(inner);
      }
    }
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

    const gtCheck = checkGroundTruthEntities(normalized, evidence || undefined, profile);
    const diffCheck = checkDiffSupport(normalized, diff || undefined);
    const metricSanitized = normalized
      .replace(/\b[1-5]00s\b/gi, '')
      .replace(/\b(?:19|20)\d0s\b/g, '');
    const hasMetric =
      /(?:\b\d+(?:\.\d+)?%(?!\w)|\$[\d,.]+[KMBkmb]?|\b(?:\d+(?:\.\d+)?\s*(?:ms|rps|qps|tps|x|kb|mb|gb|tb)|\d+(?:\.\d+)?\s+s|99\.9\d*|twofold|threefold|times faster|in half|cvss\s*\d+(?:\.\d+)?)\b)/i.test(
        metricSanitized,
      );
    const hasCveOrSeverity =
      profile === 'finding' &&
      /\b(?:cve-\d{4}-\d{4,7}|cwe-\d+|(?:critical|high)\s+(?:flaw|severity|vulnerability))\b|^(?:affected\s+versions?|severity)\s*:/i.test(normalized);
    const hasHumanAttestation =
      (profile === 'finding' || profile === 'pr' || profile === 'adr') &&
      /\b(?:i\s+(?:manually|personally)\s+(?:reviewed|verified|reproduced|tested)|personally\s+reproduced|tested\s+on\s+[a-z0-9._-]+\s+\d|works\s+regardless\s+of\s+whether)\b/i.test(normalized);
    const hasVagueCitation =
      /\b(?:according to industry reports|benchmarks show|studies show|in our testing|internal telemetry confirms)\b/i.test(normalized);
    const hasScope = /\b(all services|all microservices|all endpoints|all api|all customer|entire platform|unauthenticated|zero downtime|zero latency|eliminates|modify or delete|at scale|100%\s+backwards?\s+compatible)\b/i.test(normalized);
    const hasExploitImpact =
      profile === 'finding' &&
      /\b(?:(?:remote|arbitrary)\s+(?:shell\s+)?(?:command|code)\s+execution|shell\s+command\s+execution|(?:os\s+)?command\s+injection|rce|remote shell|privilege escalation|account takeover|arbitrary file)\b/i.test(normalized);
    const hasCausal = /\b(reduces|improves|prevents|cuts\s+.+\s+(?:latency|memory|cpu|time|cost|in half)|halves|doubles|speeds up|faster than|only check)\b/i.test(normalized);
    const hasSpeculativeCause =
      profile === 'finding' &&
      /\b(?:probably due to|likely caused by|appears to use|presumably)\b/i.test(normalized);
    const hasVerifiableCitation =
      (profile === 'finding' || profile === 'pr' || profile === 'adr') &&
      (/\b(?:present\s+since|not\s+been\s+changed\s+since|unchanged\s+since|introduced\s+in)\s+(?:19|20)\d{2}\b/i.test(normalized) ||
        /\b(?:around\s+)?lines?\s+\d+(?:\s*[-–]\s*\d+)?\b/i.test(normalized) ||
        hasFileLineRef(normalized) ||
        hasCommitHash(normalized) ||
        /\bunlike\s+(?:the\s+)?other\b/i.test(normalized));
    const hasFindingRemediation =
      profile === 'finding' && /\b(waf|uuidv4|rbac|quarterly|awareness training)\b/i.test(normalized);
    const isIdorContext = /\b(?:idor|tenant|invoice|ownership|cross-tenant|object reference)\b/i.test(text);

    let category: Claim['category'] | null = null;
    let priority = 99;
    let question = '';
    let suggestions: string[] = [];

    if (gtCheck.missingEntities.length > 0) {
      category = 'assertion';
      priority = 1;
      const isCvssMath = gtCheck.missingEntities[0].startsWith('CVSS mismatch');
      question = isCvssMath
        ? `${gtCheck.missingEntities[0]}. Verify the CVSS vector and score in "${normalized.slice(0, 70)}...".`
        : `Not found in your pasted ground truth (${gtCheck.missingEntities.slice(0, 3).join(', ')}). Did you verify "${normalized.slice(0, 70)}..."?`;
      suggestions = [
        'Replace with exact value from ground truth',
        'Cut the unverified detail',
        'Keep as-is with source',
      ];
    } else if (hasVagueCitation) {
      category = 'assertion';
      priority = 1;
      question = `Vague citation without a named source in "${normalized.slice(0, 70)}...". Which report, benchmark, or run backs this?`;
      suggestions = [
        'Replace with named source and date',
        'Cut the unattributed citation',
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
        suggestions = isIdorContext
          ? [
              'Narrow to authenticated cross-tenant read only',
              'Note that write/delete methods were not tested',
              'Confirmed as written in testing',
            ]
          : [
              'Narrow impact to what was actually demonstrated',
              'Cut the unverified impact claim',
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
      suggestions = isIdorContext
        ? [
            'Narrow to server-side ownership checks on the affected endpoint',
            'Cut generic compliance/WAF filler',
            'Keep as requested by client',
          ]
        : [
            'Narrow remediation to the root cause fix',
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
        offset: item.offset,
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
