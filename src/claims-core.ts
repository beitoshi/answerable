import { parseEvidenceArtifacts, type ParsedEvidence } from './evidence-core.ts';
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

function getFencedCodeRanges(text: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  let pos = 0;
  let fenceChar = '';
  let fenceLen = 0;
  let blockStart = -1;

  while (pos <= text.length) {
    const nl = text.indexOf('\n', pos);
    const lineEnd = nl === -1 ? text.length : nl;
    const line = text.slice(pos, lineEnd);
    const trimmed = line.replace(/^[ \t]+/, '');

    if (fenceChar) {
      let run = 0;
      while (run < trimmed.length && trimmed[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmed.slice(run).trim() === '') {
        ranges.push([blockStart, lineEnd]);
        fenceChar = '';
        fenceLen = 0;
        blockStart = -1;
      }
    } else if (trimmed[0] === '`' || trimmed[0] === '~') {
      let run = 0;
      while (run < trimmed.length && trimmed[run] === trimmed[0]) run += 1;
      if (run >= 3 && !(trimmed[0] === '`' && trimmed.slice(run).includes('`'))) {
        fenceChar = trimmed[0];
        fenceLen = run;
        blockStart = pos;
      }
    }
    if (nl === -1) break;
    pos = nl + 1;
  }
  if (fenceChar && blockStart !== -1) {
    ranges.push([blockStart, text.length]);
  }
  return ranges;
}

function extractAdvisoryCommentItems(text: string, lineStarts: number[]): SentenceItem[] {
  const items: SentenceItem[] = [];
  const fencedRanges = getFencedCodeRanges(text);
  const isFenced = (offset: number) =>
    fencedRanges.some(([start, end]) => offset >= start && offset < end);

  const commentRe = /<!--[\s\S]*?-->/g;
  for (const m of text.matchAll(commentRe)) {
    const comment = m[0];
    if (/answerable/i.test(comment)) continue;
    const baseOffset = m.index ?? 0;
    if (isFenced(baseOffset)) continue;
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

export type CvssSeverity = 'None' | 'Low' | 'Medium' | 'High' | 'Critical';

export function cvssSeverityForScore(score: number): CvssSeverity {
  if (score <= 0) return 'None';
  if (score < 4.0) return 'Low';
  if (score < 7.0) return 'Medium';
  if (score < 9.0) return 'High';
  return 'Critical';
}

export function computeCvss31BaseScore(vector: string): number | null {
  const m = vector.match(/(?:CVSS[:\s]+v?3\.[01][/:]\s*)?((?:[A-Z]{1,2}:[A-Z0-9]+(?:\/[A-Z]{1,2}:[A-Z0-9]+){7,}))/i);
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

const CVSS40_ALLOWED: Record<string, Set<string>> = {
  AV: new Set(['N', 'A', 'L', 'P']),
  AC: new Set(['L', 'H']),
  AT: new Set(['N', 'P']),
  PR: new Set(['N', 'L', 'H']),
  UI: new Set(['N', 'P', 'A']),
  VC: new Set(['H', 'L', 'N']),
  VI: new Set(['H', 'L', 'N']),
  VA: new Set(['H', 'L', 'N']),
  SC: new Set(['H', 'L', 'N']),
  SI: new Set(['H', 'L', 'N']),
  SA: new Set(['H', 'L', 'N']),
};

export function validateCvss40Vector(vector: string, statedScore?: number | null): string | null {
  const m = vector.match(/CVSS[:\s]+v?4\.0[/:]\s*([A-Z0-9:/]+)/i);
  if (!m) return null;
  const parts: Record<string, string> = {};
  for (const pair of m[1].toUpperCase().split('/')) {
    const [k, v] = pair.split(':');
    if (k && v) parts[k] = v;
  }
  const missing: string[] = [];
  const invalid: string[] = [];
  for (const [metric, allowed] of Object.entries(CVSS40_ALLOWED)) {
    const val = parts[metric];
    if (!val) {
      missing.push(metric);
    } else if (!allowed.has(val)) {
      invalid.push(`${metric}:${val}`);
    }
  }
  if (invalid.length > 0) {
    return `CVSS 4.0 mismatch (invalid metric value: ${invalid.join(', ')})`;
  }
  if (missing.length > 0) {
    return `CVSS 4.0 mismatch (missing required metric: ${missing.slice(0, 4).join(', ')})`;
  }
  if (statedScore !== undefined && statedScore !== null && Number.isFinite(statedScore)) {
    if (statedScore < 0 || statedScore > 10) {
      return `CVSS 4.0 mismatch (score ${statedScore} outside 0.0-10.0)`;
    }
    const allNone =
      parts.VC === 'N' &&
      parts.VI === 'N' &&
      parts.VA === 'N' &&
      parts.SC === 'N' &&
      parts.SI === 'N' &&
      parts.SA === 'N';
    if (allNone && statedScore > 0) {
      return `CVSS 4.0 mismatch (stated ${statedScore}, vector has zero impact and scores 0.0)`;
    }
    const isMaxBase =
      parts.AV === 'N' &&
      parts.AC === 'L' &&
      parts.AT === 'N' &&
      parts.PR === 'N' &&
      parts.UI === 'N' &&
      parts.VC === 'H' &&
      parts.VI === 'H' &&
      parts.VA === 'H';
    if (isMaxBase && statedScore < 9.0) {
      return `CVSS 4.0 mismatch (stated ${statedScore}, network unauthenticated high-impact vector scores Critical >= 9.0)`;
    }
  }
  return null;
}

function extractCvss31Vector(text: string): string | null {
  const std = text.match(/CVSS:3\.[01]\/[A-Z0-9:/]+/i);
  if (std) return std[0];
  const spaced = text.match(/CVSS\s+v?3\.[01]\s*[:=]\s*(AV:[NALP](?:\/[A-Z]{1,2}:[A-Z0-9]+){7,})/i);
  if (spaced) return `CVSS:3.1/${spaced[1]}`;
  return null;
}

function extractCvss40Vector(text: string): string | null {
  const std = text.match(/CVSS:4\.0\/[A-Z0-9:/]+/i);
  if (std) return std[0];
  const spaced = text.match(/CVSS\s+v?4\.0\s*[:=]\s*(AV:[NALP](?:\/[A-Z]{1,2}:[A-Z0-9]+){7,})/i);
  if (spaced) return `CVSS:4.0/${spaced[1]}`;
  return null;
}

function extractStatedCvssScore(text: string): number | null {
  // Strip vectors and version labels first so "3.1" or "4.0" is never captured as the score.
  const stripped = text
    .replace(/CVSS:[34]\.\d\/[A-Z0-9:/]+/gi, ' ')
    .replace(/AV:[NALP](?:\/[A-Z]{1,2}:[A-Z0-9]+){4,}/gi, ' ')
    .replace(/\bCVSS\s*(?:v?\s*[34]\.[01])\b/gi, 'CVSS ');
  const m =
    stripped.match(/\bCVSS\s*(?:base\s*)?(?:score\s*)?[:=]?\s*(\d+(?:\.\d+)?)\b/i) ??
    stripped.match(/\b(?:base\s*)?score\s*[:=]\s*(\d+(?:\.\d+)?)\b/i) ??
    (/cvss/i.test(text) ? stripped.match(/\((\d+(?:\.\d+)?)\)/) : null);
  if (!m) return null;
  const val = Number(m[1]);
  return Number.isFinite(val) && val >= 0 && val <= 10 ? val : null;
}

function extractStatedSeverity(text: string): CvssSeverity | null {
  const m =
    text.match(/\bseverity\s*[:=-]\s*(critical|high|medium|low|none)\b/i) ??
    text.match(/\b(critical|high|medium|low)\s*[-\s]+severity\b/i);
  if (!m) return null;
  const raw = m[1].toLowerCase();
  if (raw === 'critical') return 'Critical';
  if (raw === 'high') return 'High';
  if (raw === 'medium') return 'Medium';
  if (raw === 'low') return 'Low';
  return 'None';
}

interface CweEntry {
  name: string;
  allow: RegExp;
  conflict: RegExp;
}

const KNOWN_CWES: Record<string, CweEntry> = {
  '22': { name: 'Path Traversal', allow: /path\s+traversal|directory\s+traversal|lfi|local\s+file|zip\s*slip/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|ssrf|csrf)\b/i },
  '78': { name: 'OS Command Injection', allow: /command\s+injection|rce|shell\s+command|os\s+command/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|csrf)\b/i },
  '79': { name: 'Cross-Site Scripting (XSS)', allow: /cross-site\s+scripting|xss|script\s+injection/i, conflict: /\b(?:sql\s+injection|sqli|os\s+command\s+injection|ssrf|path\s+traversal)\b/i },
  '89': { name: 'SQL Injection', allow: /sql\s+injection|sqli/i, conflict: /\b(?:cross-site\s+scripting|xss|os\s+command\s+injection|ssrf|csrf|path\s+traversal)\b/i },
  '94': { name: 'Code Injection', allow: /code\s+injection|eval|template\s+injection|ssti|rce/i, conflict: /\b(?:cross-site\s+scripting|xss|sql\s+injection|sqli)\b/i },
  '200': { name: 'Exposure of Sensitive Information', allow: /information\s+(?:exposure|disclosure)|sensitive\s+data|data\s+leak/i, conflict: /\b(?:sql\s+injection|sqli|os\s+command\s+injection|rce)\b/i },
  '287': { name: 'Improper Authentication', allow: /authentication|auth\s+bypass|mfa|login|session/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss)\b/i },
  '352': { name: 'Cross-Site Request Forgery (CSRF)', allow: /csrf|cross-site\s+request\s+forgery/i, conflict: /\b(?:sql\s+injection|sqli|ssrf|path\s+traversal)\b/i },
  '434': { name: 'Unrestricted Upload of File with Dangerous Type', allow: /file\s+upload|upload/i, conflict: /\b(?:sql\s+injection|sqli|csrf)\b/i },
  '502': { name: 'Deserialization of Untrusted Data', allow: /deserialization|unserialize|pickle|gadget/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|csrf)\b/i },
  '601': { name: 'Open Redirect', allow: /open\s+redirect|unvalidated\s+redirect/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|ssrf)\b/i },
  '611': { name: 'XML External Entity (XXE)', allow: /xxe|xml\s+external\s+entity/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|csrf)\b/i },
  '639': { name: 'Authorization Bypass Through User-Controlled Key (IDOR)', allow: /idor|insecure\s+direct\s+object|tenant|bola|authorization/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|xxe)\b/i },
  '798': { name: 'Hard-coded Credentials', allow: /hard[- ]?coded|embedded\s+(?:secret|credential|password|key)/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|csrf)\b/i },
  '862': { name: 'Missing Authorization', allow: /authorization|access\s+control|missing\s+auth|idor/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss)\b/i },
  '863': { name: 'Incorrect Authorization', allow: /authorization|access\s+control|privilege|idor/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss)\b/i },
  '918': { name: 'Server-Side Request Forgery (SSRF)', allow: /ssrf|server-side\s+request\s+forgery/i, conflict: /\b(?:sql\s+injection|sqli|cross-site\s+scripting|xss|csrf)\b/i },
};

const OWASP_2021_MAP: Record<string, { name: string; allow: RegExp }> = {
  '01': { name: 'Broken Access Control', allow: /access\s+control|idor|authorization|privilege/i },
  '02': { name: 'Cryptographic Failures', allow: /crypto|tls|ssl|hash|encrypt|plaintext|cipher|secret/i },
  '03': { name: 'Injection', allow: /injection|sqli|xss|command|ldap|ssti|xxe/i },
  '04': { name: 'Insecure Design', allow: /insecure\s+design|business\s+logic|threat\s+model|design/i },
  '05': { name: 'Security Misconfiguration', allow: /misconfig|default|header|cors|debug|directory\s+listing/i },
  '06': { name: 'Vulnerable and Outdated Components', allow: /outdated|vulnerable\s+component|dependency|cve|version/i },
  '07': { name: 'Identification and Authentication Failures', allow: /auth|session|password|mfa|credential|brute/i },
  '08': { name: 'Software and Data Integrity Failures', allow: /integrity|deserializ|supply\s+chain|signature|unsigned|ci\/cd/i },
  '09': { name: 'Security Logging and Monitoring Failures', allow: /log|monitor|audit|alert/i },
  '10': { name: 'Server-Side Request Forgery (SSRF)', allow: /ssrf|server-side\s+request/i },
};

function checkCweAndOwaspMismatches(sentence: string, addMissing: (msg: string) => void): void {
  for (const m of sentence.matchAll(/\bCWE-(\d+)\b/gi)) {
    const id = m[1];
    const entry = KNOWN_CWES[id];
    if (!entry) continue;
    const conflict = sentence.match(entry.conflict);
    if (conflict && !entry.allow.test(sentence)) {
      addMissing(`CWE mismatch (CWE-${id} is ${entry.name}, not ${conflict[0]})`);
    }
  }

  for (const m of sentence.matchAll(/\bOWASP\s+(A(\d{1,2}):(\d{4}))(?:\s*\(([^)]+)\)|\s*[-:]\s*([^.,;\n]+))?/gi)) {
    const code = m[1].toUpperCase();
    const num = Number(m[2]);
    const padded = String(num).padStart(2, '0');
    const year = m[3];
    const label = (m[4] || m[5] || '').trim();
    if (num < 1 || num > 10) {
      addMissing(`OWASP mismatch (${code} is out of range; Top 10 uses A01-A10)`);
      continue;
    }
    if (year === '2021' && label) {
      const expected = OWASP_2021_MAP[padded];
      if (expected && !expected.allow.test(label)) {
        addMissing(`OWASP mismatch (${code} is ${expected.name}, not ${label})`);
      }
    }
  }

  for (const m of sentence.matchAll(/\b(API(\d{1,2}):2023)\b/gi)) {
    const num = Number(m[2]);
    if (num < 1 || num > 10) {
      addMissing(`OWASP mismatch (${m[1].toUpperCase()} is out of range; API Top 10 uses API1-API10)`);
    }
  }
}

function isUuidOrMd5Token(sentence: string, offset: number, token: string): boolean {
  const before = offset > 0 ? sentence[offset - 1] : '';
  const after = offset + token.length < sentence.length ? sentence[offset + token.length] : '';
  // UUID segments are bounded by '-'
  if (before === '-' || after === '-') return true;
  // 32-char hex strings are typically MD5/NTLM hashes unless explicitly labeled as a commit
  if (token.length === 32) {
    const context = sentence.slice(Math.max(0, offset - 20), offset);
    if (!/\bcommit\b/i.test(context)) return true;
  }
  return false;
}

function hasCommitHash(text: string): boolean {
  for (const m of text.matchAll(/\b[0-9a-f]{7,40}\b/gi)) {
    const token = m[0];
    if (!/[0-9]/.test(token) || !/[a-f]/i.test(token)) continue;
    if (isUuidOrMd5Token(text, m.index ?? 0, token)) continue;
    return true;
  }
  return false;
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
  const cleanRaw = templatePath.toLowerCase().split('?')[0];
  if (evidenceLower.includes(cleanRaw)) return true;
  let clean = cleanRaw;
  try {
    clean = decodeURIComponent(cleanRaw);
  } catch {
    clean = cleanRaw;
  }
  if (clean !== cleanRaw && evidenceLower.includes(clean)) return true;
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
  parsedEvidence?: ParsedEvidence,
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

  // 0a. Deterministic CVSS 3.0/3.1 vector vs stated score & severity alignment
  const cvss31Vec = extractCvss31Vector(sentence);
  const cvss40Vec = extractCvss40Vector(sentence);
  const statedScore = extractStatedCvssScore(sentence);
  const statedSeverity = extractStatedSeverity(sentence);

  if (cvss31Vec) {
    const computed = computeCvss31BaseScore(cvss31Vec);
    if (computed !== null) {
      if (statedScore !== null && Math.abs(computed - statedScore) > 0.1) {
        addMissing(`CVSS mismatch (stated ${statedScore}, vector computes to ${computed.toFixed(1)})`);
      }
      const expectedSeverity = cvssSeverityForScore(computed);
      if (statedSeverity && statedSeverity !== expectedSeverity) {
        addMissing(`CVSS severity mismatch (labeled ${statedSeverity}, score ${computed.toFixed(1)} is ${expectedSeverity})`);
      }
    }
  } else if (cvss40Vec) {
    const cvss40Err = validateCvss40Vector(cvss40Vec, statedScore);
    if (cvss40Err) {
      addMissing(cvss40Err);
    }
  } else if (statedScore !== null && statedSeverity) {
    const expectedSeverity = cvssSeverityForScore(statedScore);
    if (statedSeverity !== expectedSeverity) {
      addMissing(`CVSS severity mismatch (labeled ${statedSeverity}, score ${statedScore.toFixed(1)} is ${expectedSeverity})`);
    }
  }

  // 0b. Offline CWE & OWASP Top 10 semantic consistency checks
  checkCweAndOwaspMismatches(sentence, addMissing);

  const evidence = parsedEvidence?.normalizedText ?? '';
  if (!evidence.trim()) {
    return {
      missingEntities: missing,
      note: missing.length > 0 ? missing.join('; ') : '',
    };
  }
  const lowerEv = evidence.toLowerCase();
  const matchedEndpointKeys = new Set<string>();
  const sentencePaths: string[] = [];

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
        const paramRe = new RegExp(`(?:[?&]|\\b)${escapeRegExp(param)}(?:=|\\b)`, 'i');
        if (!paramRe.test(evidence)) {
          addMissing(`?${param}`);
        }
      }
    }
    if (parsed.pathname && parsed.pathname.length > 1) {
      matchedEndpointKeys.add(parsed.pathname.toLowerCase().replace(/^\/+/, ''));
      sentencePaths.push(parsed.pathname);
    }
  }

  // 1b. API endpoints / URL paths (segment-by-segment placeholder matching)
  for (const m of sentence.matchAll(/(?:^|[\s(`"'])(\/[a-z0-9_.-]+(?:\/[a-z0-9_.{}:<>-]+)+)/gi)) {
    const rawPath = m[1].replace(/[.,;:!?)'"]+$/, '');
    if (rawPath.startsWith('//')) continue;
    const lowerPath = rawPath.toLowerCase();
    if (/^\/[a-z]+\s/.test(rawPath)) continue;
    matchedEndpointKeys.add(lowerPath.replace(/^\/+/, ''));
    sentencePaths.push(rawPath);

    if (matchesTemplatePath(rawPath, lowerEv)) continue;
    addMissing(rawPath);
  }

  // 2. HTTP status codes (supports HTTP 200, HTTP/1.1 204, status 403, status code 422, 429 Too Many Requests, etc.)
  for (const m of sentence.matchAll(/\b(?:HTTP\s*([1-5]\d{2})|status(?:\s+code)?\s*[:=]?\s*([1-5]\d{2})|([1-5]\d{2})\s+(?:OK|Created|No Content|Moved Permanently|Moved|Found|Bad Request|Unauthorized|Forbidden|Not Found|Unprocessable Entity|Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout))\b/gi)) {
    const code = m[1] || m[2] || m[3];
    const codeRe = new RegExp(
      `(?:http(?:/[12](?:\\.\\d)?)?\\s+${code}\\b|status(?:\\s+code)?\\s*[:=]?\\s*${code}\\b|\\b${code}\\s+(?:OK|Created|Accepted|No Content|Moved Permanently|Moved|Found|Not Modified|Bad Request|Unauthorized|Forbidden|Not Found|Method Not Allowed|Conflict|Unprocessable Entity|Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)\\b)`,
      'i',
    );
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

  // 4. Commit hashes (7-40 hex chars; skip UUID segments and unlabeled 32-char MD5/NTLM hashes)
  for (const m of sentence.matchAll(/\b[0-9a-f]{7,40}\b/gi)) {
    const token = m[0];
    if (/[0-9]/.test(token) && /[a-f]/i.test(token)) {
      if (isUuidOrMd5Token(sentence, m.index ?? 0, token)) continue;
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

  // 8. Correlated unauthenticated-claim vs auth-header contradiction check
  const exchanges = parsedEvidence?.exchanges ?? [];
  if (
    profile === 'finding' &&
    exchanges.length > 0 &&
    /\b(?:unauthenticated|without\s+authentication|no\s+authentication\s+required|anonymous\s+(?:attacker|user))\b/i.test(sentence)
  ) {
    const matchingExchanges =
      sentencePaths.length > 0
        ? exchanges.filter((ex) =>
            sentencePaths.some((sp) => matchesTemplatePath(sp, ex.path.toLowerCase())),
          )
        : exchanges.length >= 1 && exchanges.length <= 3
          ? exchanges
          : [];
    if (matchingExchanges.length > 0 && matchingExchanges.every((ex) => ex.hasAuthHeader)) {
      const headers = [...new Set(matchingExchanges.flatMap((ex) => ex.authHeaders))];
      addMissing(
        `Auth mismatch (draft claims unauthenticated, but evidence request sent ${headers.join('/')})`,
      );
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
  const parsedEvidence = evidence ? parseEvidenceArtifacts(evidence) : undefined;
  const claims: Claim[] = [];
  const seenIds = new Set<string>();

  for (const item of sentences) {
    const s = item.text;
    const normalized = s.replace(/\s+/g, ' ');
    const id = hashText(s).slice(0, 16);
    if (seenIds.has(id)) continue;

    const gtCheck = checkGroundTruthEntities(normalized, parsedEvidence, profile);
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
      /\b(?:i\s+(?:manually|personally)\s+(?:reviewed|verified|reproduced|tested)|personally\s+reproduced|tested\s+on\s+[a-z0-9._-]+\s+\d|works\s+regardless\s+of\s+whether|we\s+(?:manually\s+|personally\s+)?(?:verified|confirmed|reproduced|validated)|testing\s+confirmed|assessment\s+team\s+(?:verified|confirmed|validated))\b/i.test(normalized);
    const hasVagueCitation =
      /\b(?:according to industry reports|benchmarks show|studies show|in our testing|internal telemetry confirms)\b/i.test(normalized);
    const hasScope = /\b(all services|all microservices|all endpoints|all api|all customer|entire platform|unauthenticated|zero downtime|zero latency|eliminates|modify or delete|at scale|100%\s+backwards?\s+compatible)\b/i.test(normalized);
    const hasExploitImpact =
      profile === 'finding' &&
      /\b(?:(?:remote|arbitrary)\s+(?:shell\s+)?(?:command|code)\s+execution|shell\s+command\s+execution|(?:os\s+)?command\s+injection|rce|remote shell|privilege escalation|account takeover|arbitrary file|sql\s+injection|sqli|dcsync|domain\s+admin|golden\s+ticket|ssrf|mfa\s+bypass|auth(?:entication)?\s+bypass|stored\s+xss|xxe|container\s+escape|cross-tenant\s+(?:read|write|access)|read\s+tenant\s+[a-z0-9_-]+['’]s|ntlm\s+relay|relaying\s+a\s+machine\s+account|offline\s+cracking|cracked\s+(?:[a-z]+\s+){0,2}passwords?|cluster-admin|anonymous\s+requests?|without\s+credentials|app-private\s+files?|physical\s+extraction|exported\s+plaintext|plaintext\s+(?:cached\s+)?pii|default\s+(?:[a-z]+\s+)?credentials?|unsalted\s+(?:md5|sha-?1))\b/i.test(normalized);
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
      const firstIssue = gtCheck.missingEntities[0];
      const isAuthMismatch = /^Auth mismatch\b/i.test(firstIssue);
      const isMetadataMismatch = /^(?:CVSS|CWE|OWASP)\b/i.test(firstIssue);
      question = isAuthMismatch
        ? `${firstIssue}. Verify whether this endpoint actually requires authentication in "${normalized.slice(0, 70)}...".`
        : isMetadataMismatch
          ? `${firstIssue}. Verify this security metadata in "${normalized.slice(0, 70)}...".`
          : `Not found in your pasted ground truth (${gtCheck.missingEntities.slice(0, 3).join(', ')}). Did you verify "${normalized.slice(0, 70)}..."?`;
      suggestions = isAuthMismatch
        ? [
            'Narrow to authenticated access only',
            'Attach an unauthenticated PoC request',
            'Cut the unverified claim',
          ]
        : [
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

  // Document-level multi-line CVSS cross-check (e.g. CVSS Score on line 1, CVSS Vector on line 2)
  if (profile === 'finding' && !claims.some((c) => c.missingEntities?.some((e) => e.startsWith('CVSS')))) {
    const docVec31 = extractCvss31Vector(text);
    const docVec40 = extractCvss40Vector(text);
    const docScore = extractStatedCvssScore(text);
    const docSeverity = extractStatedSeverity(text);
    let docMismatch: string | null = null;
    if (docVec31) {
      const computed = computeCvss31BaseScore(docVec31);
      if (computed !== null) {
        if (docScore !== null && Math.abs(computed - docScore) > 0.1) {
          docMismatch = `CVSS mismatch (stated ${docScore}, vector computes to ${computed.toFixed(1)})`;
        } else if (docSeverity && docSeverity !== cvssSeverityForScore(computed)) {
          docMismatch = `CVSS severity mismatch (labeled ${docSeverity}, score ${computed.toFixed(1)} is ${cvssSeverityForScore(computed)})`;
        }
      }
    } else if (docVec40) {
      docMismatch = validateCvss40Vector(docVec40, docScore);
    }
    if (docMismatch) {
      const vecRaw = docVec31 ?? docVec40 ?? '';
      const anchor = sentences.find((s) => s.text.includes('CVSS')) ?? sentences[0];
      if (anchor) {
        const id = hashText(`doc-cvss:${vecRaw}:${docMismatch}`).slice(0, 16);
        if (!seenIds.has(id)) {
          seenIds.add(id);
          claims.push({
            id,
            text: anchor.text,
            category: 'assertion',
            priority: 1,
            question: `${docMismatch}. Verify the CVSS vector, score, and severity label across the finding metadata.`,
            suggestions: [
              'Recalculate CVSS for the verified vector',
              'Update severity label to match CVSS score',
              'Keep CVSS as verified',
            ],
            line: anchor.line,
            offset: anchor.offset,
            diffMismatch: true,
            groundTruthMismatch: true,
            missingEntities: [docMismatch],
          });
        }
      }
    }
  }

  claims.sort((a, b) => a.priority - b.priority || a.line - b.line);
  return claims;
}
