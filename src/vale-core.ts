import {
  isRuleIgnoredAtLine,
  maskNonProse,
  offsetToLineCol,
  parseIgnoreDirectives,
} from './parser.ts';
import type { BloatMatch, TellMatch } from './types.ts';

export type ValeRuleKind = 'existence' | 'substitution' | 'occurrence' | 'repetition';

export interface ValeRule {
  name: string;
  extends: ValeRuleKind;
  message: string;
  level: string;
  ignorecase: boolean;
  nonword: boolean;
  alpha: boolean;
  token?: string;
  max: number;
  scope: 'document' | 'paragraph' | 'sentence';
  tokens: string[];
  raw: string[];
  exceptions: string[];
  swap: Record<string, string>;
}

export interface RuleScanConfig {
  disabledRules?: string[];
  acceptVocab?: string[];
}

export function stageAKeyForTell(t: { rule: string; match: string }): string {
  return `tell:${t.rule}:${t.match.toLowerCase()}`;
}

export function stageAKeyForBloat(b: { sentence: string }): string {
  return `bloat:${b.sentence.trim().toLowerCase()}`;
}

function unquoteYaml(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/\\\\/g, '\\');
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Lightweight native parser for the declarative Vale YAML rule subset:
 * existence, substitution, occurrence, and repetition.
 */
export function parseValeYaml(yamlContent: string, ruleName: string): ValeRule {
  const rule: ValeRule = {
    name: ruleName,
    extends: 'existence',
    message: 'Flagged phrasing: %s',
    level: 'warning',
    ignorecase: false,
    nonword: false,
    alpha: false,
    max: 1,
    scope: 'document',
    tokens: [],
    raw: [],
    exceptions: [],
    swap: {},
  };

  let section: 'none' | 'tokens' | 'raw' | 'exceptions' | 'swap' = 'none';

  for (const rawLine of yamlContent.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (
      (section === 'tokens' || section === 'raw' || section === 'exceptions') &&
      trimmed.startsWith('- ')
    ) {
      rule[section].push(unquoteYaml(trimmed.slice(2)));
      continue;
    }

    if (section === 'swap' && /^\s+/.test(rawLine) && trimmed.includes(':')) {
      const idx = trimmed.indexOf(':');
      const key = unquoteYaml(trimmed.slice(0, idx));
      const val = unquoteYaml(trimmed.slice(idx + 1));
      rule.swap[key] = val;
      continue;
    }

    section = 'none';
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;

    const key = trimmed.slice(0, colonIdx).trim();
    const val = trimmed.slice(colonIdx + 1).trim();

    if (key === 'extends') {
      if (
        val === 'substitution' ||
        val === 'occurrence' ||
        val === 'repetition'
      ) {
        rule.extends = val;
      } else {
        rule.extends = 'existence';
      }
    } else if (key === 'message') {
      rule.message = unquoteYaml(val);
    } else if (key === 'level') {
      rule.level = unquoteYaml(val);
    } else if (key === 'ignorecase') {
      rule.ignorecase = val === 'true';
    } else if (key === 'nonword') {
      rule.nonword = val === 'true';
    } else if (key === 'alpha') {
      rule.alpha = val === 'true';
    } else if (key === 'token') {
      rule.token = unquoteYaml(val);
    } else if (key === 'max') {
      const n = Number(val);
      if (Number.isFinite(n) && n >= 0) rule.max = n;
    } else if (key === 'scope') {
      const sc = unquoteYaml(val).toLowerCase();
      if (sc === 'paragraph' || sc === 'sentence') rule.scope = sc;
      else rule.scope = 'document';
    } else if (key === 'tokens') {
      section = 'tokens';
    } else if (key === 'raw') {
      section = 'raw';
    } else if (key === 'exceptions') {
      section = 'exceptions';
    } else if (key === 'swap') {
      section = 'swap';
    }
  }

  return rule;
}

function normalizeInlineFlags(pattern: string, ignorecase: boolean): { body: string; flags: string } {
  let body = pattern;
  let flagI = ignorecase;
  let flagM = false;

  const inlineFlagMatch = body.match(/^\(\?([im]+)\)/);
  if (inlineFlagMatch) {
    if (inlineFlagMatch[1].includes('i')) flagI = true;
    if (inlineFlagMatch[1].includes('m')) flagM = true;
    body = body.slice(inlineFlagMatch[0].length);
  }

  let flags = 'g';
  if (flagI) flags += 'i';
  if (flagM) flags += 'm';
  return { body, flags };
}

function compileTokenRegex(token: string, rule: ValeRule, rawMode = false): RegExp {
  const { body: normalized, flags } = normalizeInlineFlags(token, rule.ignorecase);
  if (rule.nonword || rawMode) {
    return new RegExp(normalized, flags);
  }
  const prefix = /^[A-Za-z0-9_]/.test(normalized) ? '\\b' : '';
  const suffix = /[A-Za-z0-9_]$/.test(normalized) ? '\\b' : '';
  return new RegExp(`${prefix}(?:${normalized})${suffix}`, flags);
}

function categoryForRule(ruleName: string): TellMatch['category'] {
  const lower = ruleName.toLowerCase();
  if (lower.includes('contrast') || lower.includes('formula')) return 'formula';
  if (lower.includes('vocabulary')) return 'vocabulary';
  if (
    lower.includes('filler') ||
    lower.includes('transition') ||
    lower.includes('sycophancy') ||
    lower.includes('hedging')
  ) {
    return 'filler';
  }
  if (
    lower.includes('leadin') ||
    lower.includes('signpost') ||
    lower.includes('structure') ||
    lower.includes('overuse') ||
    lower.includes('repetition')
  ) {
    return 'structure';
  }
  return 'vocabulary';
}

function isRuleDisabled(ruleId: string, ruleName: string, disabledSet: Set<string>): boolean {
  return (
    disabledSet.has(ruleId.toLowerCase()) ||
    disabledSet.has(ruleName.toLowerCase())
  );
}

function preserveCase(source: string, replacement: string): string {
  if (!source || !replacement) return replacement;
  if (source[0] === source[0].toUpperCase() && source[0] !== source[0].toLowerCase()) {
    return replacement[0].toUpperCase() + replacement.slice(1);
  }
  return replacement;
}

const TECHNICAL_URI_AND_ID_PATTERNS: RegExp[] = [
  /\b(?:s3|gs|az|ldap|ldaps|smb|ftp|sftp|ssh|ws|wss|file):\/\/[^\s)>\]]+/gi,
  /\barn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s)>\]]+/gi,
  /\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:local|internal|corp|lan|home|arpa|com|net|org|io|dev|app|edu|gov|cloud|aws|azure|gcp|uk|de|sg|au|ca|us|info|biz|co|me|xyz)\b/gi,
  /\b(?:com|org|net|io|dev|app|android|androidx|java|javax)\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\b/g,
  /\b(?:Cisco\s+Catalyst|Azure\s+AD\s+Seamless\s+SSO|Seamless\s+SSO|landscape\s+orientation|portrait\s+orientation)\b/gi,
];

function maskIdentifiersForStyle(masked: string): string {
  let out = masked;
  for (const re of TECHNICAL_URI_AND_ID_PATTERNS) {
    out = out.replace(re, (m) => ' '.repeat(m.length));
  }
  return out;
}

const CONCRETE_ASSET_IN_SENTENCE_RE =
  /(?:\bCVE-\d{4}-\d{4,}\b|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b|\/(?:api|v\d+|etc|var|usr|opt|proc|tmp)\/[A-Za-z0-9._/{}-]+|\b[a-z0-9]+-[a-z0-9]+-\d+\b|\b[a-z][a-z0-9_-]*\s+\d+\.\d+(?:\.\d+)?\b)/i;

export function scanTellsWithRules(
  text: string,
  rules: ValeRule[],
  config: RuleScanConfig = {},
): TellMatch[] {
  const disabledSet = new Set((config.disabledRules ?? []).map((r) => r.toLowerCase()));
  const acceptSet = new Set((config.acceptVocab ?? []).map((w) => w.toLowerCase()));
  const directives = parseIgnoreDirectives(text);
  const doc = maskNonProse(text);
  const styleMasked = maskIdentifiersForStyle(doc.masked);

  const matches: TellMatch[] = [];

  for (const rule of rules) {
    const ruleId = `ai-tells.${rule.name}`;
    if (isRuleDisabled(ruleId, rule.name, disabledSet)) continue;

    const exceptionSet = new Set(rule.exceptions.map((e) => e.toLowerCase()));

    if (rule.extends === 'occurrence') {
      if (!rule.token) continue;
      let regex: RegExp;
      try {
        regex = compileTokenRegex(rule.token, rule);
      } catch {
        continue;
      }
      const found = [...styleMasked.matchAll(regex)];
      if (found.length > rule.max) {
        for (const m of found) {
          const offset = m.index ?? 0;
          const matchedText = doc.original.slice(offset, offset + m[0].length);
          const pos = offsetToLineCol(doc.lineStarts, offset);
          if (isRuleIgnoredAtLine(directives, pos.line, ruleId)) continue;
          matches.push({
            rule: ruleId,
            category: categoryForRule(rule.name),
            match: matchedText,
            message: rule.message.replace('%s', matchedText),
            line: pos.line,
            column: pos.column,
            offset,
            length: matchedText.length,
          });
        }
      }
      continue;
    }

    if (rule.extends === 'repetition') {
      const pattern = rule.alpha
        ? /(?:^|(?<=[\s([{"']))([A-Za-z]{2,})[ \t]+\1(?=$|[\s.,;:!?)\]}"'])/gi
        : /(?:^|(?<=[\s([{"']))(\S+)[ \t]+\1(?=$|[\s.,;:!?)\]}"'])/gi;
      for (const m of styleMasked.matchAll(pattern)) {
        const offset = m.index ?? 0;
        const matchedText = doc.original.slice(offset, offset + m[0].length);
        const repeatedWord = m[1];
        if (exceptionSet.has(repeatedWord.toLowerCase())) continue;
        if (acceptSet.has(repeatedWord.toLowerCase())) continue;
        const pos = offsetToLineCol(doc.lineStarts, offset);
        if (isRuleIgnoredAtLine(directives, pos.line, ruleId)) continue;
        matches.push({
          rule: ruleId,
          category: 'structure',
          match: matchedText,
          message: rule.message.replace('%s', repeatedWord),
          suggestion: repeatedWord,
          line: pos.line,
          column: pos.column,
          offset,
          length: matchedText.length,
        });
      }
      continue;
    }

    const tokenList: Array<{ pattern: string; rawMode: boolean }> =
      rule.extends === 'substitution'
        ? Object.keys(rule.swap).map((p) => ({ pattern: p, rawMode: false }))
        : [
            ...rule.tokens.map((p) => ({ pattern: p, rawMode: false })),
            ...rule.raw.map((p) => ({ pattern: p, rawMode: true })),
          ];

    for (const item of tokenList) {
      let regex: RegExp;
      try {
        regex = compileTokenRegex(item.pattern, rule, item.rawMode);
      } catch {
        continue;
      }
      for (const m of styleMasked.matchAll(regex)) {
        const offset = m.index ?? 0;
        const matchedText = doc.original.slice(offset, offset + m[0].length);
        const lowerMatch = matchedText.toLowerCase();
        if (exceptionSet.has(lowerMatch) || acceptSet.has(lowerMatch)) continue;

        const pos = offsetToLineCol(doc.lineStarts, offset);
        if (isRuleIgnoredAtLine(directives, pos.line, ruleId)) continue;

        const rawSuggestion =
          rule.extends === 'substitution' ? rule.swap[item.pattern] : undefined;
        const suggestion = rawSuggestion
          ? preserveCase(matchedText, rawSuggestion)
          : undefined;

        const msg =
          rule.extends === 'substitution' && suggestion
            ? rule.message.replace('%s', suggestion).replace('%s', matchedText)
            : rule.message.replace('%s', matchedText);

        matches.push({
          rule: ruleId,
          category: categoryForRule(rule.name),
          match: matchedText,
          message: msg,
          suggestion,
          line: pos.line,
          column: pos.column,
          offset,
          length: matchedText.length,
        });
      }
    }
  }

  // Structural check: Repetitive bold-lead-in list (3+ consecutive items)
  const boldListId = 'ai-tells.BoldLeadInList';
  if (!isRuleDisabled(boldListId, 'BoldLeadInList', disabledSet)) {
    const boldListRun = /(?:^[ \t]*(?:[-*]|\d+\.)[ \t]+\*\*[^*\n]+:\*\*.*(?:\n|$)){3,}/gm;
    for (const m of styleMasked.matchAll(boldListRun)) {
      const offset = m.index ?? 0;
      const pos = offsetToLineCol(doc.lineStarts, offset);
      if (isRuleIgnoredAtLine(directives, pos.line, boldListId)) continue;
      matches.push({
        rule: boldListId,
        category: 'structure',
        match: m[0].split('\n')[0].trim(),
        message: 'Repetitive bold-lead-in list pattern; consider a table or plain bullets.',
        line: pos.line,
        column: pos.column,
        offset,
        length: m[0].length,
      });
    }
  }

  // Deduplicate overlapping matches from the same rule, keeping the longest span (e.g. "delve into" suppresses "delve").
  matches.sort((a, b) => a.offset - b.offset || b.length - a.length);
  const deduped: TellMatch[] = [];
  for (const m of matches) {
    const overlapsSameRule = deduped.some(
      (prev) =>
        prev.rule === m.rule &&
        m.offset < prev.offset + prev.length &&
        m.offset + m.length > prev.offset,
    );
    if (!overlapsSameRule) deduped.push(m);
  }
  return deduped;
}

const NON_BREAKING_ABBREV_RE = /(?:^|[\s(])(?:e\.g|i\.e|vs|etc|fig|ref|dr|mr|ms|prof|no|sec|ch)$/i;

function isSentenceEndDot(text: string, idx: number): boolean {
  const ch = text[idx];
  if (ch === '!' || ch === '?') return true;
  if (ch !== '.') return false;
  // Version numbers or decimals like v3.2 or 1.5
  if (idx + 1 < text.length && /\d/.test(text[idx + 1])) return false;
  const before = text.slice(Math.max(0, idx - 8), idx);
  if (NON_BREAKING_ABBREV_RE.test(before)) return false;
  if (idx + 1 < text.length && !/[\s"')\]]/.test(text[idx + 1])) return false;
  return true;
}

function extractEnclosingSentenceSpan(
  text: string,
  offset: number,
): { start: number; end: number; text: string } {
  let start = Math.max(0, Math.min(text.length, offset));
  while (start > 0) {
    const prev = text[start - 1];
    if (prev === '\n') break;
    if ((prev === '.' || prev === '!' || prev === '?') && isSentenceEndDot(text, start - 1)) {
      break;
    }
    start -= 1;
  }
  while (start < offset && (text[start] === ' ' || text[start] === '\t')) start += 1;

  let end = Math.max(0, Math.min(text.length, offset));
  while (end < text.length) {
    const ch = text[end];
    if (ch === '\n') break;
    if ((ch === '.' || ch === '!' || ch === '?') && isSentenceEndDot(text, end)) {
      end += 1;
      break;
    }
    end += 1;
  }
  return { start, end, text: text.slice(start, end).trim() };
}

export function scanBloatWithRules(
  text: string,
  rules: ValeRule[],
  options: { disabledRules?: string[]; acceptVocab?: string[] } = {},
): BloatMatch[] {
  const disabled = new Set((options.disabledRules ?? []).map((r) => r.toLowerCase()));
  const doc = maskNonProse(text);
  const styleMasked = maskIdentifiersForStyle(doc.masked);
  const directives = parseIgnoreDirectives(text);
  const matches: BloatMatch[] = [];
  const seenSentences = new Set<string>();

  for (const rule of rules) {
    const ruleId = `bloat.${rule.name}`;
    if (disabled.has(ruleId.toLowerCase()) || disabled.has(rule.name.toLowerCase())) continue;
    for (const token of rule.tokens) {
      let regex: RegExp;
      try {
        regex = new RegExp(token, rule.ignorecase ? 'gi' : 'g');
      } catch {
        continue;
      }
      for (const m of styleMasked.matchAll(regex)) {
        const offset = m.index ?? 0;
        const pos = offsetToLineCol(doc.lineStarts, offset);
        if (isRuleIgnoredAtLine(directives, pos.line, ruleId)) continue;

        const span = extractEnclosingSentenceSpan(doc.original, offset);
        // Never treat real asset-specific vulnerability descriptions (CVE, IP, host, version, path) as textbook boilerplate.
        if (
          /vulnerability/i.test(m[0]) &&
          CONCRETE_ASSET_IN_SENTENCE_RE.test(span.text)
        ) {
          continue;
        }
        if (seenSentences.has(span.text)) continue;
        seenSentences.add(span.text);

        matches.push({
          rule: ruleId,
          match: doc.original.slice(offset, offset + m[0].length),
          sentence: span.text,
          message: rule.message.replace('%s', doc.original.slice(offset, offset + m[0].length)),
          line: pos.line,
          column: pos.column,
          offset,
          length: m[0].length,
        });
      }
    }
  }

  // Deduplicate overlapping matches from the same rule, keeping the longest span (e.g. "delve into" suppresses "delve").
  matches.sort((a, b) => a.offset - b.offset || b.length - a.length);
  const deduped: BloatMatch[] = [];
  for (const m of matches) {
    const overlapsSameRule = deduped.some(
      (prev) =>
        prev.rule === m.rule &&
        m.offset < prev.offset + prev.length &&
        m.offset + m.length > prev.offset,
    );
    if (!overlapsSameRule) deduped.push(m);
  }
  return deduped;
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function smartBoundaryRegex(phrase: string, flags: string): RegExp {
  const escaped = escapeRegex(phrase);
  const prefix = /^[A-Za-z0-9_]/.test(phrase) ? '\\b' : '';
  const suffix = /[A-Za-z0-9_]$/.test(phrase) ? '\\b' : '';
  return new RegExp(`${prefix}${escaped}${suffix}`, flags);
}

const HEDGING_REPLACEMENTS: Record<string, string> = {
  'could potentially': 'could',
  'could possibly': 'could',
  'may possibly': 'may',
  'may potentially': 'may',
  'might be able to': 'might',
  'might potentially': 'might',
  'may allow an attacker to': 'can let an attacker',
  'there is a possibility that': 'possibly,',
};

const CERTAINTY_SENSITIVE_HEDGES = new Set<string>([
  'it may be possible for',
]);

interface TextEdit {
  start: number;
  end: number;
  replacement: string;
}

function isRangeUnmasked(masked: string, start: number, end: number): boolean {
  if (start < 0 || end > masked.length || end <= start) return false;
  return masked.slice(start, end).trim().length > 0;
}

function computeCapitalizedTailEdit(
  text: string,
  start: number,
  end: number,
  startedUpper: boolean,
  stripTrailingClause: boolean,
): TextEdit {
  let actualStart = start;
  let actualEnd = end;

  if (stripTrailingClause) {
    const rest = text.slice(actualEnd);
    const tailMatch = rest.match(/^(?:\s+that\b|[,:])?[ \t]*/i);
    if (tailMatch) actualEnd += tailMatch[0].length;
  } else {
    while (actualEnd < text.length && (text[actualEnd] === ' ' || text[actualEnd] === '\t')) {
      actualEnd += 1;
    }
  }

  // Handle parenthetical mid-sentence transition like ", furthermore, " -> ", " (preserve space before words)
  if (
    actualStart >= 2 &&
    text[actualStart - 2] === ',' &&
    (text[actualStart - 1] === ' ' || text[actualStart - 1] === '\t') &&
    actualEnd < text.length &&
    /[.,;:!?]/.test(text[actualEnd])
  ) {
    actualStart -= 1;
  } else if (
    actualEnd < text.length &&
    /[.,;:!?]/.test(text[actualEnd]) &&
    actualStart > 0 &&
    (text[actualStart - 1] === ' ' || text[actualStart - 1] === '\t')
  ) {
    actualStart -= 1;
  }

  if (startedUpper && actualEnd < text.length) {
    let capIdx = actualEnd;
    // Skip leading Markdown emphasis markers (** or *)
    while (capIdx < text.length && text[capIdx] === '*') capIdx += 1;
    if (capIdx < text.length && /[a-z]/.test(text[capIdx])) {
      return {
        start: actualStart,
        end: capIdx + 1,
        replacement: text.slice(actualEnd, capIdx) + text[capIdx].toUpperCase(),
      };
    }
  }

  return { start: actualStart, end: actualEnd, replacement: '' };
}

function normalizeModifiedProseLines(text: string, modifiedStarts: number[]): string {
  // Collapse multiple blank lines only outside fenced code blocks
  const doc = maskNonProse(text);
  const lines = text.split('\n');
  const maskedLines = doc.masked.split('\n');
  const lineStarts = doc.lineStarts;

  const touchedLines = new Set<number>();
  for (const offset of modifiedStarts) {
    const pos = offsetToLineCol(lineStarts, Math.max(0, Math.min(text.length, offset)));
    touchedLines.add(pos.line - 1);
  }

  for (const idx of touchedLines) {
    if (idx < 0 || idx >= lines.length) continue;
    const rawLine = lines[idx];
    const maskedLine = maskedLines[idx];
    // Preserve leading indentation and never touch lines that are fully masked (code/blockquote/etc.)
    if (maskedLine.trim().length === 0) continue;
    let leadEnd = 0;
    while (leadEnd < rawLine.length && (rawLine[leadEnd] === ' ' || rawLine[leadEnd] === '\t')) {
      leadEnd += 1;
    }
    const lead = rawLine.slice(0, leadEnd);
    let body = rawLine.slice(leadEnd);
    const maskedBody = maskedLine.slice(leadEnd);
    // Only collapse runs of >=2 spaces/tabs that lie entirely inside unmasked prose
    const rebuilt: string[] = [];
    let i = 0;
    while (i < body.length) {
      if ((body[i] === ' ' || body[i] === '\t') && maskedBody[i] === body[i]) {
        let j = i;
        while (j < body.length && (body[j] === ' ' || body[j] === '\t') && maskedBody[j] === body[j]) {
          j += 1;
        }
        rebuilt.push(j - i > 1 ? ' ' : body.slice(i, j));
        i = j;
      } else {
        rebuilt.push(body[i]);
        i += 1;
      }
    }
    body = rebuilt.join('').replace(/[ \t]+$/, '');
    lines[idx] = body.length === 0 ? '' : lead + body;
  }

  // Collapse 3+ consecutive blank lines only when outside fenced code blocks
  const out: string[] = [];
  let blankRun = 0;
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of lines) {
    const trimmed = line.replace(/^[ \t]+/, '');
    if (inFence) {
      out.push(line);
      let run = 0;
      while (run < trimmed.length && trimmed[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmed.slice(run).trim() === '') {
        inFence = false;
      }
      blankRun = 0;
      continue;
    }
    if ((trimmed[0] === '`' || trimmed[0] === '~')) {
      let run = 0;
      while (run < trimmed.length && trimmed[run] === trimmed[0]) run += 1;
      if (run >= 3 && !(trimmed[0] === '`' && trimmed.slice(run).includes('`'))) {
        inFence = true;
        fenceChar = trimmed[0];
        fenceLen = run;
        blankRun = 0;
        out.push(line);
        continue;
      }
    }
    if (line.trim() === '') {
      blankRun += 1;
      if (blankRun <= 1) out.push('');
    } else {
      blankRun = 0;
      out.push(line);
    }
  }

  return out.join('\n').trim();
}

function applyNonOverlappingEdits(text: string, edits: TextEdit[]): { text: string; appliedCount: number } {
  if (edits.length === 0) return { text, appliedCount: 0 };

  // Sort by start ascending, then longest span first so sentence deletions win over inner swaps
  const sorted = [...edits].sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted: TextEdit[] = [];
  let lastEnd = -1;
  for (const edit of sorted) {
    if (edit.start < lastEnd) continue;
    accepted.push(edit);
    lastEnd = edit.end;
  }

  // Apply descending so earlier offsets remain exact
  let updated = text;
  const modifiedStarts: number[] = [];
  for (let i = accepted.length - 1; i >= 0; i -= 1) {
    const edit = accepted[i];
    updated = updated.slice(0, edit.start) + edit.replacement + updated.slice(edit.end);
    modifiedStarts.push(edit.start);
  }

  // Recompute approximate touched positions in updated text (shift by cumulative delta)
  let delta = 0;
  const shiftedStarts: number[] = [];
  for (const edit of accepted) {
    shiftedStarts.push(edit.start + delta);
    delta += edit.replacement.length - (edit.end - edit.start);
  }

  return {
    text: normalizeModifiedProseLines(updated, shiftedStarts),
    appliedCount: accepted.length,
  };
}

/**
 * Conservatively strips flagged textbook/filler sentences, removes standalone list lead-in
 * prefaces, strips formal transition prefixes, and applies YAML substitution suggestions
 * using exact masked character spans so code blocks, URLs, indentation, and ignored lines
 * are never corrupted.
 */
export function applyQuickToneFixes(
  text: string,
  tells: TellMatch[],
  bloat: BloatMatch[],
): { text: string; removedCount: number } {
  const doc = maskNonProse(text);
  const edits: TextEdit[] = [];

  // 1. Remove flagged bloat sentences (dot-safe, offset-anchored)
  for (const b of bloat) {
    if (!isRangeUnmasked(doc.masked, b.offset, b.offset + b.length)) continue;
    const span = extractEnclosingSentenceSpan(text, b.offset);
    let end = span.end;
    while (end < text.length && (text[end] === ' ' || text[end] === '\t')) end += 1;
    edits.push({ start: span.start, end, replacement: '' });
  }

  // 2. Stage A tell fixes strictly by exact offset span
  for (const t of tells) {
    const start = t.offset;
    const end = t.offset + t.length;
    if (!isRangeUnmasked(doc.masked, start, end)) continue;

    const actual = text.slice(start, end);
    const lower = actual.toLowerCase();

    if (t.rule === 'ai-tells.ListLeadIn' && (actual.includes(';') || actual.endsWith(':'))) {
      let trimEnd = end;
      while (trimEnd < text.length && (text[trimEnd] === ' ' || text[trimEnd] === '\t')) trimEnd += 1;
      edits.push({ start, end: trimEnd, replacement: '' });
      continue;
    }

    if (t.rule === 'ai-tells.FormalTransitions') {
      edits.push(computeCapitalizedTailEdit(text, start, end, /^[A-Z]/.test(actual), false));
      continue;
    }

    if (t.rule === 'ai-tells.StackedHedging') {
      if (lower in HEDGING_REPLACEMENTS) {
        edits.push({ start, end, replacement: preserveCase(actual, HEDGING_REPLACEMENTS[lower]) });
      } else if (!CERTAINTY_SENSITIVE_HEDGES.has(lower)) {
        edits.push(computeCapitalizedTailEdit(text, start, end, /^[A-Z]/.test(actual), false));
      }
      continue;
    }

    if (t.rule === 'ai-tells.FillerPhrases') {
      if (lower === 'in order to') {
        edits.push({ start, end, replacement: preserveCase(actual, 'to') });
      } else {
        edits.push(computeCapitalizedTailEdit(text, start, end, /^[A-Z]/.test(actual), true));
      }
      continue;
    }

    if (t.category === 'filler' || t.rule === 'ai-tells.InflatedSignificance') {
      const span = extractEnclosingSentenceSpan(text, start);
      let sEnd = span.end;
      while (sEnd < text.length && (text[sEnd] === ' ' || text[sEnd] === '\t')) sEnd += 1;
      edits.push({ start: span.start, end: sEnd, replacement: '' });
      continue;
    }

    if (typeof t.suggestion === 'string' && t.suggestion.length > 0) {
      edits.push({ start, end, replacement: t.suggestion });
    }
  }

  const res = applyNonOverlappingEdits(text, edits);
  return { text: res.text, removedCount: res.appliedCount };
}

export function applySingleStageAFix(
  text: string,
  target: {
    kind: 'tell' | 'bloat' | 'clarity';
    match: string;
    sentence?: string;
    suggestion?: string;
    offset?: number;
  },
): { text: string; removedCount: number } {
  const doc = maskNonProse(text);

  if (target.kind === 'bloat' || target.kind === 'clarity') {
    if (
      typeof target.offset === 'number' &&
      target.offset >= 0 &&
      target.offset < text.length &&
      isRangeUnmasked(doc.masked, target.offset, target.offset + 1)
    ) {
      const span = extractEnclosingSentenceSpan(text, target.offset);
      let end = span.end;
      while (end < text.length && (text[end] === ' ' || text[end] === '\t')) end += 1;
      const res = applyNonOverlappingEdits(text, [{ start: span.start, end, replacement: '' }]);
      return { text: res.text, removedCount: res.appliedCount };
    }
    if (target.sentence) {
      const idx = doc.masked.indexOf(target.sentence);
      if (idx !== -1) {
        let end = idx + target.sentence.length;
        while (end < text.length && (text[end] === ' ' || text[end] === '\t')) end += 1;
        const res = applyNonOverlappingEdits(text, [{ start: idx, end, replacement: '' }]);
        return { text: res.text, removedCount: res.appliedCount };
      }
    }
    return { text, removedCount: 0 };
  }

  if (target.kind === 'tell' && target.match) {
    let start = -1;
    let end = -1;
    if (
      typeof target.offset === 'number' &&
      text.slice(target.offset, target.offset + target.match.length) === target.match &&
      isRangeUnmasked(doc.masked, target.offset, target.offset + target.match.length)
    ) {
      start = target.offset;
      end = target.offset + target.match.length;
    } else {
      const match = doc.masked.match(smartBoundaryRegex(target.match, ''));
      if (match && typeof match.index === 'number') {
        start = match.index;
        end = match.index + match[0].length;
      }
    }
    if (start === -1) return { text, removedCount: 0 };

    const actual = text.slice(start, end);
    const lower = actual.toLowerCase();
    let edit: TextEdit;

    if (lower in HEDGING_REPLACEMENTS) {
      edit = { start, end, replacement: preserveCase(actual, HEDGING_REPLACEMENTS[lower]) };
    } else if (lower === 'in order to') {
      edit = { start, end, replacement: preserveCase(actual, 'to') };
    } else if (target.suggestion) {
      edit = { start, end, replacement: target.suggestion };
    } else if (actual.endsWith(',')) {
      edit = computeCapitalizedTailEdit(text, start, end, /^[A-Z]/.test(actual), false);
    } else {
      let trimEnd = end;
      while (trimEnd < text.length && (text[trimEnd] === ' ' || text[trimEnd] === '\t')) trimEnd += 1;
      edit = { start, end: trimEnd, replacement: '' };
    }

    const res = applyNonOverlappingEdits(text, [edit]);
    return { text: res.text, removedCount: res.appliedCount };
  }

  return { text, removedCount: 0 };
}
