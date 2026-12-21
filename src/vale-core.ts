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

export function scanTellsWithRules(
  text: string,
  rules: ValeRule[],
  config: RuleScanConfig = {},
): TellMatch[] {
  const disabledSet = new Set((config.disabledRules ?? []).map((r) => r.toLowerCase()));
  const acceptSet = new Set((config.acceptVocab ?? []).map((w) => w.toLowerCase()));
  const directives = parseIgnoreDirectives(text);
  const doc = maskNonProse(text);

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
      const found = [...doc.masked.matchAll(regex)];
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
        ? /\b([A-Za-z]{2,})[ \t]+\1\b/gi
        : /\b(\S+)[ \t]+\1\b/gi;
      for (const m of doc.masked.matchAll(pattern)) {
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
      for (const m of doc.masked.matchAll(regex)) {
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
    for (const m of doc.masked.matchAll(boldListRun)) {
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

  matches.sort((a, b) => a.offset - b.offset);
  return matches;
}

function extractEnclosingSentence(text: string, offset: number): string {
  let start = offset;
  while (start > 0 && !/[.!?\n]/.test(text[start - 1])) {
    start -= 1;
  }
  let end = offset;
  while (end < text.length && !/[.!?\n]/.test(text[end])) {
    end += 1;
  }
  if (end < text.length && /[.!?]/.test(text[end])) {
    end += 1;
  }
  return text.slice(start, end).trim();
}

export function scanBloatWithRules(text: string, rules: ValeRule[]): BloatMatch[] {
  const doc = maskNonProse(text);
  const matches: BloatMatch[] = [];
  const seenSentences = new Set<string>();

  for (const rule of rules) {
    for (const token of rule.tokens) {
      let regex: RegExp;
      try {
        regex = new RegExp(token, rule.ignorecase ? 'gi' : 'g');
      } catch {
        continue;
      }
      for (const m of doc.masked.matchAll(regex)) {
        const offset = m.index ?? 0;
        const sentence = extractEnclosingSentence(doc.original, offset);
        if (seenSentences.has(sentence)) continue;
        seenSentences.add(sentence);

        const pos = offsetToLineCol(doc.lineStarts, offset);
        matches.push({
          rule: `bloat.${rule.name}`,
          match: doc.original.slice(offset, offset + m[0].length),
          sentence,
          message: rule.message.replace('%s', doc.original.slice(offset, offset + m[0].length)),
          line: pos.line,
          column: pos.column,
          offset,
          length: m[0].length,
        });
      }
    }
  }

  matches.sort((a, b) => a.offset - b.offset);
  return matches;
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
  'may possibly': 'may',
  'might be able to': 'might',
};

function stripLeadingClausePreserveCase(
  text: string,
  pattern: RegExp,
): { text: string; changed: boolean } {
  let changed = false;
  const next = text.replace(pattern, (match: string, trailingNext?: string) => {
    changed = true;
    if (!trailingNext) return '';
    const startedUpper = /^[A-Z]/.test(match);
    return startedUpper ? trailingNext.toUpperCase() : trailingNext;
  });
  return { text: next, changed };
}

/**
 * Conservatively strips flagged textbook/filler sentences, removes standalone list lead-in
 * prefaces, strips formal transition prefixes, and applies YAML substitution suggestions
 * in a single pass without fabricating claims.
 */
export function applyQuickToneFixes(
  text: string,
  tells: TellMatch[],
  bloat: BloatMatch[],
): { text: string; removedCount: number } {
  let updated = text;
  let removedCount = 0;

  // 1. Remove flagged bloat sentences (textbook definitions & filler recommendations)
  const uniqueSentences = [...new Set(bloat.map((b) => b.sentence.trim()))].filter(Boolean);
  for (const sentence of uniqueSentences) {
    if (updated.includes(sentence)) {
      updated = updated.replace(sentence, '');
      removedCount += 1;
    }
  }

  // 2. Remove list lead-in prefaces, formal transitions, filler phrases, and inflated sentences
  const seenPhrases = new Set<string>();
  const stageATells = tells.filter(
    (t) =>
      t.category === 'filler' ||
      t.rule === 'ai-tells.ListLeadIn' ||
      t.rule === 'ai-tells.InflatedSignificance',
  );
  for (const t of stageATells) {
    const phrase = t.match;
    const dedupeKey = `${t.rule}:${phrase.toLowerCase()}`;
    if (seenPhrases.has(dedupeKey)) continue;
    seenPhrases.add(dedupeKey);

    if (t.rule === 'ai-tells.ListLeadIn' && (phrase.includes(';') || phrase.endsWith(':'))) {
      const before = updated;
      updated = updated.replace(phrase, '');
      if (updated !== before) removedCount += 1;
      continue;
    }

    const escaped = escapeRegex(phrase);
    const prefix = /^[A-Za-z0-9_]/.test(phrase) ? '\\b' : '';
    const suffix = /[A-Za-z0-9_]$/.test(phrase) ? '\\b' : '';

    if (t.rule === 'ai-tells.FormalTransitions') {
      const transPattern = new RegExp(`${prefix}${escaped}${suffix}[ \\t]*([A-Za-z])?`, 'gi');
      const res = stripLeadingClausePreserveCase(updated, transPattern);
      if (res.changed) {
        updated = res.text;
        removedCount += 1;
      }
      continue;
    }

    if (t.rule === 'ai-tells.StackedHedging') {
      const lowerPhrase = phrase.toLowerCase();
      if (lowerPhrase in HEDGING_REPLACEMENTS) {
        const before = updated;
        updated = updated.replace(smartBoundaryRegex(phrase, 'gi'), (m) =>
          preserveCase(m, HEDGING_REPLACEMENTS[lowerPhrase]),
        );
        if (updated !== before) removedCount += 1;
      } else {
        const hedgePattern = new RegExp(`${prefix}${escaped}${suffix}[ \\t]*([A-Za-z])?`, 'gi');
        const res = stripLeadingClausePreserveCase(updated, hedgePattern);
        if (res.changed) {
          updated = res.text;
          removedCount += 1;
        }
      }
      continue;
    }

    if (t.rule === 'ai-tells.FillerPhrases') {
      if (phrase.toLowerCase() === 'in order to') {
        const before = updated;
        updated = updated.replace(smartBoundaryRegex(phrase, 'gi'), (m) =>
          preserveCase(m, 'to'),
        );
        if (updated !== before) removedCount += 1;
        continue;
      }
      const fillerPattern = new RegExp(
        `${prefix}${escaped}${suffix}(?:\\s+that\\b|,)?[ \\t]*([A-Za-z])?`,
        'gi',
      );
      const res = stripLeadingClausePreserveCase(updated, fillerPattern);
      if (res.changed) {
        updated = res.text;
        removedCount += 1;
      }
      continue;
    }

    // SycophancyAndHedging and InflatedSignificance: strip the enclosing filler sentence
    const sentenceWithFiller = new RegExp(
      `[^.!?\\n]*${prefix}${escaped}${suffix}[^.!?\\n]*[.!?]?[ \\t]*`,
      'gi',
    );
    const before = updated;
    updated = updated.replace(sentenceWithFiller, '');
    if (updated !== before) removedCount += 1;
  }

  // 3. Apply YAML substitution suggestions (including repetition fixes)
  const substitutions = tells
    .filter((t) => typeof t.suggestion === 'string' && t.suggestion.length > 0)
    .sort((a, b) => b.match.length - a.match.length);
  const seenMatches = new Set<string>();
  for (const sub of substitutions) {
    const key = sub.match.toLowerCase();
    if (seenMatches.has(key)) continue;
    seenMatches.add(key);
    const pattern = smartBoundaryRegex(sub.match, 'g');
    const before = updated;
    updated = updated.replace(pattern, sub.suggestion!);
    if (updated !== before) removedCount += 1;
  }

  // 4. Clean up extra whitespace left behind by sentence removals
  updated = updated
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return { text: updated, removedCount };
}

export function applySingleStageAFix(
  text: string,
  target: { kind: 'tell' | 'bloat' | 'clarity'; match: string; sentence?: string; suggestion?: string },
): { text: string; removedCount: number } {
  let updated = text;
  if ((target.kind === 'bloat' || target.kind === 'clarity') && target.sentence && updated.includes(target.sentence)) {
    updated = updated.replace(target.sentence, '');
    return {
      text: updated.replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim(),
      removedCount: 1,
    };
  }
  if (target.kind === 'tell' && target.match) {
    const lowerMatch = target.match.toLowerCase();
    if (lowerMatch in HEDGING_REPLACEMENTS) {
      const before = updated;
      updated = updated.replace(smartBoundaryRegex(target.match, 'i'), (m) =>
        preserveCase(m, HEDGING_REPLACEMENTS[lowerMatch]),
      );
      if (updated !== before) return { text: updated, removedCount: 1 };
    }
    if (target.suggestion) {
      const idx = updated.indexOf(target.match);
      if (idx !== -1) {
        updated = updated.slice(0, idx) + target.suggestion + updated.slice(idx + target.match.length);
        return { text: updated, removedCount: 1 };
      }
    }
    if (target.match.endsWith(',')) {
      const idx = updated.indexOf(target.match);
      if (idx !== -1) {
        const before = updated.slice(0, idx);
        const after = updated.slice(idx + target.match.length).replace(/^[ \t]+/, '');
        const startedUpper = /^[A-Z]/.test(target.match);
        const fixedAfter = startedUpper && /^[a-z]/.test(after)
          ? after[0].toUpperCase() + after.slice(1)
          : after;
        return {
          text: (before + fixedAfter).replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim(),
          removedCount: 1,
        };
      }
    }
    if (updated.includes(target.match)) {
      updated = updated.replace(target.match, '');
      return {
        text: updated.replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim(),
        removedCount: 1,
      };
    }
  }
  return { text: updated, removedCount: 0 };
}
