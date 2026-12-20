import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { maskNonProse, offsetToLineCol } from './parser.ts';
import type { BloatMatch, TellMatch } from './types.ts';

export interface ValeRule {
  name: string;
  extends: 'existence' | 'substitution';
  message: string;
  level: string;
  ignorecase: boolean;
  nonword: boolean;
  tokens: string[];
  swap: Record<string, string>;
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_AI_TELLS_DIR = join(THIS_DIR, '..', 'rules', 'ai-tells');
export const DEFAULT_BLOAT_DIR = join(THIS_DIR, '..', 'rules', 'bloat');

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
 * Lightweight native parser for the declarative Vale YAML rule subset (existence + substitution).
 */
export function parseValeYaml(yamlContent: string, ruleName: string): ValeRule {
  const rule: ValeRule = {
    name: ruleName,
    extends: 'existence',
    message: 'Flagged phrasing: %s',
    level: 'warning',
    ignorecase: false,
    nonword: false,
    tokens: [],
    swap: {},
  };

  let section: 'none' | 'tokens' | 'swap' = 'none';

  for (const rawLine of yamlContent.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (section === 'tokens' && trimmed.startsWith('- ')) {
      rule.tokens.push(unquoteYaml(trimmed.slice(2)));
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
      rule.extends = val === 'substitution' ? 'substitution' : 'existence';
    } else if (key === 'message') {
      rule.message = unquoteYaml(val);
    } else if (key === 'level') {
      rule.level = unquoteYaml(val);
    } else if (key === 'ignorecase') {
      rule.ignorecase = val === 'true';
    } else if (key === 'nonword') {
      rule.nonword = val === 'true';
    } else if (key === 'tokens') {
      section = 'tokens';
    } else if (key === 'swap') {
      section = 'swap';
    }
  }

  return rule;
}

export function loadRulesFromDir(dirPath: string): ValeRule[] {
  const entries = readdirSync(dirPath, { withFileTypes: true });
  const rules: ValeRule[] = [];
  for (const entry of entries) {
    if (!entry.isFile() || (!entry.name.endsWith('.yml') && !entry.name.endsWith('.yaml'))) continue;
    const ruleName = entry.name.replace(/\.(yml|yaml)$/, '');
    const content = readFileSync(join(dirPath, entry.name), 'utf8');
    rules.push(parseValeYaml(content, ruleName));
  }
  return rules;
}

function compileTokenRegex(token: string, rule: ValeRule): RegExp {
  const flags = rule.ignorecase ? 'gi' : 'g';
  if (rule.nonword) {
    return new RegExp(token, flags);
  }
  const prefix = /^[A-Za-z0-9_]/.test(token) ? '\\b' : '';
  const suffix = /[A-Za-z0-9_]$/.test(token) ? '\\b' : '';
  return new RegExp(`${prefix}(?:${token})${suffix}`, flags);
}

function categoryForRule(ruleName: string): TellMatch['category'] {
  const lower = ruleName.toLowerCase();
  if (lower.includes('contrast') || lower.includes('formula')) return 'formula';
  if (lower.includes('filler') || lower.includes('transition')) return 'filler';
  if (lower.includes('leadin') || lower.includes('signpost') || lower.includes('structure')) {
    return 'structure';
  }
  return 'vocabulary';
}

export function runTellScan(text: string, rulesDir: string = DEFAULT_AI_TELLS_DIR): TellMatch[] {
  const doc = maskNonProse(text);
  const rules = loadRulesFromDir(rulesDir);
  const matches: TellMatch[] = [];

  for (const rule of rules) {
    const patterns = rule.extends === 'substitution' ? Object.keys(rule.swap) : rule.tokens;
    for (const token of patterns) {
      let regex: RegExp;
      try {
        regex = compileTokenRegex(token, rule);
      } catch {
        continue;
      }
      for (const m of doc.masked.matchAll(regex)) {
        const offset = m.index ?? 0;
        const matchedText = doc.original.slice(offset, offset + m[0].length);
        const pos = offsetToLineCol(doc.lineStarts, offset);
        const msg = rule.extends === 'substitution' && rule.swap[token]
          ? rule.message.replace('%s', rule.swap[token]).replace('%s', matchedText)
          : rule.message.replace('%s', matchedText);
        matches.push({
          rule: `ai-tells.${rule.name}`,
          category: categoryForRule(rule.name),
          match: matchedText,
          message: msg,
          line: pos.line,
          column: pos.column,
          offset,
          length: matchedText.length,
        });
      }
    }
  }

  // Structural check 1: Em-dash overuse (>= 2 em-dashes in prose)
  const emDashes = [...doc.masked.matchAll(/—/g)];
  if (emDashes.length >= 2) {
    for (const m of emDashes) {
      const offset = m.index ?? 0;
      const pos = offsetToLineCol(doc.lineStarts, offset);
      matches.push({
        rule: 'ai-tells.EmDashOveruse',
        category: 'structure',
        match: '—',
        message: 'Replace em-dash overuse with a period, comma, colon, or parentheses.',
        line: pos.line,
        column: pos.column,
        offset,
        length: 1,
      });
    }
  }

  // Structural check 2: Repetitive bold-lead-in list (3+ consecutive items)
  const boldListRun = /(?:^[ \t]*(?:[-*]|\d+\.)[ \t]+\*\*[^*\n]+:\*\*.*(?:\n|$)){3,}/gm;
  for (const m of doc.masked.matchAll(boldListRun)) {
    const offset = m.index ?? 0;
    const pos = offsetToLineCol(doc.lineStarts, offset);
    matches.push({
      rule: 'ai-tells.BoldLeadInList',
      category: 'structure',
      match: m[0].split('\n')[0].trim(),
      message: 'Repetitive bold-lead-in list pattern; consider a table or plain bullets.',
      line: pos.line,
      column: pos.column,
      offset,
      length: m[0].length,
    });
  }

  matches.sort((a, b) => a.offset - b.offset);
  return matches;
}

const SAFE_VOCAB_REPLACEMENTS: Array<[RegExp, string]> = [
  [/\bdelve into\b/gi, 'examine'],
  [/\bleverage\b/gi, 'use'],
  [/\butilize\b/gi, 'use'],
  [/\bstreamline\b/gi, 'simplify'],
  [/\brobust\b/gi, 'reliable'],
  [/\bseamless\b/gi, 'smooth'],
  [/\bholistic\b/gi, 'complete'],
  [/\bparamount\b/gi, 'critical'],
  [/\bpivotal\b/gi, 'key'],
  [/\bcutting-edge\b/gi, 'modern'],
];

/**
 * Conservatively strips flagged textbook/filler sentences and replaces safe AI cliché terms
 * without fabricating claims or altering verified numbers.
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

  // 2. Remove inflated filler clauses and standalone list lead-in prefaces
  const fillerPhrases = tells
    .filter((t) => t.category === 'filler' || t.rule === 'ai-tells.ListLeadIn')
    .map((t) => t.match);
  for (const phrase of new Set(fillerPhrases)) {
    if (phrase.includes(';') || phrase.endsWith(':')) {
      const before = updated;
      updated = updated.replace(phrase, '');
      if (updated !== before) removedCount += 1;
      continue;
    }
    const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const sentenceWithFiller = new RegExp(`[^.!?\n]*\\b${escaped}\\b[^.!?\n]*[.!?]?[ \t]*`, 'gi');
    const before = updated;
    updated = updated.replace(sentenceWithFiller, '');
    if (updated !== before) removedCount += 1;
  }

  // 3. Replace safe cliché vocabulary
  for (const [pattern, replacement] of SAFE_VOCAB_REPLACEMENTS) {
    const before = updated;
    updated = updated.replace(pattern, replacement);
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
