import { maskNonProse, offsetToLineCol } from './parser.ts';
import type { BloatMatch } from './types.ts';
import { DEFAULT_BLOAT_DIR, loadRulesFromDir } from './vale-runner.ts';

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

export function runBloatScan(text: string, rulesDir: string = DEFAULT_BLOAT_DIR): BloatMatch[] {
  const doc = maskNonProse(text);
  const rules = loadRulesFromDir(rulesDir);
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
