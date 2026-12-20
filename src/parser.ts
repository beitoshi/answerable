export { hashText } from './hash.ts';

export interface MaskedDocument {
  masked: string;
  original: string;
  lineStarts: number[];
}

function replaceWithSpacesPreserveNewlines(segment: string): string {
  return segment.replace(/[^\n]/g, ' ');
}

export function computeLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      starts.push(i + 1);
    }
  }
  return starts;
}

export function offsetToLineCol(lineStarts: number[], offset: number): { line: number; column: number } {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineStarts[mid] <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIndex = Math.max(0, high);
  return {
    line: lineIndex + 1,
    column: offset - lineStarts[lineIndex] + 1,
  };
}

/**
 * Masks non-prose Markdown regions with spaces while preserving character offsets and newlines.
 * Excludes YAML frontmatter, fenced code blocks, inline code, URLs, HTML comments, HTML tags, and blockquotes.
 */
export function maskNonProse(text: string): MaskedDocument {
  let masked = text;

  // 1. YAML frontmatter at start of file
  masked = masked.replace(/^---\n[\s\S]*?\n---\n?/, (m) => replaceWithSpacesPreserveNewlines(m));

  // 2. HTML comments (such as hidden PR receipts)
  masked = masked.replace(/<!--[\s\S]*?-->/g, (m) => replaceWithSpacesPreserveNewlines(m));

  // 3. Fenced code blocks (``` or ~~~)
  masked = masked.replace(/^(```|~~~)[^\n]*\n[\s\S]*?\n\1[ \t]*$/gm, (m) => replaceWithSpacesPreserveNewlines(m));

  // 4. Inline code spans
  masked = masked.replace(/`[^`\n]+`/g, (m) => replaceWithSpacesPreserveNewlines(m));

  // 5. Blockquotes (lines starting with >)
  masked = masked.replace(/^[ \t]*>.*$/gm, (m) => replaceWithSpacesPreserveNewlines(m));

  // 6. Bare URLs
  masked = masked.replace(/https?:\/\/[^\s)>\]]+/g, (m) => replaceWithSpacesPreserveNewlines(m));

  // 7. HTML tags (e.g. <img width="100%">, <picture>, <source>, <details>, <br>)
  masked = masked.replace(/<\/?[A-Za-z][A-Za-z0-9-]*(?:\s+[^<>]*)?\/?>/g, (m) =>
    replaceWithSpacesPreserveNewlines(m),
  );

  return {
    masked,
    original: text,
    lineStarts: computeLineStarts(text),
  };
}

export function countWords(text: string): number {
  const cleaned = text.trim();
  if (!cleaned) return 0;
  return cleaned.split(/\s+/).length;
}

export interface IgnoreDirectives {
  ignoredLines: Map<number, Set<string> | '*'>;
}

function parseRuleList(rawList?: string): Set<string> | '*' {
  if (!rawList || !rawList.trim()) return '*';
  const rules = rawList
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return rules.length > 0 ? new Set(rules) : '*';
}

function addIgnoredRules(map: Map<number, Set<string> | '*'>, line: number, rules: Set<string> | '*'): void {
  const existing = map.get(line);
  if (existing === '*' || rules === '*') {
    map.set(line, '*');
    return;
  }
  const merged = new Set<string>(existing ?? []);
  for (const r of rules) merged.add(r);
  map.set(line, merged);
}

/**
 * Parses inline HTML comment ignore directives:
 * - <!-- answerable-ignore --> (same line or next non-empty line)
 * - <!-- answerable-ignore: RuleA, RuleB -->
 * - <!-- answerable-disable --> ... <!-- answerable-enable -->
 */
export function parseIgnoreDirectives(text: string): IgnoreDirectives {
  const lines = text.split(/\r?\n/);
  const ignoredLines = new Map<number, Set<string> | '*'>();
  let disabledAll = false;
  const disabledSet = new Set<string>();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const lineText = lines[i];

    // Disable directive
    const disableMatch = lineText.match(/<!--\s*answerable-disable(?:\s*:\s*([^>]+?))?\s*-->/i);
    if (disableMatch) {
      const parsed = parseRuleList(disableMatch[1]);
      if (parsed === '*') {
        disabledAll = true;
      } else {
        for (const r of parsed) disabledSet.add(r);
      }
    }

    // Apply active block disables
    if (disabledAll) {
      addIgnoredRules(ignoredLines, lineNum, '*');
    } else if (disabledSet.size > 0) {
      addIgnoredRules(ignoredLines, lineNum, new Set(disabledSet));
    }

    // Enable directive
    const enableMatch = lineText.match(/<!--\s*answerable-enable(?:\s*:\s*([^>]+?))?\s*-->/i);
    if (enableMatch) {
      const parsed = parseRuleList(enableMatch[1]);
      if (parsed === '*') {
        disabledAll = false;
        disabledSet.clear();
      } else {
        for (const r of parsed) disabledSet.delete(r);
      }
    }

    // Single-line ignore directive
    const ignoreMatch = lineText.match(/<!--\s*answerable-ignore(?:\s*:\s*([^>]+?))?\s*-->/i);
    if (ignoreMatch) {
      const rules = parseRuleList(ignoreMatch[1]);
      const lineWithoutComment = lineText.replace(/<!--[\s\S]*?-->/g, '').trim();
      if (lineWithoutComment.length > 0) {
        addIgnoredRules(ignoredLines, lineNum, rules);
      } else {
        for (let j = i + 1; j < lines.length; j += 1) {
          if (lines[j].trim().length > 0) {
            addIgnoredRules(ignoredLines, j + 1, rules);
            break;
          }
        }
      }
    }
  }

  return { ignoredLines };
}

export function isRuleIgnoredAtLine(
  directives: IgnoreDirectives,
  line: number,
  ruleName: string,
): boolean {
  const entry = directives.ignoredLines.get(line);
  if (!entry) return false;
  if (entry === '*') return true;
  const full = ruleName.toLowerCase();
  const short = full.includes('.') ? full.split('.').pop() ?? full : full;
  return entry.has(full) || entry.has(short);
}
