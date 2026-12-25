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

function maskRange(chars: string[], start: number, end: number): void {
  const safeEnd = Math.min(chars.length, end);
  for (let i = Math.max(0, start); i < safeEnd; i += 1) {
    if (chars[i] !== '\n') chars[i] = ' ';
  }
}

function getLineRanges(text: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      ranges.push({ start, end: i });
      start = i + 1;
    }
  }
  ranges.push({ start, end: text.length });
  return ranges;
}

/**
 * Masks non-prose Markdown regions with spaces while preserving character offsets and newlines.
 * Uses linear-time O(N) single-pass scanners to avoid ReDoS backtracking on untrusted inputs.
 * Excludes YAML frontmatter (LF/CRLF), fenced code blocks (including indented blocks in lists),
 * inline code, Markdown link destinations, bare URLs, HTML comments, HTML tags, and blockquotes.
 */
export function maskNonProse(text: string): MaskedDocument {
  const len = text.length;
  const chars = text.split('');
  const lineRanges = getLineRanges(text);

  // 1. YAML frontmatter at start of file (LF or CRLF)
  let startLine = 0;
  if (lineRanges.length >= 2) {
    const first = text.slice(lineRanges[0].start, lineRanges[0].end);
    if (first === '---' || first === '---\r') {
      for (let i = 1; i < lineRanges.length; i += 1) {
        const line = text.slice(lineRanges[i].start, lineRanges[i].end);
        if (line === '---' || line === '---\r') {
          const endOffset = lineRanges[i].end < len ? lineRanges[i].end + 1 : lineRanges[i].end;
          maskRange(chars, 0, endOffset);
          startLine = i + 1;
          break;
        }
      }
    }
  }

  // 2. Fenced code blocks (``` or ~~~, including indented blocks inside lists)
  let fenceChar = '';
  let fenceLen = 0;
  for (let i = startLine; i < lineRanges.length; i += 1) {
    const { start, end } = lineRanges[i];
    const line = text.slice(start, end);
    if (fenceChar) {
      maskRange(chars, start, end);
      let pos = 0;
      while (pos < line.length && (line[pos] === ' ' || line[pos] === '\t')) pos += 1;
      let run = 0;
      while (pos + run < line.length && line[pos + run] === fenceChar) run += 1;
      if (run >= fenceLen) {
        let tail = pos + run;
        while (tail < line.length && (line[tail] === ' ' || line[tail] === '\t' || line[tail] === '\r')) {
          tail += 1;
        }
        if (tail === line.length) {
          fenceChar = '';
          fenceLen = 0;
        }
      }
      continue;
    }

    let pos = 0;
    while (pos < line.length && (line[pos] === ' ' || line[pos] === '\t')) pos += 1;
    const ch = line[pos];
    if (ch === '`' || ch === '~') {
      let run = 0;
      while (pos + run < line.length && line[pos + run] === ch) run += 1;
      if (run >= 3) {
        // CommonMark: backtick info strings cannot contain backticks
        if (ch === '`' && line.slice(pos + run).includes('`')) continue;
        fenceChar = ch;
        fenceLen = run;
        maskRange(chars, start, end);
      }
    }
  }

  // 2.5. 4-space indented code blocks (when not a list item and preceded by blank line or indented code)
  let prevBlankOrIndentedCode = true;
  for (let i = startLine; i < lineRanges.length; i += 1) {
    const { start, end } = lineRanges[i];
    let allMaskedBlank = true;
    for (let k = start; k < end; k += 1) {
      if (chars[k] !== ' ' && chars[k] !== '\t' && chars[k] !== '\r') {
        allMaskedBlank = false;
        break;
      }
    }
    if (allMaskedBlank) {
      let origBlank = true;
      for (let k = start; k < end; k += 1) {
        if (text[k] !== ' ' && text[k] !== '\t' && text[k] !== '\r') {
          origBlank = false;
          break;
        }
      }
      prevBlankOrIndentedCode = origBlank || prevBlankOrIndentedCode;
      continue;
    }
    const isIndented =
      (end - start >= 4 && text[start] === ' ' && text[start + 1] === ' ' && text[start + 2] === ' ' && text[start + 3] === ' ') ||
      (end > start && text[start] === '\t');
    if (isIndented && prevBlankOrIndentedCode) {
      let p = start;
      while (p < end && (text[p] === ' ' || text[p] === '\t')) p += 1;
      const isListMarker =
        (p + 1 < end && (text[p] === '-' || text[p] === '*' || text[p] === '+') && (text[p + 1] === ' ' || text[p + 1] === '\t')) ||
        /^\d+\.[ \t]/.test(text.slice(p, Math.min(end, p + 8)));
      if (!isListMarker) {
        maskRange(chars, start, end);
        prevBlankOrIndentedCode = true;
        continue;
      }
    }
    prevBlankOrIndentedCode = false;
  }

  // 3. HTML comments (<!-- ... -->) in linear time
  let commentPos = 0;
  while (commentPos < len) {
    const open = text.indexOf('<!--', commentPos);
    if (open === -1) break;
    if (chars[open] === ' ' && text[open] !== ' ') {
      commentPos = open + 4;
      continue;
    }
    const close = text.indexOf('-->', open + 4);
    if (close === -1) break;
    maskRange(chars, open, close + 3);
    commentPos = close + 3;
  }

  // 4. Blockquotes (lines whose unmasked text starts with optional whitespace + '>')
  for (let i = startLine; i < lineRanges.length; i += 1) {
    const { start, end } = lineRanges[i];
    let pos = start;
    while (pos < end && (chars[pos] === ' ' || chars[pos] === '\t')) pos += 1;
    if (pos < end && chars[pos] === '>') {
      maskRange(chars, start, end);
    }
  }

  // 5. CommonMark inline code spans (supports multi-backtick runs and wraps within a paragraph)
  let codeCursor = startLine < lineRanges.length ? lineRanges[startLine].start : 0;
  const unclosedTickLens = new Set<number>();
  while (codeCursor < len) {
    if (chars[codeCursor] !== '`') {
      if (chars[codeCursor] === '\n') {
        let next = codeCursor + 1;
        while (next < len && (chars[next] === ' ' || chars[next] === '\t' || chars[next] === '\r')) next += 1;
        if (next < len && chars[next] === '\n') {
          unclosedTickLens.clear();
        }
      }
      codeCursor += 1;
      continue;
    }
    let tickRun = 0;
    while (codeCursor + tickRun < len && chars[codeCursor + tickRun] === '`') {
      tickRun += 1;
    }
    if (unclosedTickLens.has(tickRun)) {
      codeCursor += tickRun;
      continue;
    }
    // Find matching exact-length closing backtick run before a blank line (paragraph boundary)
    let search = codeCursor + tickRun;
    let foundClose = -1;
    while (search < len) {
      if (chars[search] === '\n') {
        let next = search + 1;
        while (next < len && (chars[next] === ' ' || chars[next] === '\t' || chars[next] === '\r')) next += 1;
        if (next < len && chars[next] === '\n') break;
        search += 1;
        continue;
      }
      if (chars[search] === '`') {
        let closeRun = 0;
        while (search + closeRun < len && chars[search + closeRun] === '`') closeRun += 1;
        if (closeRun === tickRun) {
          foundClose = search;
          break;
        }
        search += closeRun;
        continue;
      }
      search += 1;
    }
    if (foundClose !== -1) {
      maskRange(chars, codeCursor, foundClose + tickRun);
      codeCursor = foundClose + tickRun;
    } else {
      unclosedTickLens.add(tickRun);
      codeCursor += tickRun;
    }
  }

  // 6. Markdown link destinations: [label](dest) -> mask dest only, preserve label
  for (let i = startLine; i < lineRanges.length; i += 1) {
    const { start, end } = lineRanges[i];
    let pos = start;
    while (pos + 1 < end) {
      if (chars[pos] === ']' && chars[pos + 1] === '(') {
        let depth = 1;
        let scan = pos + 2;
        while (scan < end && depth > 0) {
          if (chars[scan] === '(') depth += 1;
          else if (chars[scan] === ')') depth -= 1;
          scan += 1;
        }
        if (depth === 0) {
          maskRange(chars, pos + 2, scan - 1);
          pos = scan;
          continue;
        }
      }
      pos += 1;
    }
  }

  // 7. Bare URLs
  let current = chars.join('');
  current = current.replace(/https?:\/\/[^\s)>\]]+/g, (m) => replaceWithSpacesPreserveNewlines(m));
  for (let i = 0; i < len; i += 1) {
    chars[i] = current[i];
  }

  // 8. HTML tags (linear single-pass scanner, no backtracking)
  let tagPos = 0;
  while (tagPos < len) {
    if (chars[tagPos] !== '<') {
      tagPos += 1;
      continue;
    }
    let scan = tagPos + 1;
    if (scan < len && chars[scan] === '/') scan += 1;
    const nameStart = scan;
    if (scan < len && /[A-Za-z]/.test(chars[scan])) {
      scan += 1;
      while (scan < len && /[A-Za-z0-9-]/.test(chars[scan])) scan += 1;
    }
    if (scan === nameStart || scan >= len) {
      tagPos += 1;
      continue;
    }
    const nextCh = chars[scan];
    if (nextCh !== '>' && nextCh !== '/' && nextCh !== ' ' && nextCh !== '\t' && nextCh !== '\n' && nextCh !== '\r') {
      tagPos += 1;
      continue;
    }
    let close = -1;
    let cursor = scan;
    let inQuote = '';
    while (cursor < len) {
      const ch = chars[cursor];
      if (ch === '"' || ch === "'") {
        inQuote = inQuote === ch ? '' : (inQuote || ch);
      } else if (ch === '>' && !inQuote) {
        // Ignore prose arrows like "<token from header -> observe 200 OK"
        if (cursor > 0 && chars[cursor - 1] === '-') {
          break;
        }
        close = cursor;
        break;
      } else if (ch === '<' && !inQuote) {
        break;
      } else if (ch === '\n' && !inQuote) {
        // Avoid unclosed "<placeholder" on one line swallowing text on later lines
        const prev = cursor > 0 && chars[cursor - 1] === '\r' ? chars[cursor - 2] : chars[cursor - 1];
        if (prev !== '"' && prev !== "'") {
          break;
        }
      }
      cursor += 1;
    }
    if (close !== -1) {
      maskRange(chars, tagPos, close + 1);
      tagPos = close + 1;
    } else {
      // Unclosed '<tag ...' with no '>' before next '<', arrow, newline, or EOF: skip safely
      tagPos = Math.max(tagPos + 1, cursor);
    }
  }

  // 9. Normalize typographic apostrophes/single quotes on masked scan view (1:1 offset preserving)
  for (let i = 0; i < len; i += 1) {
    if (chars[i] === '\u2019' || chars[i] === '\u2018') {
      chars[i] = "'";
    }
  }

  return {
    masked: chars.join(''),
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
  let fenceChar = '';
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const lineText = lines[i];

    // Skip directives inside fenced code blocks so PoC/HTML samples cannot disable scanning.
    const trimmed = lineText.replace(/^[ \t]+/, '');
    if (fenceChar) {
      let run = 0;
      while (run < trimmed.length && trimmed[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmed.slice(run).trim() === '') {
        fenceChar = '';
        fenceLen = 0;
      }
      continue;
    }
    if (trimmed[0] === '`' || trimmed[0] === '~') {
      let run = 0;
      while (run < trimmed.length && trimmed[run] === trimmed[0]) run += 1;
      if (run >= 3 && !(trimmed[0] === '`' && trimmed.slice(run).includes('`'))) {
        fenceChar = trimmed[0];
        fenceLen = run;
        continue;
      }
    }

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
