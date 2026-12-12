import { createHash } from 'node:crypto';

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
 * Excludes YAML frontmatter, fenced code blocks, inline code, URLs, HTML comments, and blockquotes.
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

export function hashText(input: string): string {
  const normalized = input.replace(/\s+/g, ' ').trim();
  return createHash('sha256').update(normalized).digest('hex');
}
