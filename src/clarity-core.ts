import { isRuleIgnoredAtLine, maskNonProse, offsetToLineCol, parseIgnoreDirectives } from './parser.ts';
import type { ClarityIssue, ClarityMetrics, ClarityReport } from './types.ts';

const HEADING_RE = /^#{1,6}\s+/;
const LIST_ITEM_RE = /^\s*(?:[-*+]|\d+\.)\s+/;
const TABLE_ROW_RE = /^\s*\|/;
const ABBREVIATION_END_RE =
  /(?:^|[\s(])(?:e\.g|i\.e|vs|etc|fig|ref|no|dr|mr|ms|prof|inc|ltd|sec|ch|approx|al|u\.s)\.$/i;
const PARALLEL_SCOPE_PREFIX_RE =
  /^\s*(?:on\s+(?:primary|replica|secondary|leader|follower)|in\s+(?:staging|prod|production|dev|local)|step\s+\d+|for\s+(?:reads|writes|admin|users))\b/i;
const CLAUSE_CHAINER_RE = /,\s*(?:which|while|whereas|thereby|whereby|resulting in|allowing|enabling|meaning that)\b|;/gi;
const OF_CHAIN_RE = /\b(?:the|a|an)\s+[a-z]+\s+of\s+(?:the\s+)?[a-z]+(?:\s+[a-z]+)?\s+of\s+(?:the\s+)?[a-z]+(?:\s+[a-z]+)?\s+of\b/i;
const WEAK_VERB_RE = /\b(?:perform|performs|performed|conduct|conducts|conducted|facilitate|facilitates|facilitated|utilize|utilizes|utilized|achieve|achieves|achieved|provide|provides|provided|enable|enables|enabled)\b/i;
const NOMINALIZATION_RE = /\b[a-z]{5,}(?:tion|sion|ment|ance|ence|ity)\b/gi;
const CONTRAST_MARKER_RE = /\b(?:however|instead|unlike|whereas|before|after|rollback|tradeoff|alternatively)\b/i;

const TECHNICAL_NOUN_ALLOWLIST = new Set([
  'authentication',
  'authorization',
  'configuration',
  'implementation',
  'implement',
  'document',
  'comment',
  'segment',
  'security',
  'penetration',
  'enumeration',
  'exfiltration',
  'impersonation',
  'obfuscation',
  'segmentation',
  'sanitization',
  'transaction',
  'isolation',
  'compaction',
  'persistence',
  'compression',
  'enforcement',
  'allocation',
  'replication',
  'partition',
  'instrumentation',
  'observability',
  'durability',
  'concurrency',
  'consistency',
  'session',
  'version',
  'operation',
  'function',
  'response',
  'statement',
  'argument',
  'deployment',
  'performance',
  'vulnerability',
  'execution',
  'injection',
  'application',
  'permission',
  'connection',
  'production',
  'environment',
  'requirement',
  'documentation',
  'description',
  'information',
  'exploitation',
  'remediation',
  'mitigation',
  'escalation',
  'validation',
  'verification',
  'serialization',
  'deserialization',
  'encryption',
  'migration',
  'integration',
  'exception',
  'extension',
  'component',
  'dependency',
  'capability',
  'compatibility',
  'reliability',
  'availability',
  'integrity',
  'confidentiality',
  'delegation',
  'enrollment',
  'authority',
  'elevation',
  'identity',
  'management',
  'assignment',
  'movement',
  'rotation',
  'revocation',
  'reflection',
  'redirection',
  'inclusion',
  'reference',
  'entity',
  'federation',
  'certificate',
  'compromise',
]);

const STOPWORDS = new Set([
  'this', 'that', 'with', 'from', 'into', 'onto', 'upon', 'about', 'which', 'while',
  'where', 'when', 'what', 'there', 'their', 'they', 'them', 'have', 'been', 'were',
  'would', 'could', 'should', 'might', 'also', 'very', 'more', 'most', 'some', 'such',
  'only', 'other', 'than', 'then', 'does', 'done', 'will', 'each', 'both', 'over',
  'under', 'through', 'between', 'during', 'using', 'used', 'allows', 'allow', 'makes',
  'make', 'result', 'results', 'therefore', 'because', 'however', 'thus', 'these',
  'those', 'being', 'having', 'without', 'within', 'across', 'after', 'before',
]);

export function clarityKeyForIssue(issue: { rule: string; sentence: string }): string {
  return `clarity:${issue.rule}:${issue.sentence.trim().toLowerCase().slice(0, 80)}`;
}

interface ParsedSentence {
  text: string;
  maskedText: string;
  words: number;
  offset: number;
  line: number;
}

interface ParsedParagraph {
  start: number;
  end: number;
  text: string;
  maskedText: string;
  line: number;
  sentences: ParsedSentence[];
  words: number;
  isList?: boolean;
}

function countProseWords(maskedSlice: string): number {
  const tokens = maskedSlice.match(/[A-Za-z0-9][A-Za-z0-9'-]*/g);
  return tokens ? tokens.length : 0;
}

function splitParagraphSentences(
  original: string,
  masked: string,
  lineStarts: number[],
  blockStart: number,
  blockEnd: number,
): ParsedSentence[] {
  const out: ParsedSentence[] = [];
  let sentStart = blockStart;

  const pushSlice = (rawStart: number, rawEnd: number) => {
    let s = rawStart;
    let e = rawEnd;
    while (s < e && /\s/.test(original[s])) s += 1;
    while (e > s && /\s/.test(original[e - 1])) e -= 1;
    if (e <= s) return;
    const maskedText = masked.slice(s, e);
    const words = countProseWords(maskedText);
    if (words < 3) return;
    const text = original.slice(s, e);
    const pos = offsetToLineCol(lineStarts, s);
    out.push({ text, maskedText, words, offset: s, line: pos.line });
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
  return out;
}

function stemWord(word: string): string {
  const w = word.toLowerCase();
  if (w.length > 6 && w.endsWith('ing')) return w.slice(0, -3);
  if (w.length > 5 && w.endsWith('ed')) return w.slice(0, -2);
  if (w.length > 5 && w.endsWith('es')) return w.slice(0, -2);
  if (w.length > 4 && w.endsWith('s')) return w.slice(0, -1);
  return w;
}

function extractContentStems(maskedText: string): Set<string> {
  const words = maskedText.toLowerCase().match(/[a-z]{4,}/g) ?? [];
  const stems = new Set<string>();
  for (const w of words) {
    if (STOPWORDS.has(w)) continue;
    stems.add(stemWord(w));
  }
  return stems;
}

export function runClarityScan(
  text: string,
  options: { disabledRules?: string[] } = {},
): ClarityReport {
  const disabled = new Set((options.disabledRules ?? []).map((r) => r.toLowerCase()));
  const isDisabled = (ruleId: string) =>
    disabled.has(ruleId.toLowerCase()) ||
    disabled.has(ruleId.replace(/^clarity\./i, '').toLowerCase());
  const doc = maskNonProse(text);
  const directives = parseIgnoreDirectives(text);
  const lines = doc.original.split('\n');
  const paragraphs: ParsedParagraph[] = [];

  let blockStart = -1;
  let blockEnd = -1;
  let activeListSentences: ParsedSentence[] = [];
  let activeListStart = -1;
  let activeListLine = 1;

  const flushList = () => {
    if (activeListSentences.length > 0) {
      const last = activeListSentences[activeListSentences.length - 1];
      paragraphs.push({
        start: activeListStart,
        end: last.offset + last.text.length,
        text: '',
        maskedText: '',
        line: activeListLine,
        sentences: activeListSentences,
        words: activeListSentences.reduce((sum, s) => sum + s.words, 0),
        isList: true,
      });
    }
    activeListSentences = [];
    activeListStart = -1;
  };

  const flush = () => {
    if (blockStart === -1 || blockEnd <= blockStart) return;
    const maskedText = doc.masked.slice(blockStart, blockEnd);
    const words = countProseWords(maskedText);
    if (words > 0) {
      const sentences = splitParagraphSentences(
        doc.original,
        doc.masked,
        doc.lineStarts,
        blockStart,
        blockEnd,
      );
      const pos = offsetToLineCol(doc.lineStarts, blockStart);
      paragraphs.push({
        start: blockStart,
        end: blockEnd,
        text: doc.original.slice(blockStart, blockEnd).trim(),
        maskedText,
        line: pos.line,
        sentences,
        words,
      });
    }
    blockStart = -1;
    blockEnd = -1;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const start = doc.lineStarts[i];
    const lineLen = lines[i].length;
    const end = start + lineLen;
    const rawLine = lines[i];
    const maskedLine = doc.masked.slice(start, end);
    const trimmedMasked = maskedLine.trim();
    const trimmedRaw = rawLine.trim();

    if (LIST_ITEM_RE.test(rawLine) && trimmedMasked) {
      flush();
      const markerMatch = rawLine.match(LIST_ITEM_RE);
      const bodyStart = start + (markerMatch ? markerMatch[0].length : 0);
      const itemSentences = splitParagraphSentences(
        doc.original,
        doc.masked,
        doc.lineStarts,
        bodyStart,
        end,
      );
      if (itemSentences.length > 0) {
        if (activeListStart === -1) {
          activeListStart = start;
          activeListLine = i + 1;
        }
        activeListSentences.push(...itemSentences);
      }
      continue;
    }

    const isNonParagraphLine =
      !trimmedMasked ||
      HEADING_RE.test(trimmedRaw) ||
      TABLE_ROW_RE.test(rawLine);

    if (isNonParagraphLine) {
      flush();
      flushList();
      continue;
    }

    flushList();
    if (blockStart === -1) blockStart = start;
    blockEnd = end;
  }
  flush();
  flushList();

  const issues: ClarityIssue[] = [];
  let totalSentenceWords = 0;
  let sentenceCount = 0;
  let longestSentenceWords = 0;
  let longestSentenceText = '';

  for (const para of paragraphs) {
    // 1. Wall-of-text paragraph detector (skip bullet lists and terse multi-sentence timelines)
    if (
      !para.isList &&
      (para.words >= 120 || (para.words >= 80 && para.sentences.length >= 6)) &&
      !isRuleIgnoredAtLine(directives, para.line, 'clarity.DenseParagraph')
    ) {
      const preview = para.text.slice(0, 80).replace(/\s+/g, ' ').trim();
      issues.push({
        rule: 'clarity.DenseParagraph',
        match: preview + (para.text.length > 80 ? '...' : ''),
        sentence: para.sentences[0]?.text ?? para.text,
        message: `Dense paragraph (${para.words} words, ${para.sentences.length} sentences): split into shorter paragraphs or bullets.`,
        line: para.line,
        offset: para.start,
      });
    }

    for (let sIdx = 0; sIdx < para.sentences.length; sIdx += 1) {
      const sent = para.sentences[sIdx];
      sentenceCount += 1;
      totalSentenceWords += sent.words;
      if (sent.words > longestSentenceWords) {
        longestSentenceWords = sent.words;
        longestSentenceText = sent.text;
      }

      // 2. Run-on sentence & clause stacking
      const chainers = [...sent.maskedText.matchAll(CLAUSE_CHAINER_RE)];
      if (
        (sent.words >= 38 || (sent.words >= 30 && chainers.length >= 2)) &&
        !isRuleIgnoredAtLine(directives, sent.line, 'clarity.RunOnSentence')
      ) {
        const splitHint = chainers[0] ? `Consider splitting at "${chainers[0][0].trim()}".` : 'Split into two shorter sentences.';
        issues.push({
          rule: 'clarity.RunOnSentence',
          match: sent.text.slice(0, 75).replace(/\s+/g, ' ').trim() + (sent.text.length > 75 ? '...' : ''),
          sentence: sent.text,
          message: `Long sentence (${sent.words} words${chainers.length > 0 ? `, ${chainers.length} chained clauses` : ''}). ${splitHint}`,
          hint: splitHint,
          line: sent.line,
          offset: sent.offset,
        });
      }

      // 3. Abstract fog (3+ chained "of" phrases OR 3+ abstract nominalizations + weak verb)
      const hasOfChain = OF_CHAIN_RE.test(sent.maskedText);
      const nomMatches = (sent.maskedText.match(NOMINALIZATION_RE) ?? [])
        .map((w) => w.toLowerCase())
        .filter((w) => !TECHNICAL_NOUN_ALLOWLIST.has(w));
      const uniqueNoms = new Set(nomMatches);
      const hasWeakNomPileup = uniqueNoms.size >= 3 && WEAK_VERB_RE.test(sent.maskedText);

      if ((hasOfChain || hasWeakNomPileup) && !isRuleIgnoredAtLine(directives, sent.line, 'clarity.AbstractFog')) {
        issues.push({
          rule: 'clarity.AbstractFog',
          match: sent.text.slice(0, 75).replace(/\s+/g, ' ').trim() + (sent.text.length > 75 ? '...' : ''),
          sentence: sent.text,
          message: hasOfChain
            ? 'Stacked "of" phrase chain; name the actor and use a direct verb.'
            : `Abstract noun pileup (${[...uniqueNoms].slice(0, 3).join(', ')}); swap the weak verb for a direct action.`,
          line: sent.line,
          offset: sent.offset,
        });
      }

      // 4. Adjacent-sentence redundancy ("Semantic Echo") - prose paragraphs only, not parallel list items
      if (!para.isList && sIdx > 0 && !isRuleIgnoredAtLine(directives, sent.line, 'clarity.RedundantEcho')) {
        const prev = para.sentences[sIdx - 1];
        const isParallelContrast =
          PARALLEL_SCOPE_PREFIX_RE.test(prev.maskedText) &&
          PARALLEL_SCOPE_PREFIX_RE.test(sent.maskedText) &&
          prev.maskedText.trim().split(/\s+/).slice(0, 2).join(' ').toLowerCase() !==
            sent.maskedText.trim().split(/\s+/).slice(0, 2).join(' ').toLowerCase();
        if (!CONTRAST_MARKER_RE.test(sent.maskedText) && !isParallelContrast) {
          const prevStems = extractContentStems(prev.maskedText);
          const currStems = extractContentStems(sent.maskedText);
          if (prevStems.size >= 5 && currStems.size >= 5) {
            let shared = 0;
            for (const stem of currStems) {
              if (prevStems.has(stem)) shared += 1;
            }
            const overlap = shared / Math.min(prevStems.size, currStems.size);
            if (shared >= 3 && overlap >= 0.55) {
              issues.push({
                rule: 'clarity.RedundantEcho',
                match: sent.text.slice(0, 75).replace(/\s+/g, ' ').trim() + (sent.text.length > 75 ? '...' : ''),
                sentence: sent.text,
                message: `Repeats the previous sentence (${Math.round(overlap * 100)}% word overlap); cut or merge for conciseness.`,
                canCut: true,
                line: sent.line,
                offset: sent.offset,
              });
            }
          }
        }
      }
    }
  }

  const allProseWords = countProseWords(doc.masked);
  const metrics: ClarityMetrics = {
    sentenceCount,
    avgSentenceWords: sentenceCount > 0 ? Math.round((totalSentenceWords / sentenceCount) * 10) / 10 : 0,
    longestSentenceWords,
    longestSentenceText,
    readingTimeSeconds: allProseWords > 0 ? Math.max(5, Math.round((allProseWords / 220) * 60)) : 0,
  };

  issues.sort((a, b) => a.offset - b.offset);
  const filteredIssues = disabled.size > 0 ? issues.filter((i) => !isDisabled(i.rule)) : issues;
  return { metrics, issues: filteredIssues };
}
