import type { AnswerableConfig } from './config.ts';
import { analyzeDraft } from './engine.ts';
import { countWords } from './parser.ts';
import { evaluateFirmPolicy } from './policy-core.ts';
import { scanScopeAndSecrets } from './scope-core.ts';
import type { EngagementScope, FirmPolicy, Mode, Profile, ScopeSecurityFinding } from './types.ts';
import { readZip, writeZip } from './zip.ts';

export interface DocxParagraph {
  index: number;
  start: number;
  end: number;
  rawXml: string;
  text: string;
  isHeading: boolean;
  headingLevel: number;
  isCode?: boolean;
  tableRowId?: number;
  tableCellIndex?: number;
}

export interface DocxCommentItem {
  id: number;
  paragraphIndex: number;
  sectionTitle: string;
  category: 'scope_secret' | 'mismatch' | 'tell' | 'bloat' | 'claim' | 'policy';
  severity: 'critical' | 'high' | 'medium';
  message: string;
  excerpt: string;
}

export interface DocxHeaderFooterFinding {
  partName: string;
  findings: ScopeSecurityFinding[];
}

export interface DocxSectionReport {
  title: string;
  paragraphIndices: number[];
  wordCount: number;
  tells: number;
  bloat: number;
  mismatches: number;
  claims: number;
  scopeFindings: number;
  policyViolations: number;
}

export interface DocxQaReport {
  passed: boolean;
  totalParagraphs: number;
  sections: DocxSectionReport[];
  comments: DocxCommentItem[];
  headerFooterFindings: DocxHeaderFooterFinding[];
  totals: {
    tells: number;
    bloat: number;
    mismatches: number;
    claims: number;
    scopeFindings: number;
    policyViolations: number;
    headerFooterLeaks: number;
  };
  evidenceSummary?: string;
}

const COMMENTS_CONTENT_TYPE =
  'application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml';
const COMMENTS_REL_TYPE =
  'http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments';

function unescapeXml(raw: string): string {
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&amp;/g, '&');
}

function escapeXml(raw: string): string {
  return raw
    // Strip characters disallowed in XML 1.0
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const CODE_STYLE_RE =
  /(?:^code\b|code\s*block|source\s*code|verbatim|monospace|preformatted|html\s*pre|terminal|console|listing)/i;
const MONOSPACE_FONT_RE =
  /(?:Courier|Consolas|Menlo|Monaco|DejaVu Sans Mono|Liberation Mono|Fira Code|JetBrains Mono|Source Code Pro|Cascadia|SF Mono|Lucida Console|Roboto Mono)/i;

function isNamedOpenTag(
  xml: string,
  ltPos: number,
  tagName: string,
): { endPos: number; selfClosing: boolean } | null {
  if (!xml.startsWith(tagName, ltPos)) return null;
  const next = xml[ltPos + tagName.length];
  if (next !== ' ' && next !== '\t' && next !== '\r' && next !== '\n' && next !== '>' && next !== '/') {
    return null;
  }
  const gtPos = xml.indexOf('>', ltPos + tagName.length);
  if (gtPos === -1) return null;
  return {
    endPos: gtPos + 1,
    selfClosing: xml[gtPos - 1] === '/',
  };
}

function isParagraphOpenTag(xml: string, ltPos: number): { endPos: number; selfClosing: boolean } | null {
  return isNamedOpenTag(xml, ltPos, '<w:p');
}

function detectCodeParagraph(pXml: string): boolean {
  const withoutDel = pXml
    .replace(/<w:del(?:\s[^>]*)?>[\s\S]*?<\/w:del>/g, '')
    .replace(/<w:delText(?:\s[^>]*)?>[\s\S]*?<\/w:delText>/g, '');

  const pPrMatch = withoutDel.match(/<w:pPr(?:\s[^>]*)?>([\s\S]*?)<\/w:pPr>/);
  if (pPrMatch) {
    const pPr = pPrMatch[1];
    const styleMatch = pPr.match(/<w:pStyle\s+[^>]*w:val="([^"]+)"/);
    if (styleMatch && CODE_STYLE_RE.test(styleMatch[1].trim())) {
      return true;
    }
    const pPrFontsMatch = pPr.match(/<w:rFonts\b[^>]*>/);
    if (pPrFontsMatch && MONOSPACE_FONT_RE.test(pPrFontsMatch[0])) {
      return true;
    }
  }

  let textRunCount = 0;
  for (const runMatch of withoutDel.matchAll(/<w:r(?:\s[^>]*)?>([\s\S]*?)<\/w:r>/g)) {
    const runXml = runMatch[1];
    const hasNonWhitespaceText = [...runXml.matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g)].some(
      (tm) => unescapeXml(tm[1]).trim().length > 0,
    );
    if (!hasNonWhitespaceText) continue;
    textRunCount += 1;
    const runFontsMatch = runXml.match(/<w:rFonts\b[^>]*>/);
    if (!runFontsMatch || !MONOSPACE_FONT_RE.test(runFontsMatch[0])) {
      return false;
    }
  }
  return textRunCount > 0;
}

function extractParagraphText(pXml: string): string {
  // Remove tracked deletion blocks so deleted text is not scanned or leaked.
  const withoutDel = pXml
    .replace(/<w:del(?:\s[^>]*)?>[\s\S]*?<\/w:del>/g, '')
    .replace(/<w:delText(?:\s[^>]*)?>[\s\S]*?<\/w:delText>/g, '');

  const parts: string[] = [];
  const tokenRe = /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\s*\/>|<w:br(?:\s[^>]*)?\/>|<w:cr\s*\/>/g;
  for (const m of withoutDel.matchAll(tokenRe)) {
    if (m[1] !== undefined) {
      parts.push(unescapeXml(m[1]));
    } else if (m[0].startsWith('<w:tab')) {
      parts.push('\t');
    } else {
      parts.push('\n');
    }
  }
  return parts.join('');
}

function detectHeading(pXml: string): { isHeading: boolean; headingLevel: number } {
  const pPrMatch = pXml.match(/<w:pPr(?:\s[^>]*)?>([\s\S]*?)<\/w:pPr>/);
  if (!pPrMatch) return { isHeading: false, headingLevel: 0 };
  const pPr = pPrMatch[1];
  const styleMatch = pPr.match(/<w:pStyle\s+[^>]*w:val="([^"]+)"/);
  if (styleMatch) {
    const val = styleMatch[1].trim();
    const hMatch = val.match(/^Heading\s*([1-6])$/i);
    if (hMatch) {
      return { isHeading: true, headingLevel: Number.parseInt(hMatch[1], 10) };
    }
    const shortHMatch = val.match(/^H([1-6])$/i);
    if (shortHMatch) {
      return { isHeading: true, headingLevel: Number.parseInt(shortHMatch[1], 10) };
    }
    if (/^Title$/i.test(val)) {
      return { isHeading: true, headingLevel: 1 };
    }
    if (/(?:Finding|Section|Vulnerability)Title|^Subtitle$/i.test(val)) {
      return { isHeading: true, headingLevel: 2 };
    }
  }
  const outlineMatch = pPr.match(/<w:outlineLvl\s+[^>]*w:val="(\d+)"/);
  if (outlineMatch) {
    const lvl = Number.parseInt(outlineMatch[1], 10);
    if (Number.isFinite(lvl) && lvl >= 0 && lvl <= 5) {
      return { isHeading: true, headingLevel: lvl + 1 };
    }
  }
  return { isHeading: false, headingLevel: 0 };
}

export function extractDocxParagraphs(documentXml: string): DocxParagraph[] {
  const paragraphs: DocxParagraph[] = [];
  const pStack: Array<{
    start: number;
    hasChildParagraph: boolean;
    tableRowId?: number;
    tableCellIndex?: number;
  }> = [];
  const rowStack: Array<{ rowId: number; cellIndex: number }> = [];
  let nextRowId = 1;
  let cursor = 0;

  while (cursor < documentXml.length) {
    const nextLt = documentXml.indexOf('<', cursor);
    if (nextLt === -1) break;

    if (documentXml.startsWith('</w:tr>', nextLt)) {
      if (rowStack.length > 0) rowStack.pop();
      cursor = nextLt + 7;
      continue;
    }

    const trOpen = isNamedOpenTag(documentXml, nextLt, '<w:tr');
    if (trOpen) {
      if (!trOpen.selfClosing) {
        rowStack.push({ rowId: nextRowId++, cellIndex: -1 });
      }
      cursor = trOpen.endPos;
      continue;
    }

    const tcOpen = isNamedOpenTag(documentXml, nextLt, '<w:tc');
    if (tcOpen) {
      if (!tcOpen.selfClosing && rowStack.length > 0) {
        rowStack[rowStack.length - 1].cellIndex += 1;
      }
      cursor = tcOpen.endPos;
      continue;
    }

    if (documentXml.startsWith('</w:p>', nextLt)) {
      const top = pStack.pop();
      if (top && !top.hasChildParagraph) {
        const end = nextLt + 6;
        const rawXml = documentXml.slice(top.start, end);
        const heading = detectHeading(rawXml);
        const isCode = !heading.isHeading && detectCodeParagraph(rawXml);
        paragraphs.push({
          index: paragraphs.length,
          start: top.start,
          end,
          rawXml,
          text: extractParagraphText(rawXml),
          isHeading: heading.isHeading,
          headingLevel: heading.headingLevel,
          ...(isCode ? { isCode: true } : {}),
          ...(top.tableRowId !== undefined ? { tableRowId: top.tableRowId } : {}),
          ...(top.tableCellIndex !== undefined ? { tableCellIndex: top.tableCellIndex } : {}),
        });
      }
      cursor = nextLt + 6;
      continue;
    }

    const open = isParagraphOpenTag(documentXml, nextLt);
    if (open) {
      if (!open.selfClosing) {
        if (pStack.length > 0) {
          pStack[pStack.length - 1].hasChildParagraph = true;
        }
        const activeRow = rowStack.length > 0 ? rowStack[rowStack.length - 1] : undefined;
        pStack.push({
          start: nextLt,
          hasChildParagraph: false,
          ...(activeRow ? { tableRowId: activeRow.rowId, tableCellIndex: Math.max(0, activeRow.cellIndex) } : {}),
        });
      }
      cursor = open.endPos;
      continue;
    }

    cursor = nextLt + 1;
  }

  // Keep leaf paragraphs sorted strictly by document offset (index already matches insertion order
  // except when nested paragraphs close earlier, so normalize index after sorting).
  paragraphs.sort((a, b) => a.start - b.start);
  return paragraphs.map((p, i) => ({ ...p, index: i }));
}

function findParagraphForOffset(
  ranges: Array<{ paragraphIndex: number; start: number; end: number }>,
  offset: number | undefined,
  fallbackParagraphIndex: number,
): number {
  if (typeof offset === 'number' && Number.isFinite(offset)) {
    for (const r of ranges) {
      if (offset >= r.start && offset <= r.end) {
        return r.paragraphIndex;
      }
    }
    let best = fallbackParagraphIndex;
    let bestDist = Infinity;
    for (const r of ranges) {
      const dist = offset < r.start ? r.start - offset : offset - r.end;
      if (dist < bestDist) {
        bestDist = dist;
        best = r.paragraphIndex;
      }
    }
    return best;
  }
  return fallbackParagraphIndex;
}

function findParagraphForLine(
  sectionText: string,
  line: number,
  ranges: Array<{ paragraphIndex: number; start: number; end: number }>,
  fallbackParagraphIndex: number,
): number {
  const lines = sectionText.split('\n');
  const targetIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
  let offset = 0;
  for (let i = 0; i < targetIdx; i += 1) {
    offset += lines[i].length + 1;
  }
  return findParagraphForOffset(ranges, offset, fallbackParagraphIndex);
}

export async function analyzeDocxBuffer(
  docxBuffer: Buffer,
  options: {
    profile?: Profile;
    mode?: Mode;
    groundTruth?: string;
    scope?: EngagementScope;
    policy?: FirmPolicy;
    config?: AnswerableConfig;
    includeClaims?: boolean;
  } = {},
): Promise<DocxQaReport> {
  const profile: Profile = options.profile ?? 'finding';
  const mode: Mode = options.mode ?? 'default';
  const includeClaims = options.includeClaims !== false;
  const entries = readZip(docxBuffer);
  const docEntry = entries.find((e) => e.name === 'word/document.xml');
  if (!docEntry) {
    throw new Error('Invalid DOCX file: missing word/document.xml.');
  }

  const documentXml = docEntry.data.toString('utf8');
  const paragraphs = extractDocxParagraphs(documentXml);

  // Group paragraphs into sections by heading boundaries.
  interface SectionBucket {
    title: string;
    paragraphs: DocxParagraph[];
  }
  const buckets: SectionBucket[] = [];
  let current: SectionBucket | null = null;
  for (const p of paragraphs) {
    if (p.isHeading && p.text.trim()) {
      current = { title: p.text.trim(), paragraphs: [p] };
      buckets.push(current);
      continue;
    }
    if (!current) {
      current = { title: 'Document', paragraphs: [] };
      buckets.push(current);
    }
    current.paragraphs.push(p);
  }

  const sections: DocxSectionReport[] = [];
  const comments: DocxCommentItem[] = [];
  const docTextParts: string[] = [];
  let nextId = 0;
  let evidenceSummary: string | undefined;

  for (const bucket of buckets) {
    const nonEmpty = bucket.paragraphs.filter((p) => p.text.trim().length > 0);
    if (nonEmpty.length === 0) continue;

    const parts: string[] = [];
    const ranges: Array<{ paragraphIndex: number; start: number; end: number }> = [];
    let cursor = 0;

    let idx = 0;
    while (idx < nonEmpty.length) {
      if (parts.length > 0) {
        parts.push('\n\n');
        cursor += 2;
      }

      const p = nonEmpty[idx];

      // Group consecutive paragraphs from the same Word table row when spanning 2+ cells.
      if (p.tableRowId !== undefined) {
        const rowId = p.tableRowId;
        let endIdx = idx + 1;
        while (endIdx < nonEmpty.length && nonEmpty[endIdx].tableRowId === rowId) {
          endIdx += 1;
        }
        const rowParas = nonEmpty.slice(idx, endIdx);
        const cells = new Map<number, DocxParagraph[]>();
        for (const rp of rowParas) {
          const ci = rp.tableCellIndex ?? 0;
          const list = cells.get(ci) ?? [];
          list.push(rp);
          cells.set(ci, list);
        }

        if (cells.size >= 2) {
          const sortedCells = [...cells.entries()].sort((a, b) => a[0] - b[0]);
          const firstCellLastText = sortedCells[0][1][sortedCells[0][1].length - 1].text.trim();
          const twoCellSep = firstCellLastText.endsWith(':') ? ' ' : ': ';
          for (let ci = 0; ci < sortedCells.length; ci += 1) {
            if (ci > 0) {
              const sep = sortedCells.length === 2 ? twoCellSep : ' | ';
              parts.push(sep);
              cursor += sep.length;
            }
            const cellParas = sortedCells[ci][1];
            for (let pi = 0; pi < cellParas.length; pi += 1) {
              if (pi > 0) {
                parts.push(' ');
                cursor += 1;
              }
              const pText = cellParas[pi].text.trim();
              ranges.push({
                paragraphIndex: cellParas[pi].index,
                start: cursor,
                end: cursor + pText.length,
              });
              parts.push(pText);
              cursor += pText.length;
            }
          }
          idx = endIdx;
          continue;
        }
      }

      // Group consecutive non-table monospace/code-styled paragraphs into a fenced Markdown code block.
      if (p.isCode && !p.text.trim().startsWith('```')) {
        let endIdx = idx + 1;
        while (
          endIdx < nonEmpty.length &&
          nonEmpty[endIdx].isCode &&
          nonEmpty[endIdx].tableRowId === undefined &&
          !nonEmpty[endIdx].text.trim().startsWith('```')
        ) {
          endIdx += 1;
        }
        parts.push('```\n');
        cursor += 4;
        for (let ci = idx; ci < endIdx; ci += 1) {
          if (ci > idx) {
            parts.push('\n');
            cursor += 1;
          }
          const pText = nonEmpty[ci].text.trim();
          ranges.push({
            paragraphIndex: nonEmpty[ci].index,
            start: cursor,
            end: cursor + pText.length,
          });
          parts.push(pText);
          cursor += pText.length;
        }
        parts.push('\n```');
        cursor += 4;
        idx = endIdx;
        continue;
      }

      const pText = p.text.trim();
      ranges.push({
        paragraphIndex: p.index,
        start: cursor,
        end: cursor + pText.length,
      });
      parts.push(pText);
      cursor += pText.length;
      idx += 1;
    }

    const sectionText = parts.join('');
    docTextParts.push(sectionText);
    const fallbackPara = nonEmpty[0].index;
    const analysis = await analyzeDraft(sectionText, {
      profile,
      mode,
      groundTruth: options.groundTruth,
      scope: options.scope,
      config: options.config,
    });
    if (!evidenceSummary && analysis.evidenceSummary) {
      evidenceSummary = analysis.evidenceSummary;
    }

    const scopeFindings = analysis.scopeFindings ?? [];
    for (const f of scopeFindings) {
      const pIdx = findParagraphForOffset(ranges, f.offset, fallbackPara);
      comments.push({
        id: nextId++,
        paragraphIndex: pIdx,
        sectionTitle: bucket.title,
        category: 'scope_secret',
        severity: 'critical',
        message: `[CRITICAL: ${f.category}] ${f.message}`,
        excerpt: f.redactedPreview,
      });
    }

    let mismatchCount = 0;
    let regularClaimCount = 0;
    for (const c of analysis.claims) {
      const pIdx =
        typeof c.offset === 'number'
          ? findParagraphForOffset(ranges, c.offset, fallbackPara)
          : findParagraphForLine(sectionText, c.line, ranges, fallbackPara);
      if (c.groundTruthMismatch || c.diffMismatch) {
        mismatchCount += 1;
        comments.push({
          id: nextId++,
          paragraphIndex: pIdx,
          sectionTitle: bucket.title,
          category: 'mismatch',
          severity: 'high',
          message: `[MISMATCH] ${c.question}`,
          excerpt: c.text.slice(0, 120),
        });
      } else {
        regularClaimCount += 1;
        if (includeClaims) {
          comments.push({
            id: nextId++,
            paragraphIndex: pIdx,
            sectionTitle: bucket.title,
            category: 'claim',
            severity: 'medium',
            message: `[Verify Claim] ${c.question}`,
            excerpt: c.text.slice(0, 120),
          });
        }
      }
    }

    for (const t of analysis.tells) {
      const pIdx = findParagraphForOffset(ranges, t.offset, fallbackPara);
      const sug = t.suggestion ? ` -> "${t.suggestion}"` : '';
      comments.push({
        id: nextId++,
        paragraphIndex: pIdx,
        sectionTitle: bucket.title,
        category: 'tell',
        severity: 'medium',
        message: `[AI Tell: ${t.rule}] "${t.match}"${sug}: ${t.message}`,
        excerpt: t.match,
      });
    }

    for (const b of analysis.bloat) {
      const pIdx = findParagraphForOffset(ranges, b.offset, fallbackPara);
      comments.push({
        id: nextId++,
        paragraphIndex: pIdx,
        sectionTitle: bucket.title,
        category: 'bloat',
        severity: 'medium',
        message: `[Bloat: ${b.rule}] ${b.message}`,
        excerpt: b.match.slice(0, 120),
      });
    }

    const sectionPolicyViolations = evaluateFirmPolicy(sectionText, options.policy, {
      profile,
      skipStructureChecks: true,
    });
    for (const pv of sectionPolicyViolations) {
      const pIdx = findParagraphForOffset(ranges, pv.offset, fallbackPara);
      comments.push({
        id: nextId++,
        paragraphIndex: pIdx,
        sectionTitle: bucket.title,
        category: 'policy',
        severity: pv.severity === 'error' ? 'high' : 'medium',
        message: `[POLICY: ${pv.ruleId}] ${pv.message}`,
        excerpt: pv.match ?? pv.message.slice(0, 120),
      });
    }

    sections.push({
      title: bucket.title,
      paragraphIndices: nonEmpty.map((p) => p.index),
      wordCount: countWords(sectionText),
      tells: analysis.tells.length,
      bloat: analysis.bloat.length,
      mismatches: mismatchCount,
      claims: regularClaimCount,
      scopeFindings: scopeFindings.length,
      policyViolations: sectionPolicyViolations.length,
    });
  }

  // Full-document structural policy checks (requiredSections, requiredMetadata, word count, requireGroundTruth)
  let docPolicyViolationsCount = 0;
  if (options.policy) {
    const combinedText = docTextParts.join('\n\n');
    const structOnlyPolicy: FirmPolicy = { ...options.policy, bannedTerms: undefined };
    const docPolicyViolations = evaluateFirmPolicy(combinedText, structOnlyPolicy, {
      groundTruthUsed: Boolean((options.groundTruth || '').trim()),
      profile,
    });
    docPolicyViolationsCount = docPolicyViolations.filter((v) => v.severity === 'error').length;
    const anchorPara = paragraphs.find((p) => p.text.trim().length > 0)?.index ?? 0;
    for (const pv of docPolicyViolations) {
      comments.push({
        id: nextId++,
        paragraphIndex: anchorPara,
        sectionTitle: 'Document Policy',
        category: 'policy',
        severity: pv.severity === 'error' ? 'high' : 'medium',
        message: `[POLICY: ${pv.ruleId}] ${pv.message}`,
        excerpt: pv.message.slice(0, 120),
      });
    }
  }

  // Scan headers and footers for cross-client NDA leaks and secrets.
  const headerFooterFindings: DocxHeaderFooterFinding[] = [];
  for (const entry of entries) {
    if (!/^word\/(?:header|footer)\d*\.xml$/i.test(entry.name)) continue;
    const partXml = entry.data.toString('utf8');
    const partParagraphs = extractDocxParagraphs(partXml);
    const partText = partParagraphs.map((p) => p.text).filter((t) => t.trim()).join('\n');
    if (!partText) continue;
    const findings = scanScopeAndSecrets(partText, { profile: 'finding', scope: options.scope });
    if (findings.length > 0) {
      headerFooterFindings.push({ partName: entry.name, findings });
    }
  }

  const totals = {
    tells: sections.reduce((sum, s) => sum + s.tells, 0),
    bloat: sections.reduce((sum, s) => sum + s.bloat, 0),
    mismatches: sections.reduce((sum, s) => sum + s.mismatches, 0),
    claims: sections.reduce((sum, s) => sum + s.claims, 0),
    scopeFindings: sections.reduce((sum, s) => sum + s.scopeFindings, 0),
    policyViolations:
      sections.reduce((sum, s) => sum + s.policyViolations, 0) + docPolicyViolationsCount,
    headerFooterLeaks: headerFooterFindings.reduce((sum, h) => sum + h.findings.length, 0),
  };

  const passed =
    totals.tells === 0 &&
    totals.bloat === 0 &&
    totals.mismatches === 0 &&
    totals.scopeFindings === 0 &&
    totals.policyViolations === 0 &&
    totals.headerFooterLeaks === 0;

  return {
    passed,
    totalParagraphs: paragraphs.length,
    sections,
    comments,
    headerFooterFindings,
    totals,
    ...(evidenceSummary ? { evidenceSummary } : {}),
  };
}

function buildCommentXml(
  id: number,
  author: string,
  initials: string,
  dateIso: string,
  message: string,
): string {
  return (
    `<w:comment w:id="${id}" w:author="${escapeXml(author)}" w:initials="${escapeXml(initials)}" w:date="${escapeXml(dateIso)}">` +
    `<w:p><w:r><w:t xml:space="preserve">${escapeXml(message)}</w:t></w:r></w:p>` +
    `</w:comment>`
  );
}

function findMaxCommentId(commentsXml: string): number {
  let maxId = -1;
  for (const m of commentsXml.matchAll(/<w:comment\b[^>]*\bw:id="(\d+)"/g)) {
    const id = Number.parseInt(m[1], 10);
    if (Number.isFinite(id) && id > maxId) maxId = id;
  }
  return maxId;
}

function ensureContentTypesOverride(xml: string): string {
  if (/PartName="\/word\/comments\.xml"/i.test(xml)) {
    return xml;
  }
  const override = `<Override PartName="/word/comments.xml" ContentType="${COMMENTS_CONTENT_TYPE}"/>`;
  if (xml.includes('</Types>')) {
    return xml.replace('</Types>', `${override}</Types>`);
  }
  return xml;
}

function ensureCommentsRelationship(xml: string): string {
  if (xml.includes(COMMENTS_REL_TYPE) || /Target="\/?comments\.xml"/i.test(xml)) {
    return xml;
  }
  let maxRid = 0;
  for (const m of xml.matchAll(/Id="rId(\d+)"/g)) {
    const n = Number.parseInt(m[1], 10);
    if (Number.isFinite(n) && n > maxRid) maxRid = n;
  }
  const nextRid = `rId${maxRid + 1}`;
  const rel = `<Relationship Id="${nextRid}" Type="${COMMENTS_REL_TYPE}" Target="comments.xml"/>`;
  if (xml.includes('</Relationships>')) {
    return xml.replace('</Relationships>', `${rel}</Relationships>`);
  }
  return xml;
}

function findCommentInsertPosition(pXml: string): number {
  // Word requires <w:commentRangeStart/> to appear AFTER <w:pPr>...</w:pPr> (or <w:pPr/>).
  const openTagEnd = pXml.indexOf('>') + 1;
  const afterOpen = pXml.slice(openTagEnd);
  const pPrFull = afterOpen.match(/^(\s*<w:pPr(?:\s[^>]*)?>[\s\S]*?<\/w:pPr>)/);
  if (pPrFull) {
    return openTagEnd + pPrFull[1].length;
  }
  const pPrSelf = afterOpen.match(/^(\s*<w:pPr(?:\s[^>]*)?\/>)/);
  if (pPrSelf) {
    return openTagEnd + pPrSelf[1].length;
  }
  return openTagEnd;
}

export function annotateDocxBuffer(
  docxBuffer: Buffer,
  comments: DocxCommentItem[],
  options: { author?: string; initials?: string; dateIso?: string } = {},
): Buffer {
  const entries = readZip(docxBuffer).map((e) => ({ ...e }));
  if (comments.length === 0) {
    return writeZip(entries);
  }

  const docIdx = entries.findIndex((e) => e.name === 'word/document.xml');
  if (docIdx === -1) {
    throw new Error('Invalid DOCX file: missing word/document.xml.');
  }

  const author = options.author ?? 'Answerable QA';
  const initials = options.initials ?? 'AQ';
  const dateIso = options.dateIso ?? new Date().toISOString();

  const commentsIdx = entries.findIndex((e) => e.name === 'word/comments.xml');
  const existingCommentsXml = commentsIdx !== -1 ? entries[commentsIdx].data.toString('utf8') : null;
  const baseCommentId = existingCommentsXml ? findMaxCommentId(existingCommentsXml) + 1 : 0;

  let docXml = entries[docIdx].data.toString('utf8');
  const paragraphs = extractDocxParagraphs(docXml);
  const paraByIndex = new Map<number, DocxParagraph>();
  for (const p of paragraphs) {
    paraByIndex.set(p.index, p);
  }

  // Assign non-colliding comment IDs and group by target paragraph.
  const newCommentXmlParts: string[] = [];
  const byParagraph = new Map<number, number[]>();
  for (let i = 0; i < comments.length; i += 1) {
    const item = comments[i];
    const targetPara = paraByIndex.get(item.paragraphIndex);
    if (!targetPara) continue;
    const assignedId = baseCommentId + i;
    newCommentXmlParts.push(buildCommentXml(assignedId, author, initials, dateIso, item.message));
    const list = byParagraph.get(targetPara.index) ?? [];
    list.push(assignedId);
    byParagraph.set(targetPara.index, list);
  }

  if (newCommentXmlParts.length === 0) {
    return writeZip(entries);
  }

  // Splice paragraphs in descending end-offset order so earlier offsets stay valid.
  const sortedTargets = [...byParagraph.keys()]
    .map((idx) => paraByIndex.get(idx)!)
    .sort((a, b) => b.end - a.end);

  for (const para of sortedTargets) {
    const ids = byParagraph.get(para.index)!;
    const startsXml = ids.map((id) => `<w:commentRangeStart w:id="${id}"/>`).join('');
    const endsXml = ids
      .map(
        (id) =>
          `<w:commentRangeEnd w:id="${id}"/>` +
          `<w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr><w:commentReference w:id="${id}"/></w:r>`,
      )
      .join('');

    const insertPos = findCommentInsertPosition(para.rawXml);
    const closePos = para.rawXml.lastIndexOf('</w:p>');
    const updatedPara =
      para.rawXml.slice(0, insertPos) +
      startsXml +
      para.rawXml.slice(insertPos, closePos) +
      endsXml +
      para.rawXml.slice(closePos);

    docXml = docXml.slice(0, para.start) + updatedPara + docXml.slice(para.end);
  }

  entries[docIdx].data = Buffer.from(docXml, 'utf8');

  // Update or create word/comments.xml preserving any pre-existing reviewer comments.
  if (commentsIdx !== -1 && existingCommentsXml !== null) {
    const updatedCommentsXml = existingCommentsXml.includes('</w:comments>')
      ? existingCommentsXml.replace('</w:comments>', `${newCommentXmlParts.join('')}</w:comments>`)
      : `${existingCommentsXml}`;
    entries[commentsIdx].data = Buffer.from(updatedCommentsXml, 'utf8');
  } else {
    const newCommentsXml =
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
      `<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
      `${newCommentXmlParts.join('')}` +
      `</w:comments>`;
    entries.push({
      name: 'word/comments.xml',
      data: Buffer.from(newCommentsXml, 'utf8'),
    });
  }

  // Idempotently register [Content_Types].xml override.
  const ctIdx = entries.findIndex((e) => e.name === '[Content_Types].xml');
  if (ctIdx !== -1) {
    const updatedCt = ensureContentTypesOverride(entries[ctIdx].data.toString('utf8'));
    entries[ctIdx].data = Buffer.from(updatedCt, 'utf8');
  }

  // Idempotently register word/_rels/document.xml.rels relationship.
  const relsIdx = entries.findIndex((e) => e.name === 'word/_rels/document.xml.rels');
  if (relsIdx !== -1) {
    const updatedRels = ensureCommentsRelationship(entries[relsIdx].data.toString('utf8'));
    entries[relsIdx].data = Buffer.from(updatedRels, 'utf8');
  } else {
    const newRels =
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
      `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
      `<Relationship Id="rId1" Type="${COMMENTS_REL_TYPE}" Target="comments.xml"/>` +
      `</Relationships>`;
    entries.push({
      name: 'word/_rels/document.xml.rels',
      data: Buffer.from(newRels, 'utf8'),
    });
  }

  return writeZip(entries);
}

export function formatDocxQaReport(
  report: DocxQaReport,
  targetPath: string,
  annotatedPath?: string,
): string {
  const verdict = report.passed ? 'PASS' : 'FAIL';
  const lines = [
    `Answerable DOCX QA Gate: ${verdict} (${targetPath})`,
    `- Sections scanned: ${report.sections.length} (${report.totalParagraphs} paragraphs)`,
    `- Tells: ${report.totals.tells} | Bloat: ${report.totals.bloat} | Mismatches: ${report.totals.mismatches} | Claims: ${report.totals.claims}`,
    `- Scope/Secret leaks: ${report.totals.scopeFindings} body, ${report.totals.headerFooterLeaks} header/footer`,
    ...(report.totals.policyViolations > 0
      ? [`- Policy violations: ${report.totals.policyViolations}`]
      : []),
  ];
  if (report.evidenceSummary) {
    lines.push(`- Evidence parsed: ${report.evidenceSummary}`);
  }
  if (annotatedPath) {
    lines.push(`- Annotated Word report: ${annotatedPath} (${report.comments.length} comment(s))`);
  }
  if (report.headerFooterFindings.length > 0) {
    lines.push('', 'Header/Footer Leaks:');
    for (const hf of report.headerFooterFindings) {
      for (const f of hf.findings) {
        lines.push(`  - [${hf.partName}] ${f.category}: ${f.message}`);
      }
    }
  }
  const failingSections = report.sections.filter(
    (s) => s.tells > 0 || s.bloat > 0 || s.mismatches > 0 || s.scopeFindings > 0,
  );
  if (failingSections.length > 0) {
    lines.push('', 'Sections needing review:');
    for (const s of failingSections) {
      lines.push(
        `  - ${s.title}: tells=${s.tells}, bloat=${s.bloat}, mismatches=${s.mismatches}, scope=${s.scopeFindings}`,
      );
    }
  }
  return lines.join('\n');
}
