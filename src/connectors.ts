import type { AnswerableConfig } from './config.ts';
import { analyzeDraft } from './engine.ts';
import { countWords } from './parser.ts';
import { RULE_VERSION } from './receipts.ts';
import type { EngagementScope, FirmPolicy, Mode } from './types.ts';
import { readZip } from './zip.ts';

export type PlatformFormat = 'sysreptor' | 'pwndoc' | 'dradis' | 'plextrac' | 'auto';
export type DetectedPlatform = Exclude<PlatformFormat, 'auto'>;

export interface NormalizedFinding {
  id: string;
  title: string;
  severity?: string;
  cvss?: string;
  cwe?: string;
  affectedAssets?: string[];
  markdown: string;
}

export interface ParsedPlatformExport {
  platform: DetectedPlatform;
  engagementName?: string;
  findings: NormalizedFinding[];
}

export interface AuditIssue {
  ruleId: string;
  severity: 'error' | 'warning';
  message: string;
}

export interface FindingAuditResult {
  id: string;
  title: string;
  passed: boolean;
  tells: number;
  bloat: number;
  mismatches: number;
  claims: number;
  scopeFindings: number;
  policyViolations: number;
  issues: AuditIssue[];
}

export interface EngagementAuditReport {
  platform: DetectedPlatform;
  engagementName?: string;
  passed: boolean;
  totalFindings: number;
  passedFindings: number;
  failedFindings: number;
  findings: FindingAuditResult[];
  crossFindingIssues: AuditIssue[];
  totals: {
    tells: number;
    bloat: number;
    mismatches: number;
    claims: number;
    scopeFindings: number;
    policyViolations: number;
    crossFindingIssues: number;
  };
  evidenceSummary?: string;
}

function unescapeHtml(raw: string): string {
  return raw
    .replace(/&nbsp;/gi, ' ')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&amp;/gi, '&');
}

export function htmlToMarkdown(raw: string): string {
  if (!raw || !/<\/?(?:p|div|pre|code|br|li|ul|ol|h[1-6]|strong|em|b|i|a)\b[^>]*>/i.test(raw)) {
    return raw;
  }

  const codeBlocks: string[] = [];
  const stashCode = (content: string, isBlock: boolean) => {
    const clean = unescapeHtml(content.replace(/<[^>]+>/g, ''));
    const token = `\x00HTMLCODE${codeBlocks.length}\x00`;
    codeBlocks.push(isBlock ? `\n\`\`\`\n${clean.replace(/^\n+|\n+$/g, '')}\n\`\`\`\n` : `\`${clean}\``);
    return token;
  };

  let text = raw
    .replace(/<pre[^>]*>\s*<code[^>]*>([\s\S]*?)<\/code>\s*<\/pre>/gi, (_m, body: string) =>
      stashCode(body, true),
    )
    .replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, (_m, body: string) => stashCode(body, true))
    .replace(/<code[^>]*>([\s\S]*?)<\/code>/gi, (_m, body: string) => stashCode(body, false))
    .replace(/<h([1-6])[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, level: string, body: string) => {
      return `\n${'#'.repeat(Number(level))} ${body.trim()}\n`;
    })
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, (_m, body: string) => `\n- ${body.trim()}`)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|ul|ol|tr|blockquote)>/gi, '\n\n')
    .replace(/<(?:p|div|ul|ol|tr|blockquote)[^>]*>/gi, '')
    .replace(/<[^>]+>/g, '');

  text = unescapeHtml(text);
  for (let i = 0; i < codeBlocks.length; i += 1) {
    text = text.replace(`\x00HTMLCODE${i}\x00`, () => codeBlocks[i]);
  }
  return text.replace(/\n{3,}/g, '\n\n').trim();
}

export function parseCsvRecords(csv: string): Array<Record<string, string>> {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < csv.length; i += 1) {
    const ch = csv[i];
    if (inQuotes) {
      if (ch === '"') {
        if (csv[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (csv[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => h.replace(/^\uFEFF/, '').trim().toLowerCase());
  const records: Array<Record<string, string>> = [];
  for (let r = 1; r < rows.length; r += 1) {
    const vals = rows[r];
    if (vals.length === 1 && !vals[0].trim()) continue;
    const obj: Record<string, string> = {};
    for (let c = 0; c < headers.length; c += 1) {
      if (headers[c]) obj[headers[c]] = (vals[c] ?? '').trim();
    }
    records.push(obj);
  }
  return records;
}

export function parseDradisTextBlock(text: string): Record<string, string> {
  const fields: Record<string, string> = {};
  const parts = text.split(/^#\[([^\]]+)\]#\s*$/gm);
  for (let i = 1; i < parts.length; i += 2) {
    const key = parts[i].trim().toLowerCase();
    const val = (parts[i + 1] ?? '').trim();
    if (key && val) fields[key] = val;
  }
  return fields;
}

function asString(val: unknown): string {
  if (typeof val === 'string') return val.trim();
  if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  return '';
}

function asStringList(val: unknown): string[] {
  if (Array.isArray(val)) {
    return val
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object') {
          const obj = item as Record<string, unknown>;
          return asString(obj.name || obj.host || obj.asset || obj.url || obj.title);
        }
        return '';
      })
      .filter(Boolean);
  }
  if (typeof val === 'string' && val.trim()) {
    return val
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function composeFindingMarkdown(parts: {
  title: string;
  severity?: string;
  cvss?: string;
  cwe?: string;
  affectedAssets?: string[];
  sections: Array<[string, string | undefined]>;
}): string {
  const lines: string[] = [];
  if (parts.title) lines.push(`# ${parts.title}`);

  const meta: string[] = [];
  if (parts.severity) meta.push(`Severity: ${parts.severity}.`);
  if (parts.cvss) meta.push(`CVSS: ${parts.cvss}.`);
  if (parts.cwe) meta.push(`CWE: ${parts.cwe}.`);
  if (parts.affectedAssets && parts.affectedAssets.length > 0) {
    meta.push(`Affected: ${parts.affectedAssets.join(', ')}.`);
  }
  if (meta.length > 0) lines.push(meta.join(' '));

  for (const [label, body] of parts.sections) {
    const clean = (body ?? '').trim();
    if (!clean) continue;
    lines.push(`## ${label}\n\n${clean}`);
  }
  return lines.join('\n\n').trim();
}

function parseSysReptorObject(data: unknown, fallbackId: string): NormalizedFinding | null {
  if (!data || typeof data !== 'object') return null;
  const root = data as Record<string, unknown>;
  const fields =
    root.data && typeof root.data === 'object' ? (root.data as Record<string, unknown>) : root;

  const title = asString(fields.title);
  if (!title) return null;

  const severity = asString(fields.severity);
  const cvss = asString(fields.cvss || fields.cvss_vector);
  const cwe = asString(fields.cwe);
  const affectedAssets = asStringList(fields.affected_components || fields.affected_assets);
  const summary = htmlToMarkdown(asString(fields.summary));
  const description = htmlToMarkdown(asString(fields.description));
  const poc = htmlToMarkdown(asString(fields.proof_of_concept || fields.poc));
  const impact = htmlToMarkdown(asString(fields.impact));
  const recommendation = htmlToMarkdown(asString(fields.recommendation || fields.remediation));

  return {
    id: asString(root.id || fields.id) || fallbackId,
    title,
    ...(severity ? { severity } : {}),
    ...(cvss ? { cvss } : {}),
    ...(cwe ? { cwe } : {}),
    ...(affectedAssets.length > 0 ? { affectedAssets } : {}),
    markdown: composeFindingMarkdown({
      title,
      severity,
      cvss,
      cwe,
      affectedAssets,
      sections: [
        ['Summary', summary],
        ['Description', description],
        ['Proof of Concept', poc],
        ['Impact', impact],
        ['Recommendation', recommendation],
      ],
    }),
  };
}

function parsePwnDocFinding(raw: unknown, fallbackId: string): NormalizedFinding | null {
  if (!raw || typeof raw !== 'object') return null;
  const f = raw as Record<string, unknown>;
  const title = asString(f.title);
  if (!title) return null;

  const cvss = asString(f.cvssv3 || f.cvssv4 || f.cvss);
  const severity = asString(f.severity || f.priority);
  const cwe = asString(f.cwe || f.vulnType);
  const affectedAssets = asStringList(f.scope || f.affectedAssets);
  const description = htmlToMarkdown(asString(f.description));
  const observation = htmlToMarkdown(asString(f.observation));
  const poc = htmlToMarkdown(asString(f.poc));
  const remediation = htmlToMarkdown(asString(f.remediation));

  return {
    id: asString(f._id || f.id || f.identifier) || fallbackId,
    title,
    ...(severity ? { severity } : {}),
    ...(cvss ? { cvss } : {}),
    ...(cwe ? { cwe } : {}),
    ...(affectedAssets.length > 0 ? { affectedAssets } : {}),
    markdown: composeFindingMarkdown({
      title,
      severity,
      cvss,
      cwe,
      affectedAssets,
      sections: [
        ['Description', description],
        ['Observation', observation],
        ['Proof of Concept', poc],
        ['Remediation', remediation],
      ],
    }),
  };
}

function parsePlexTracFinding(raw: unknown, fallbackId: string): NormalizedFinding | null {
  if (!raw || typeof raw !== 'object') return null;
  const f = raw as Record<string, unknown>;
  const title = asString(f.title);
  if (!title) return null;

  const severity = asString(f.severity);
  const cvss = asString(f.cvss_string || f.cvss || f.cvss_score || f.cvss_temporal);
  const cwe = asString(f.cwe);
  const affectedAssets = asStringList(f.affected_assets || f.affectedAssets || f.assets);
  const description = htmlToMarkdown(asString(f.description));
  const poc = htmlToMarkdown(asString(f.proof_of_concept || f.poc || f.evidence));
  const recommendations = htmlToMarkdown(asString(f.recommendations || f.recommendation));

  return {
    id: asString(f.flaw_id || f.id) || fallbackId,
    title,
    ...(severity ? { severity } : {}),
    ...(cvss ? { cvss } : {}),
    ...(cwe ? { cwe } : {}),
    ...(affectedAssets.length > 0 ? { affectedAssets } : {}),
    markdown: composeFindingMarkdown({
      title,
      severity,
      cvss,
      cwe,
      affectedAssets,
      sections: [
        ['Description', description],
        ['Proof of Concept', poc],
        ['Recommendations', recommendations],
      ],
    }),
  };
}

function parseDradisFindingText(text: string, fallbackId: string): NormalizedFinding | null {
  const fields = parseDradisTextBlock(text);
  const title = fields.title || fields.name || '';
  if (!title) return null;

  const severity = fields.severity || fields.risk || '';
  const cvss = fields.cvssv3 || fields['cvss v3'] || fields.cvss || '';
  const cwe = fields.cwe || '';
  const affectedAssets = asStringList(fields.affected || fields['affected hosts'] || fields.targets);

  return {
    id: fallbackId,
    title,
    ...(severity ? { severity } : {}),
    ...(cvss ? { cvss } : {}),
    ...(cwe ? { cwe } : {}),
    ...(affectedAssets.length > 0 ? { affectedAssets } : {}),
    markdown: composeFindingMarkdown({
      title,
      severity,
      cvss,
      cwe,
      affectedAssets,
      sections: [
        ['Description', fields.description],
        ['Proof of Concept', fields['proof of concept'] || fields.poc || fields.evidence],
        ['Impact', fields.impact],
        ['Recommendation', fields.solution || fields.recommendation || fields.remediation],
      ],
    }),
  };
}

function unescapeXmlSimple(raw: string): string {
  return raw
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseDradisXml(xml: string): ParsedPlatformExport | null {
  if (!/<(?:dradis-template|issues|issue)\b/i.test(xml)) return null;
  const findings: NormalizedFinding[] = [];
  let idx = 0;
  for (const m of xml.matchAll(/<issue(?:\s[^>]*)?>([\s\S]*?)<\/issue>/gi)) {
    const issueXml = m[1] ?? '';
    const textMatch = issueXml.match(/<text(?:\s[^>]*)?>([\s\S]*?)<\/text>/i);
    if (!textMatch) continue;
    const rawText = unescapeXmlSimple(textMatch[1]).trim();
    const idMatch = issueXml.match(/<id(?:\s[^>]*)?>([^<]+)<\/id>/i);
    idx += 1;
    const parsed = parseDradisFindingText(rawText, idMatch?.[1]?.trim() || `dradis-${idx}`);
    if (parsed) findings.push(parsed);
  }
  return findings.length > 0 ? { platform: 'dradis', findings } : null;
}

function parseJsonExport(raw: string, formatHint: PlatformFormat): ParsedPlatformExport | null {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    return null;
  }

  const root = obj && typeof obj === 'object' && !Array.isArray(obj) ? (obj as Record<string, unknown>) : null;
  const engagementName = root ? asString(root.name || root.title) || undefined : undefined;

  const candidateItems: unknown[] = Array.isArray(obj)
    ? obj
    : root
      ? Array.isArray(root.findings)
        ? root.findings
        : Array.isArray(root.flaws)
          ? root.flaws
          : root.data && typeof root.data === 'object'
            ? [root]
            : root.title
              ? [root]
              : []
      : [];

  if (candidateItems.length === 0) return null;

  const firstObj =
    candidateItems[0] && typeof candidateItems[0] === 'object'
      ? (candidateItems[0] as Record<string, unknown>)
      : {};
  const firstData =
    firstObj.data && typeof firstObj.data === 'object'
      ? (firstObj.data as Record<string, unknown>)
      : null;

  let detected: DetectedPlatform | null = formatHint === 'auto' ? null : formatHint;
  if (!detected) {
    if (
      typeof firstObj.text === 'string' &&
      /^#\[[^\]]+\]#/m.test(firstObj.text)
    ) {
      detected = 'dradis';
    } else if (
      (root && (root.format === 'projects/v1' || root.format === 'findings/v1')) ||
      (firstData && ('title' in firstData || 'affected_components' in firstData)) ||
      'affected_components' in firstObj
    ) {
      detected = 'sysreptor';
    } else if (
      'cvssv3' in firstObj ||
      'observation' in firstObj ||
      'vulnType' in firstObj ||
      (root && 'auditType' in root)
    ) {
      detected = 'pwndoc';
    } else if (
      (root && Array.isArray(root.flaws)) ||
      'recommendations' in firstObj ||
      'affected_assets' in firstObj ||
      'flaw_id' in firstObj ||
      'cvss_temporal' in firstObj
    ) {
      detected = 'plextrac';
    }
  }

  if (!detected) return null;

  const findings: NormalizedFinding[] = [];
  for (let i = 0; i < candidateItems.length; i += 1) {
    const item = candidateItems[i];
    const fallbackId = `${detected}-${i + 1}`;
    let parsed: NormalizedFinding | null = null;
    if (detected === 'sysreptor') {
      parsed = parseSysReptorObject(item, fallbackId);
    } else if (detected === 'pwndoc') {
      parsed = parsePwnDocFinding(item, fallbackId);
    } else if (detected === 'plextrac') {
      parsed = parsePlexTracFinding(item, fallbackId);
    } else if (detected === 'dradis') {
      const textVal =
        typeof item === 'string'
          ? item
          : item && typeof item === 'object'
            ? asString((item as Record<string, unknown>).text)
            : '';
      if (textVal) parsed = parseDradisFindingText(textVal, fallbackId);
    }
    if (parsed) findings.push(parsed);
  }

  return findings.length > 0
    ? { platform: detected, ...(engagementName ? { engagementName } : {}), findings }
    : null;
}

function parsePlexTracCsv(csv: string): ParsedPlatformExport | null {
  const records = parseCsvRecords(csv);
  if (records.length === 0) return null;
  const sample = records[0];
  if (!('title' in sample) || (!('description' in sample) && !('recommendations' in sample) && !('severity' in sample))) {
    return null;
  }

  const findings: NormalizedFinding[] = [];
  for (let i = 0; i < records.length; i += 1) {
    const row = records[i];
    const title = row.title || '';
    if (!title) continue;
    const severity = row.severity || '';
    const cvss = row.cvss || row.cvss_string || row.cvss_score || '';
    const cwe = row.cwe || '';
    const affectedAssets = asStringList(row.affected_assets || row.assets || '');
    findings.push({
      id: row.flaw_id || row.id || `plextrac-${i + 1}`,
      title,
      ...(severity ? { severity } : {}),
      ...(cvss ? { cvss } : {}),
      ...(cwe ? { cwe } : {}),
      ...(affectedAssets.length > 0 ? { affectedAssets } : {}),
      markdown: composeFindingMarkdown({
        title,
        severity,
        cvss,
        cwe,
        affectedAssets,
        sections: [
          ['Description', htmlToMarkdown(row.description || '')],
          ['Proof of Concept', htmlToMarkdown(row.proof_of_concept || row.poc || '')],
          ['Recommendations', htmlToMarkdown(row.recommendations || row.recommendation || '')],
        ],
      }),
    });
  }

  return findings.length > 0 ? { platform: 'plextrac', findings } : null;
}

export function parsePlatformExport(
  input: Buffer | string,
  formatHint: PlatformFormat = 'auto',
): ParsedPlatformExport {
  if (
    Buffer.isBuffer(input) &&
    input.length >= 4 &&
    input[0] === 0x50 &&
    input[1] === 0x4b &&
    input[2] === 0x03 &&
    input[3] === 0x04
  ) {
    const entries = readZip(input);
    const jsonFindings: NormalizedFinding[] = [];
    let engagementName: string | undefined;
    let detected: DetectedPlatform | null = null;

    for (const entry of entries) {
      if (entry.name.toLowerCase().endsWith('.json')) {
        const parsed = parseJsonExport(entry.data.toString('utf8'), formatHint);
        if (parsed) {
          detected = detected ?? parsed.platform;
          engagementName = engagementName ?? parsed.engagementName;
          jsonFindings.push(...parsed.findings);
        }
      } else if (entry.name.toLowerCase().endsWith('.xml')) {
        const parsed = parseDradisXml(entry.data.toString('utf8'));
        if (parsed) {
          detected = detected ?? parsed.platform;
          jsonFindings.push(...parsed.findings);
        }
      }
    }
    if (detected && jsonFindings.length > 0) {
      return {
        platform: detected,
        ...(engagementName ? { engagementName } : {}),
        findings: jsonFindings,
      };
    }
    throw new Error('ZIP export did not contain recognizable SysReptor, PwnDoc, Dradis, or PlexTrac findings.');
  }

  const raw = Buffer.isBuffer(input) ? input.toString('utf8') : input;
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Platform export input is empty.');
  }

  if ((formatHint === 'auto' || formatHint === 'dradis') && trimmed.startsWith('<')) {
    const dradis = parseDradisXml(raw);
    if (dradis) return dradis;
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const jsonParsed = parseJsonExport(raw, formatHint);
    if (jsonParsed) return jsonParsed;
  }

  if (formatHint === 'auto' || formatHint === 'plextrac') {
    const csvParsed = parsePlexTracCsv(raw);
    if (csvParsed) return csvParsed;
  }

  throw new Error(
    `Unable to parse export (format: ${formatHint}). Supported formats: SysReptor JSON/ZIP, PwnDoc JSON, Dradis XML/JSON, PlexTrac JSON/CSV.`,
  );
}

export async function auditPlatformExport(
  parsed: ParsedPlatformExport,
  options: {
    mode?: Mode;
    groundTruth?: string;
    scope?: EngagementScope;
    policy?: FirmPolicy;
    config?: AnswerableConfig;
  } = {},
): Promise<EngagementAuditReport> {
  const mode: Mode = options.mode ?? 'default';
  const findings: FindingAuditResult[] = [];
  const crossFindingIssues: AuditIssue[] = [];
  const titleCounts = new Map<string, number>();
  let evidenceSummary: string | undefined;

  for (const f of parsed.findings) {
    const titleKey = f.title.trim().toLowerCase();
    titleCounts.set(titleKey, (titleCounts.get(titleKey) ?? 0) + 1);

    const bodyOnly = f.markdown
      .replace(/^# .+$/m, '')
      .replace(/^(?:Severity|CVSS|CWE|Affected):.+$/gm, '')
      .replace(/^## .+$/gm, '')
      .trim();
    const bodyWords = countWords(bodyOnly);
    if (bodyWords < 10) {
      crossFindingIssues.push({
        ruleId: 'answerable/empty-finding',
        severity: 'error',
        message: `Finding "${f.title}" (${f.id}) has fewer than 10 words of body content.`,
      });
    }

    const analysis = await analyzeDraft(f.markdown, {
      profile: 'finding',
      mode,
      groundTruth: options.groundTruth,
      scope: options.scope,
      policy: options.policy,
      config: options.config,
    });
    if (!evidenceSummary && analysis.evidenceSummary) {
      evidenceSummary = analysis.evidenceSummary;
    }

    const issues: AuditIssue[] = [];
    for (const sf of analysis.scopeFindings ?? []) {
      issues.push({
        ruleId: `answerable/${sf.category}`,
        severity: 'error',
        message: `[${f.title}] ${sf.message}`,
      });
    }

    let mismatchCount = 0;
    let regularClaimCount = 0;
    for (const c of analysis.claims) {
      if (c.groundTruthMismatch || c.diffMismatch) {
        mismatchCount += 1;
        issues.push({
          ruleId: 'answerable/evidence-mismatch',
          severity: 'error',
          message: `[${f.title}] ${c.question}`,
        });
      } else {
        regularClaimCount += 1;
      }
    }

    for (const t of analysis.tells) {
      issues.push({
        ruleId: `answerable/${t.rule}`,
        severity: 'warning',
        message: `[${f.title}] AI tell "${t.match}": ${t.message}`,
      });
    }
    for (const b of analysis.bloat) {
      issues.push({
        ruleId: `answerable/${b.rule}`,
        severity: 'warning',
        message: `[${f.title}] Bloat: ${b.message}`,
      });
    }

    const policyViolations = analysis.policyViolations ?? [];
    for (const pv of policyViolations) {
      issues.push({
        ruleId: pv.ruleId,
        severity: pv.severity,
        message: `[${f.title}] ${pv.message}`,
      });
    }

    const scopeCount = analysis.scopeFindings?.length ?? 0;
    const policyErrorCount = policyViolations.filter((v) => v.severity === 'error').length;
    const passedFinding =
      analysis.tells.length === 0 &&
      analysis.bloat.length === 0 &&
      mismatchCount === 0 &&
      scopeCount === 0 &&
      policyErrorCount === 0;

    findings.push({
      id: f.id,
      title: f.title,
      passed: passedFinding,
      tells: analysis.tells.length,
      bloat: analysis.bloat.length,
      mismatches: mismatchCount,
      claims: regularClaimCount,
      scopeFindings: scopeCount,
      policyViolations: policyErrorCount,
      issues,
    });
  }

  for (const [titleKey, count] of titleCounts.entries()) {
    if (count > 1) {
      crossFindingIssues.push({
        ruleId: 'answerable/duplicate-finding',
        severity: 'warning',
        message: `Duplicate finding title "${titleKey}" appears ${count} times in export.`,
      });
    }
  }

  const totals = {
    tells: findings.reduce((sum, f) => sum + f.tells, 0),
    bloat: findings.reduce((sum, f) => sum + f.bloat, 0),
    mismatches: findings.reduce((sum, f) => sum + f.mismatches, 0),
    claims: findings.reduce((sum, f) => sum + f.claims, 0),
    scopeFindings: findings.reduce((sum, f) => sum + f.scopeFindings, 0),
    policyViolations: findings.reduce((sum, f) => sum + f.policyViolations, 0),
    crossFindingIssues: crossFindingIssues.length,
  };

  const hasCrossError = crossFindingIssues.some((i) => i.severity === 'error');
  const passed =
    totals.tells === 0 &&
    totals.bloat === 0 &&
    totals.mismatches === 0 &&
    totals.scopeFindings === 0 &&
    totals.policyViolations === 0 &&
    !hasCrossError;

  const passedFindings = findings.filter((f) => f.passed).length;
  return {
    platform: parsed.platform,
    ...(parsed.engagementName ? { engagementName: parsed.engagementName } : {}),
    passed,
    totalFindings: findings.length,
    passedFindings,
    failedFindings: findings.length - passedFindings,
    findings,
    crossFindingIssues,
    totals,
    ...(evidenceSummary ? { evidenceSummary } : {}),
  };
}

export function formatEngagementAuditReport(report: EngagementAuditReport, sourcePath: string): string {
  const verdict = report.passed ? 'PASS' : 'FAIL';
  const lines = [
    `Answerable Engagement Audit: ${verdict} (${report.platform}: ${sourcePath})`,
    `- Findings: ${report.totalFindings} total (${report.passedFindings} pass, ${report.failedFindings} fail)`,
    `- Tells: ${report.totals.tells} | Bloat: ${report.totals.bloat} | Mismatches: ${report.totals.mismatches} | Scope/Secrets: ${report.totals.scopeFindings}`,
    ...(report.totals.policyViolations > 0
      ? [`- Policy violations: ${report.totals.policyViolations}`]
      : []),
  ];
  if (report.evidenceSummary) {
    lines.push(`- Evidence parsed: ${report.evidenceSummary}`);
  }
  if (report.crossFindingIssues.length > 0) {
    lines.push('', 'Cross-finding issues:');
    for (const issue of report.crossFindingIssues) {
      lines.push(`  - [${issue.severity.toUpperCase()}] ${issue.message}`);
    }
  }
  const failing = report.findings.filter((f) => !f.passed);
  if (failing.length > 0) {
    lines.push('', 'Findings needing review:');
    for (const f of failing) {
      lines.push(
        `  - ${f.title}: tells=${f.tells}, bloat=${f.bloat}, mismatches=${f.mismatches}, scope=${f.scopeFindings}`,
      );
    }
  }
  return lines.join('\n');
}

export function formatEngagementAuditMarkdown(report: EngagementAuditReport, sourcePath: string): string {
  const lines = [
    `## Answerable Engagement Audit: ${report.passed ? 'PASS' : 'FAIL'}`,
    '',
    `- Platform: \`${report.platform}\``,
    `- Source: \`${sourcePath}\``,
    `- Findings: **${report.passedFindings}/${report.totalFindings}** passed`,
    `- Totals: tells=${report.totals.tells}, bloat=${report.totals.bloat}, mismatches=${report.totals.mismatches}, scope/secrets=${report.totals.scopeFindings}`,
    '',
    '| Finding | Status | Tells | Bloat | Mismatches | Scope/Secrets |',
    '| --- | --- | ---: | ---: | ---: | ---: |',
  ];

  for (const f of report.findings) {
    const safeTitle = f.title.replace(/\|/g, '\\|');
    lines.push(
      `| ${safeTitle} | ${f.passed ? 'PASS' : 'FAIL'} | ${f.tells} | ${f.bloat} | ${f.mismatches} | ${f.scopeFindings} |`,
    );
  }

  const allIssues = [
    ...report.crossFindingIssues,
    ...report.findings.flatMap((f) => f.issues),
  ];
  if (allIssues.length > 0) {
    lines.push('', '### Issues');
    for (const issue of allIssues) {
      lines.push(`- **${issue.severity.toUpperCase()}** (\`${issue.ruleId}\`): ${issue.message}`);
    }
  }
  return lines.join('\n');
}

export function formatEngagementAuditSarif(report: EngagementAuditReport, sourcePath: string): string {
  const allIssues = [
    ...report.crossFindingIssues,
    ...report.findings.flatMap((f) => f.issues),
  ];
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Answerable',
            version: RULE_VERSION,
            informationUri: 'https://github.com/beitoshi/answerable',
          },
        },
        results: allIssues.map((issue) => ({
          ruleId: issue.ruleId,
          level: issue.severity,
          message: { text: issue.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: sourcePath },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
