import { countWords, maskNonProse, offsetToLineCol } from './parser.ts';
import type { FirmPolicy, PolicyViolation, Profile } from './types.ts';

const SECTION_ALIASES: Record<string, string[]> = {
  summary: ['summary', 'overview', 'executive summary', 'description'],
  description: ['description', 'summary', 'overview', 'details'],
  'proof of concept': ['proof of concept', 'poc', 'reproduction', 'steps to reproduce'],
  poc: ['proof of concept', 'poc', 'reproduction', 'steps to reproduce'],
  impact: ['impact', 'business impact', 'risk'],
  remediation: ['remediation', 'recommendation', 'recommendations', 'mitigation', 'suggested fix', 'fix'],
  recommendation: ['remediation', 'recommendation', 'recommendations', 'mitigation', 'suggested fix', 'fix'],
  mitigation: ['remediation', 'recommendation', 'recommendations', 'mitigation', 'suggested fix', 'fix'],
};

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasSection(text: string, sectionName: string): boolean {
  const key = sectionName.trim().toLowerCase();
  const candidates = SECTION_ALIASES[key] ?? [key];
  const lines = text.split('\n');

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // 1. Markdown heading (# Summary, ### 2.1 Proof of concept)
    const mdHeading = trimmed.match(/^#{1,6}\s+(.+?)\s*#*\s*$/);
    if (mdHeading) {
      const norm = mdHeading[1]
        .toLowerCase()
        .replace(/[:*`]/g, '')
        .replace(/^\d+(?:\.\d+)*\.?\s+/, '')
        .trim();
      if (candidates.some((c) => norm === c || norm.startsWith(`${c} `))) return true;
    }

    // 2. Bold or slash-wrapped label (**Remediation:**, /Proof of concept/:, Remediation:)
    const stripped = trimmed.replace(/^\*{1,2}/, '').replace(/\*{1,2}:?$/, '').trim();
    const labelMatch = trimmed.match(/^(?:\*{1,2})?\/?([A-Za-z][A-Za-z0-9 /_-]{1,36})\/?(?:\*{1,2})?\s*:/);
    if (labelMatch) {
      const norm = labelMatch[1].toLowerCase().trim();
      if (candidates.includes(norm)) return true;
    }

    // 3. Standalone section heading line (Impact, 3. Remediation, 2.1 Proof of Concept)
    if (trimmed.length <= 48) {
      const norm = stripped
        .toLowerCase()
        .replace(/[:/]/g, '')
        .replace(/^\d+(?:\.\d+)*\.?\s+/, '')
        .trim();
      if (candidates.includes(norm)) return true;
    }
  }
  return false;
}

function hasMetadataField(
  text: string,
  field: 'severity' | 'cvss' | 'cwe' | 'affected',
): boolean {
  if (field === 'severity') {
    return /\bseverity\s*[:=-]\s*(?:critical|high|medium|low|info(?:rmational)?)\b|\b(?:critical|high|medium|low)\s*[-\s]+severity\b/i.test(
      text,
    );
  }
  if (field === 'cvss') {
    return /\bCVSS(?:\s*v?\s*[34]\.[01])?(?:[:\s/]|$)/i.test(text);
  }
  if (field === 'cwe') {
    return /\bCWE-\d+\b/i.test(text);
  }
  if (field === 'affected') {
    return (
      /\baffected(?:\s+(?:versions?|assets?|components?|hosts?|endpoints?|systems?))?\s*:/i.test(text) ||
      /https?:\/\/[^\s)]+/i.test(text) ||
      /(?:^|[\s(`"'])\/[a-z0-9_.-]+\/[a-z0-9_.{}:<>-]+/i.test(text) ||
      /\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b/.test(text)
    );
  }
  return true;
}

export function evaluateFirmPolicy(
  text: string,
  policy: FirmPolicy | undefined,
  context: {
    groundTruthUsed?: boolean;
    profile?: Profile;
    skipStructureChecks?: boolean;
  } = {},
): PolicyViolation[] {
  if (!policy) return [];
  const violations: PolicyViolation[] = [];

  // 1. Banned house-style terms (scanned against masked prose so code/URLs are spared).
  if (Array.isArray(policy.bannedTerms) && policy.bannedTerms.length > 0) {
    const doc = maskNonProse(text);
    for (const entry of policy.bannedTerms) {
      const term = (entry.term ?? '').trim();
      if (!term) continue;
      const flags = entry.caseSensitive ? 'g' : 'gi';
      const startsWord = /^[A-Za-z0-9_]/.test(term);
      const endsWord = /[A-Za-z0-9_]$/.test(term);
      const pattern = `${startsWord ? '\\b' : ''}${escapeRegExp(term)}${endsWord ? '\\b' : ''}`;
      const re = new RegExp(pattern, flags);
      for (const m of doc.masked.matchAll(re)) {
        const offset = m.index ?? 0;
        const pos = offsetToLineCol(doc.lineStarts, offset);
        const replacementNote = entry.replacement ? ` Use "${entry.replacement}" instead.` : '';
        const reasonNote = entry.reason ? ` (${entry.reason})` : '';
        violations.push({
          ruleId: 'policy/banned-term',
          severity: 'error',
          match: m[0],
          ...(entry.replacement ? { suggestion: entry.replacement } : {}),
          line: pos.line,
          offset,
          message: `Banned term "${m[0]}" violates firm policy.${replacementNote}${reasonNote}`,
        });
      }
    }
  }

  if (context.skipStructureChecks) {
    return violations;
  }

  // 2. Required sections
  if (Array.isArray(policy.requiredSections)) {
    for (const section of policy.requiredSections) {
      const name = section.trim();
      if (!name) continue;
      if (!hasSection(text, name)) {
        violations.push({
          ruleId: 'policy/missing-section',
          severity: 'error',
          message: `Missing required section "${name}".`,
        });
      }
    }
  }

  // 3. Required metadata fields
  if (Array.isArray(policy.requiredMetadata)) {
    for (const field of policy.requiredMetadata) {
      if (!hasMetadataField(text, field)) {
        violations.push({
          ruleId: 'policy/missing-metadata',
          severity: 'error',
          message: `Missing required metadata field "${field}".`,
        });
      }
    }
  }

  // 4. Word count bounds
  const words = countWords(text);
  if (typeof policy.minWordCount === 'number' && policy.minWordCount > 0 && words < policy.minWordCount) {
    violations.push({
      ruleId: 'policy/word-count',
      severity: 'error',
      message: `Draft has ${words} words, below policy minimum (${policy.minWordCount}).`,
    });
  }
  if (typeof policy.maxWordCount === 'number' && policy.maxWordCount > 0 && words > policy.maxWordCount) {
    violations.push({
      ruleId: 'policy/word-count',
      severity: 'error',
      message: `Draft has ${words} words, above policy maximum (${policy.maxWordCount}).`,
    });
  }

  // 5. Require attached ground truth evidence
  if (policy.requireGroundTruth && !context.groundTruthUsed) {
    violations.push({
      ruleId: 'policy/ground-truth-required',
      severity: 'error',
      message: 'Firm policy requires attached ground truth evidence before shipping.',
    });
  }

  return violations;
}
