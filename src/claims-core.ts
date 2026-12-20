import { hashText, maskNonProse, offsetToLineCol } from './parser.ts';
import type { Claim, Mode, Profile } from './types.ts';

interface SentenceItem {
  text: string;
  offset: number;
  line: number;
}

function splitProseSentences(text: string): SentenceItem[] {
  const doc = maskNonProse(text);
  const items: SentenceItem[] = [];
  const regex = /[^\n.!?]+(?:[.!?]+|$)/g;
  for (const m of doc.masked.matchAll(regex)) {
    const offset = m.index ?? 0;
    const raw = doc.original.slice(offset, offset + m[0].length).trim();
    if (raw.length < 15) continue;
    // Skip pure markdown headings without claims
    if (/^#{1,6}\s+/.test(raw) && !/\b(cvss|high|critical|medium|low|\d+%)\b/i.test(raw)) continue;
    const pos = offsetToLineCol(doc.lineStarts, offset);
    items.push({ text: raw, offset, line: pos.line });
  }
  return items;
}

export function capForMode(mode: Mode): number {
  if (mode === 'quick') return 2;
  if (mode === 'strict') return 50;
  return 4;
}

function checkDiffSupport(sentence: string, diff?: string): { mentionedInDiff: boolean; diffSummaryNote: string } {
  if (!diff || !diff.trim()) {
    return { mentionedInDiff: true, diffSummaryNote: '' };
  }
  const lowerDiff = diff.toLowerCase();
  const hasBenchmark = /bench|load|perf|latency|ms\b/.test(lowerDiff);
  if (/\b(\d+%|\d+\s*ms|latency|throughput|faster|slower)\b/i.test(sentence) && !hasBenchmark) {
    return {
      mentionedInDiff: false,
      diffSummaryNote: 'The git diff has no benchmark or timing test.',
    };
  }
  if (/\b(all services|all endpoints|all api|entire platform|every)\b/i.test(sentence)) {
    const fileMatches = [...diff.matchAll(/^(?:\+\+\+|diff --git a\/)\s*(?:b\/)?([^\s]+)/gm)].map((m) => m[1]);
    if (fileMatches.length > 0 && fileMatches.length <= 3) {
      return {
        mentionedInDiff: false,
        diffSummaryNote: `The diff only touches ${fileMatches.join(', ')}.`,
      };
    }
  }
  return { mentionedInDiff: true, diffSummaryNote: '' };
}

export function extractDeterministicClaims(text: string, profile: Profile, diff?: string): Claim[] {
  const sentences = splitProseSentences(text);
  const claims: Claim[] = [];
  const seenIds = new Set<string>();

  for (const item of sentences) {
    const s = item.text;
    const id = hashText(s).slice(0, 16);
    if (seenIds.has(id)) continue;

    const diffCheck = checkDiffSupport(s, diff);
    const hasMetric = /(?:\b\d+(?:\.\d+)?%(?!\w)|\b(?:\d+\s*(?:ms|s|rps|x)|cvss\s*\d+(?:\.\d+)?)\b)/i.test(s);
    const hasCveOrSeverity =
      profile === 'finding' &&
      /\b(?:cve-\d{4}-\d{4,7}|(?:critical|high)\s+(?:flaw|severity|vulnerability))\b/i.test(s);
    const hasScope = /\b(all services|all endpoints|all api|all customer|entire platform|unauthenticated|zero downtime|zero latency|eliminates|modify or delete|at scale)\b/i.test(s);
    const hasExploitImpact =
      profile === 'finding' &&
      /\b(?:remote command execution|remote code execution|rce|remote shell|privilege escalation|account takeover|arbitrary file)\b/i.test(s);
    const hasCausal = /\b(reduces|improves|prevents|guarantees|faster than|only check)\b/i.test(s);
    const hasSpeculativeCause =
      profile === 'finding' &&
      /\b(?:probably due to|likely caused by|appears to use|presumably)\b/i.test(s);
    const hasFindingRemediation =
      profile === 'finding' && /\b(waf|uuidv4|rbac|quarterly|awareness training)\b/i.test(s);

    let category: Claim['category'] | null = null;
    let priority = 99;
    let question = '';
    let suggestions: string[] = [];

    if (hasMetric || hasCveOrSeverity) {
      category = 'metric';
      priority = diffCheck.mentionedInDiff ? (hasCveOrSeverity ? 1 : 2) : 1;
      if (profile === 'finding' && /cvss/i.test(s)) {
        question = 'Was this CVSS score calculated for the verified exploit vector, or did the AI pick a number?';
        suggestions = [
          'Recalculate CVSS for the verified vector',
          'Remove numeric CVSS and state verified severity',
          'Keep CVSS as verified',
        ];
      } else if (hasCveOrSeverity) {
        question = `Did you verify this exact CVE/version and severity on the target in "${s.slice(0, 70)}..."?`;
        suggestions = [
          'Confirmed exact CVE/version on target',
          'Mark CVE/version as inferred from behavior',
          'Lower or clarify severity',
        ];
      } else {
        question = diffCheck.diffSummaryNote
          ? `${diffCheck.diffSummaryNote} Where does the number in "${s.slice(0, 70)}..." come from?`
          : `What is your source or measurement for the number in "${s.slice(0, 70)}..."?`;
        suggestions = [
          'Replace with exact observed measurement',
          'Cut the unverified number',
          'Keep as-is with source',
        ];
      }
    } else if (hasScope || hasExploitImpact) {
      category = 'scope';
      priority = diffCheck.mentionedInDiff ? (hasExploitImpact ? 1 : 2) : 1;
      if (profile === 'finding' && /unauthenticated|modify or delete|all customer/i.test(s)) {
        question = `Verify access & impact: did you actually confirm "${s.slice(0, 80)}..." during testing?`;
        suggestions = [
          'Narrow to authenticated cross-tenant read only',
          'Note that write/delete methods were not tested',
          'Confirmed as written in testing',
        ];
      } else if (hasExploitImpact) {
        question = `Did you directly demonstrate "${s.slice(0, 75)}..." during testing, or is part of it theoretical?`;
        suggestions = [
          'Demonstrated directly in PoC',
          'Note privilege escalation/shell as theoretical next step',
          'Narrow impact to what was actually executed',
        ];
      } else {
        question = diffCheck.diffSummaryNote
          ? `${diffCheck.diffSummaryNote} Why does this apply so broadly?`
          : `Can you back up the broad scope in "${s.slice(0, 70)}..."?`;
        suggestions = [
          'Narrow scope to the tested target only',
          'Cut the overclaim',
          'Keep as-is with reason',
        ];
      }
    } else if (hasSpeculativeCause) {
      category = 'causal';
      priority = 2;
      question = `This speculates about the backend stack ("${s.slice(0, 70)}..."). Can you confirm it, or should it stay clearly marked as inferred?`;
      suggestions = [
        'Keep clearly marked as inferred from behavior',
        'Confirmed exact backend component',
        'Cut speculative root cause',
      ];
    } else if (hasCausal) {
      category = 'causal';
      priority = 3;
      question = `What evidence backs the causal/comparative claim: "${s.slice(0, 75)}..."?`;
      suggestions = [
        'Narrow to observed behavior',
        'Cut this claim',
        'Keep with supporting context',
      ];
    } else if (hasFindingRemediation) {
      category = 'remediation';
      priority = 4;
      question = `Does the client actually need every control in "${s.slice(0, 75)}...", or is that generic filler?`;
      suggestions = [
        'Narrow to server-side ownership checks on the affected endpoint',
        'Cut generic compliance/WAF filler',
        'Keep as requested by client',
      ];
    }

    if (category) {
      seenIds.add(id);
      claims.push({
        id,
        text: s,
        category,
        priority,
        question,
        suggestions,
        line: item.line,
        diffMismatch: !diffCheck.mentionedInDiff,
      });
    }
  }

  claims.sort((a, b) => a.priority - b.priority || a.line - b.line);
  return claims;
}
