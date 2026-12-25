import type { ClaimResolution, Profile, ResolutionType, TellMatch } from './types.ts';

export interface ValidationResult {
  valid: boolean;
  reason?: string;
}

const CONCRETE_SUBSTANCE_PATTERN =
  /(?:\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?\s*(?:ms|s|rps|qps|mb|gb|kb|x)\b|\b(?:http\s*\d{3}|cve-\d{4}-\d+|cwe-\d+)\b|\/[a-z0-9_./{}-]+|\b(?:staging|prod|production|local|tenant|bearer|burp|test|tested|bench|benchmark|curl|adr|pr|issue|ticket|commit|line|verified|reproduced|not tested|because|since)\b)/i;

/**
 * Transparent Answer Validation Rubric (no opaque LLM grading):
 * - Non-empty (unless cut/softened)
 * - Passes tell scan itself (catches pasted AI boilerplate)
 * - Rejects bare numeric stubs (e.g. "123") and trivial fillers
 * - Names concrete substance OR provides at least 4 distinct meaningful words
 */
export function validateAnswerWithScanner(
  answer: string,
  resolution: ResolutionType,
  tellScanFn: (text: string) => TellMatch[],
): ValidationResult {
  const trimmed = answer.trim();

  if (resolution === 'softened') {
    return { valid: true };
  }

  if (resolution === 'waived') {
    if (!trimmed) {
      return { valid: true };
    }
    const waiveTells = tellScanFn(trimmed);
    if (waiveTells.length > 0) {
      return {
        valid: false,
        reason: `Answer contains AI phrasing ("${waiveTells[0].match}"). Reply in plain words instead.`,
      };
    }
    return { valid: true };
  }

  if (!trimmed || trimmed.length < 3 || /^\d+$/.test(trimmed)) {
    return { valid: false, reason: 'Answer is empty or too vague. Give a brief real detail or choose to cut the claim.' };
  }

  const tells = tellScanFn(trimmed);
  if (tells.length > 0) {
    return {
      valid: false,
      reason: `Answer contains AI phrasing ("${tells[0].match}"). Reply in plain words instead.`,
    };
  }

  const meaningfulWords = new Set(
    trimmed
      .toLowerCase()
      .split(/\s+/)
      .map((w) => w.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, ''))
      .filter((w) => w.length >= 2),
  );

  if (!CONCRETE_SUBSTANCE_PATTERN.test(trimmed) && meaningfulWords.size < 4) {
    return {
      valid: false,
      reason: 'Add a concrete detail (number with unit, endpoint, test, constraint, or short explanation).',
    };
  }

  return { valid: true };
}

/**
 * Profile-aware Grounded Specifics check.
 * Sentences flagged with groundTruthMismatch or diffMismatch are excluded so hallucinated
 * paths/metrics can never satisfy the check.
 */
export function checkGroundedSpecifics(
  text: string,
  profile: Profile,
  resolutions: ClaimResolution[] = [],
  excludedSentences: string[] = [],
): { passed: boolean; detail: string } {
  let cleanText = text;
  for (const excluded of excludedSentences) {
    if (excluded && excluded.trim()) {
      cleanText = cleanText.replaceAll(excluded, ' ');
    }
  }

  const hasWovenDetail = resolutions.some((r) => r.resolution === 'woven' && (r.updatedText || r.answer).trim().length > 0);
  const hasEndpointOrPath = /\/[a-z0-9_.-]+\/[a-z0-9_.{}/-]+/i.test(cleanText);
  const hasConcreteEvidence = /\b(http\s*\d{3}|get\s+\/|post\s+\/|put\s+\/|delete\s+\/|curl|burp|staging|rps|\d+\s*ms|p95|p99)\b/i.test(cleanText);

  if (profile === 'finding') {
    const hasFencedCode = /```|~~~/.test(cleanText);
    const hasFindingTarget =
      hasEndpointOrPath ||
      /\bCVE-\d{4}-\d{4,7}\b/i.test(cleanText) ||
      /\.(?:gif|png|jpg|jpeg|pdf|svg|php|js|py|sh|exe|zip|xml|db|sqlite|apk|ipa|plist|tf|yaml|yml|json|conf)\b/i.test(cleanText) ||
      /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2}|:\d{1,5})?\b/.test(cleanText) ||
      /\b(?:arn:aws:|s3:\/\/|mssqlsvc\/|svc_[a-z0-9_]+|spn|kerberoast|ldap|ntlm|rc4-hmac|etype\s*\d+|androidmanifest\.xml|allowbackup|keychain|bucket|blob|adcs|esc\d{1,2}|krbtgt|ntds\.dit|gpo|domain\s+controller|dc\d+|iam|role\/|aks|eks|gcs|azure|gcp)\b/i.test(cleanText) ||
      /\b(?:upload|endpoint|parameter|header|cookie|imagemagick|graphicsmagick|ghostscript|magic header)\b/i.test(cleanText);
    const hasFindingEvidence =
      hasConcreteEvidence ||
      hasFencedCode ||
      /\b(?:reproduce[ds]?|ping\s+-c|shell\s+command|payload|bearer\s+token|impacket|getuserspns|hashcat|nmap|sqlmap|ffuf|netexec|kubectl|aws\s+|adb|frida|jadx|bloodhound|certipy|rubeus|mimikatz|nuclei|gobuster|feroxbuster|mitmproxy|gcloud|az\s+|upload\s+the\s+attached|magic\s+header)\b/i.test(cleanText);

    if ((hasFindingTarget && hasFindingEvidence) || hasWovenDetail) {
      return { passed: true, detail: 'Verified target/asset + concrete reproduction or scoped evidence' };
    }
    return {
      passed: false,
      detail: 'Missing concrete PoC / reproduction steps or verified target/asset details',
    };
  }

  if (profile === 'commit') {
    const hasConventionalScope = /^(?:feat|fix|refactor|perf|docs|test|chore|ci|build|security)\([a-z0-9_./-]+\)!?:\s+\S+/im.test(cleanText);
    const hasCodeRef = /`[^`]+`|\b[a-z0-9_.-]+\.(?:ts|tsx|js|go|py|rs|md|yml|yaml|json)\b|#\d+\b|\b[a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*\b/.test(cleanText);
    const isVague = /^(?:fix|chore|update)?\s*:?\s*(?:update|fix|change|misc|tweaks?)\s+(?:stuff|things|code|files?)\b/i.test(cleanText.trim());
    if (!isVague && (hasConventionalScope || hasCodeRef || hasConcreteEvidence || hasWovenDetail)) {
      return { passed: true, detail: 'Concrete scope, symbol, or issue reference present' };
    }
    return {
      passed: false,
      detail: 'Add a scope, file/symbol reference, or issue number to the commit message',
    };
  }

  if (profile === 'pr') {
    const hasPrScope =
      /\b(?:single-instance|tested\s+(?:on|in|with)|caveat:|rollback|behind\s+(?:a\s+)?feature\s+flag|affects\s+only|only\s+(?:touches|changes|applies\s+to))\b/i.test(cleanText);
    if (hasConcreteEvidence || hasEndpointOrPath || hasWovenDetail || hasPrScope) {
      return { passed: true, detail: 'Concrete scope, evidence, or deployment caveat present' };
    }
    return {
      passed: false,
      detail: 'Missing concrete diff scope, test evidence, or deployment caveat',
    };
  }

  if (profile === 'adr') {
    const hasAlternative =
      /\b(?:alternative(?:s)?\s+(?:considered|rejected)|rejected\s+[a-z0-9]|instead\s+of\s+[a-z0-9]|tradeoff(?:s)?\s*:|pros\/cons)\b/i.test(cleanText);
    const hasConcreteConstraint =
      /\b(?:because|due to|requires?\s+[a-z0-9]|limited\s+to|must\s+stay|under\s+\d+)\b/i.test(cleanText) &&
      /\b(?:postgres|sqlite|redis|kafka|mysql|mongo|s3|memory|latency|cost|team|node|go|python|\d+)\b/i.test(cleanText);
    if (hasAlternative || hasConcreteConstraint || hasWovenDetail) {
      return { passed: true, detail: 'Explicit tradeoff or rejected alternative present' };
    }
    return {
      passed: false,
      detail: 'Missing rejected alternative or explicit constraint',
    };
  }

  if (profile === 'email') {
    const hasDateOrChannel =
      /\b(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|today|tomorrow|\d{1,2}(?::\d{2})?\s*(?:am|pm)|#[a-z0-9_-]+|20\d{2}-\d{2}-\d{2})\b/i.test(cleanText);
    if (hasDateOrChannel || hasConcreteEvidence || hasEndpointOrPath || hasWovenDetail) {
      return { passed: true, detail: 'Concrete date, channel, or action detail present' };
    }
    return {
      passed: false,
      detail: 'Add a concrete date/time, owner, channel, or action item',
    };
  }

  const hasDocExample =
    /\b(?:for instance|for example|e\.g\.,|```|`[^`]+`|\btested\s+(?:on|in|with)\b)/i.test(cleanText) ||
    /\b\d+(?:\.\d+)?\s*(?:ms|s|kb|mb|gb|%|x|req\/s|rps)\b/i.test(cleanText);
  if (hasDocExample || hasConcreteEvidence || hasEndpointOrPath || hasWovenDetail) {
    return { passed: true, detail: 'Concrete example or owner stance present' };
  }

  return {
    passed: false,
    detail: 'Add one concrete example, constraint, or owner stance',
  };
}
