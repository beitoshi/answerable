import type { ClaimResolution, Profile, ResolutionType } from './types.ts';
import { runTellScan } from './vale-runner.ts';

export interface ValidationResult {
  valid: boolean;
  reason?: string;
}

const CONCRETE_SUBSTANCE_PATTERN =
  /(\d+|\/[a-z0-9_./{}-]+|\b(?:staging|prod|production|local|tenant|bearer|http|burp|test|bench|curl|adr|pr|issue|ticket|because|since|only|verified|not tested)\b)/i;

/**
 * Transparent Answer Validation Rubric (no opaque LLM grading):
 * - Non-empty (unless cut/softened)
 * - Passes tell scan itself (catches pasted AI boilerplate)
 * - Names concrete substance OR provides an explicit cut/soften/waive reason
 */
export function validateAnswer(answer: string, resolution: ResolutionType): ValidationResult {
  const trimmed = answer.trim();

  if (resolution === 'softened') {
    return { valid: true };
  }

  if (!trimmed || trimmed.length < 3) {
    return { valid: false, reason: 'Answer is empty. Give a brief real detail or choose to cut the claim.' };
  }

  const tells = runTellScan(trimmed);
  if (tells.length > 0) {
    return {
      valid: false,
      reason: `Answer contains AI phrasing ("${tells[0].match}"). Reply in plain words instead.`,
    };
  }

  if (resolution === 'waived') {
    if (trimmed.length < 6) {
      return { valid: false, reason: 'Add a short one-line reason to waive this claim.' };
    }
    return { valid: true };
  }

  if (!CONCRETE_SUBSTANCE_PATTERN.test(trimmed) && trimmed.split(/\s+/).length < 4) {
    return {
      valid: false,
      reason: 'Add a concrete detail (number, endpoint, test, constraint, or short explanation).',
    };
  }

  return { valid: true };
}

/**
 * Profile-aware Grounded Specifics check.
 */
export function checkGroundedSpecifics(
  text: string,
  profile: Profile,
  resolutions: ClaimResolution[] = [],
): { passed: boolean; detail: string } {
  const hasWovenDetail = resolutions.some((r) => r.resolution === 'woven' && (r.updatedText || r.answer).trim().length > 0);
  const hasEndpointOrPath = /\/[a-z0-9_.-]+\/[a-z0-9_.{}/-]+/i.test(text);
  const hasConcreteEvidence = /\b(http\s*\d{3}|get\s+\/|post\s+\/|put\s+\/|delete\s+\/|curl|burp|staging|rps|\d+\s*ms|p95|p99)\b/i.test(text);

  if (profile === 'finding') {
    if ((hasEndpointOrPath && hasConcreteEvidence) || (hasEndpointOrPath && hasWovenDetail)) {
      return { passed: true, detail: 'Verified endpoint + concrete reproduction or scoped evidence' };
    }
    return {
      passed: false,
      detail: 'Missing concrete PoC request/response or verified asset/endpoint scope',
    };
  }

  if (profile === 'pr') {
    if (hasConcreteEvidence || hasEndpointOrPath || hasWovenDetail || /\b(caveat|only|single-instance|tested)\b/i.test(text)) {
      return { passed: true, detail: 'Concrete scope, evidence, or deployment caveat present' };
    }
    return {
      passed: false,
      detail: 'Missing concrete diff scope, test evidence, or deployment caveat',
    };
  }

  if (profile === 'adr') {
    if (/\b(alternative|rejected|tradeoff|constraint|instead of)\b/i.test(text) || hasWovenDetail) {
      return { passed: true, detail: 'Explicit tradeoff or rejected alternative present' };
    }
    return {
      passed: false,
      detail: 'Missing rejected alternative or explicit constraint',
    };
  }

  if (/\b(example|for instance|constraint|specifically|tested)\b/i.test(text) || hasConcreteEvidence || hasWovenDetail) {
    return { passed: true, detail: 'Concrete example or owner stance present' };
  }

  return {
    passed: false,
    detail: 'Add one concrete example, constraint, or owner stance',
  };
}
