import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { Profile } from './types.ts';

export type AttestationArtifactKind = 'markdown' | 'docx' | 'platform_export';

export interface QaAttestationPayload {
  schema: 'answerable.attestation.v1';
  artifactName: string;
  artifactKind: AttestationArtifactKind;
  artifactSha256: string;
  profile: Profile;
  ruleVersion: string;
  passed: boolean;
  gateStatus?: 'pass_defended' | 'pass_waived' | 'fail';
  summary: {
    tells: number;
    bloat: number;
    mismatches: number;
    scopeFindings: number;
    claimsTriaged?: number;
  };
  scopeSha256?: string;
  evidenceSha256?: string;
  signer?: string;
  issuedAt: string;
}

export interface SignedQaAttestation {
  payload: QaAttestationPayload;
  signature: {
    algorithm: 'ed25519';
    keyId: string;
    publicKeyPem: string;
    value: string;
  };
}

export interface AttestationVerificationResult {
  valid: boolean;
  keyId: string;
  artifactSha256: string;
  reasons: string[];
  payload?: QaAttestationPayload;
}

export function sha256Buffer(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return (
    '{' +
    keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') +
    '}'
  );
}

export function computeKeyFingerprint(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return sha256Buffer(der).slice(0, 16);
}

export function generateSigningKeyPair(): {
  privateKeyPem: string;
  publicKeyPem: string;
  keyId: string;
} {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return {
    privateKeyPem,
    publicKeyPem,
    keyId: computeKeyFingerprint(publicKeyPem),
  };
}

export function defaultKeyDir(): string {
  return join(homedir(), '.config', 'answerable', 'keys');
}

export function writeSigningKeyPair(
  outDir: string = defaultKeyDir(),
  options: { force?: boolean } = {},
): {
  privateKeyPath: string;
  publicKeyPath: string;
  keyId: string;
} {
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const privateKeyPath = join(outDir, 'answerable-ed25519.key');
  const publicKeyPath = join(outDir, 'answerable-ed25519.pub');

  if (!options.force && (existsSync(privateKeyPath) || existsSync(publicKeyPath))) {
    throw new Error(
      `Signing key already exists in ${outDir}. Pass --force to overwrite.`,
    );
  }

  const pair = generateSigningKeyPair();
  writeFileSync(privateKeyPath, pair.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
  chmodSync(privateKeyPath, 0o600);
  writeFileSync(publicKeyPath, pair.publicKeyPem, { encoding: 'utf8', mode: 0o644 });
  chmodSync(publicKeyPath, 0o644);

  return {
    privateKeyPath,
    publicKeyPath,
    keyId: pair.keyId,
  };
}

export function signAttestation(
  payload: QaAttestationPayload,
  privateKeyPem: string,
): SignedQaAttestation {
  const privateKey = createPrivateKey(privateKeyPem);
  const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  const keyId = computeKeyFingerprint(publicKeyPem);
  const canonical = Buffer.from(canonicalizeJson(payload), 'utf8');
  const sig = cryptoSign(null, canonical, privateKey).toString('base64url');

  return {
    payload,
    signature: {
      algorithm: 'ed25519',
      keyId,
      publicKeyPem,
      value: sig,
    },
  };
}

export function verifyAttestation(
  attestation: SignedQaAttestation,
  artifactBuffer: Buffer,
  options: {
    expectedPublicKeyPem?: string;
    requirePassed?: boolean;
    expectedRuleVersion?: string;
  } = {},
): AttestationVerificationResult {
  const reasons: string[] = [];
  const actualSha256 = sha256Buffer(artifactBuffer);

  if (!attestation || typeof attestation !== 'object' || !attestation.payload || !attestation.signature) {
    return {
      valid: false,
      keyId: '',
      artifactSha256: actualSha256,
      reasons: ['Malformed attestation JSON: missing payload or signature object.'],
    };
  }

  const { payload, signature } = attestation;
  const requirePassed = options.requirePassed !== false;

  if (payload.schema !== 'answerable.attestation.v1') {
    reasons.push(`Unsupported attestation schema: ${String(payload.schema)}.`);
  }
  if (signature.algorithm !== 'ed25519') {
    reasons.push(`Unsupported signature algorithm: ${String(signature.algorithm)}.`);
  }

  if (actualSha256 !== payload.artifactSha256) {
    reasons.push(
      `Artifact SHA-256 mismatch (expected ${payload.artifactSha256.slice(0, 12)}..., got ${actualSha256.slice(0, 12)}...).`,
    );
  }

  let verifyKeyPem = signature.publicKeyPem;
  let effectiveKeyId = signature.keyId || '';

  if (options.expectedPublicKeyPem) {
    try {
      const expectedFingerprint = computeKeyFingerprint(options.expectedPublicKeyPem);
      verifyKeyPem = options.expectedPublicKeyPem;
      effectiveKeyId = expectedFingerprint;
      if (signature.keyId && signature.keyId !== expectedFingerprint) {
        reasons.push(
          `Untrusted signing key (attestation keyId ${signature.keyId} does not match expected ${expectedFingerprint}).`,
        );
      }
    } catch (err) {
      reasons.push(`Invalid expected public key: ${err instanceof Error ? err.message : String(err)}.`);
    }
  }

  if (verifyKeyPem && signature.algorithm === 'ed25519') {
    try {
      const pubKey = createPublicKey(verifyKeyPem);
      const canonical = Buffer.from(canonicalizeJson(payload), 'utf8');
      const sigBuf = Buffer.from(signature.value || '', 'base64url');
      const sigOk = cryptoVerify(null, canonical, pubKey, sigBuf);
      if (!sigOk) {
        reasons.push('Invalid Ed25519 signature.');
      }
      if (!options.expectedPublicKeyPem) {
        const derivedId = computeKeyFingerprint(verifyKeyPem);
        if (signature.keyId && signature.keyId !== derivedId) {
          reasons.push(`Key ID mismatch (declared ${signature.keyId}, derived ${derivedId}).`);
        }
        effectiveKeyId = derivedId;
      }
    } catch (err) {
      reasons.push(`Signature verification error: ${err instanceof Error ? err.message : String(err)}.`);
    }
  } else if (!verifyKeyPem) {
    reasons.push('Missing public key for signature verification.');
  }

  if (requirePassed && payload.passed !== true) {
    reasons.push('Attestation records a failed QA gate (passed: false).');
  }

  if (options.expectedRuleVersion && payload.ruleVersion !== options.expectedRuleVersion) {
    reasons.push(
      `Rule version mismatch (attestation ${payload.ruleVersion}, expected ${options.expectedRuleVersion}).`,
    );
  }

  return {
    valid: reasons.length === 0,
    keyId: effectiveKeyId,
    artifactSha256: actualSha256,
    reasons,
    payload,
  };
}

export function formatVerificationReport(
  result: AttestationVerificationResult,
  artifactPath: string,
  attestationPath: string,
): string {
  const verdict = result.valid ? 'VALID' : 'INVALID';
  const lines = [
    `Answerable Attestation Verification: ${verdict}`,
    `- Artifact: ${artifactPath} (sha256:${result.artifactSha256.slice(0, 12)}...)`,
    `- Attestation: ${attestationPath}`,
  ];
  if (result.keyId) {
    lines.push(`- Signing key ID: ${result.keyId}`);
  }
  if (result.payload) {
    const signerNote = result.payload.signer ? ` by ${result.payload.signer}` : '';
    lines.push(
      `- Gate: ${result.payload.passed ? 'PASS' : 'FAIL'} (${result.payload.profile}, rules ${result.payload.ruleVersion}${signerNote}, ${result.payload.issuedAt})`,
    );
  }
  if (result.reasons.length > 0) {
    lines.push('', 'Failures:');
    for (const r of result.reasons) {
      lines.push(`  - ${r}`);
    }
  }
  return lines.join('\n');
}
