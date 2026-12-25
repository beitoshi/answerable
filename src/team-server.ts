import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { basename, join } from 'node:path';
import {
  computeKeyFingerprint,
  sha256Buffer,
  signAttestation,
  writeSigningKeyPair,
  type AttestationArtifactKind,
  type SignedQaAttestation,
} from './attestation.ts';
import type { AnswerableConfig } from './config.ts';
import { auditPlatformExport, parsePlatformExport, type PlatformFormat } from './connectors.ts';
import { analyzeDocxBuffer, annotateDocxBuffer } from './docx.ts';
import { analyzeDraft } from './engine.ts';
import { RULE_VERSION } from './receipts.ts';
import type { EngagementScope, FirmPolicy, Mode, Profile } from './types.ts';

export type TeamRole = 'tester' | 'qa_lead' | 'admin';

export interface TeamTokenEntry {
  id: string;
  name: string;
  role: TeamRole;
  token?: string;
  tokenSha256?: string;
}

export interface QaSubmissionRecord {
  id: string;
  engagement: string;
  artifactName: string;
  artifactKind: AttestationArtifactKind;
  artifactSha256: string;
  profile: Profile;
  submittedBy: { id: string; name: string };
  submittedAt: string;
  gatePassed: boolean;
  summary: {
    tells: number;
    bloat: number;
    mismatches: number;
    scopeFindings: number;
    policyViolations: number;
    claimsTriaged: number;
  };
  status: 'pending_qa' | 'needs_fix' | 'approved' | 'rejected';
  reviewedBy?: { id: string; name: string };
  reviewedAt?: string;
  reviewNote?: string;
  overrideReason?: string;
  attestation?: SignedQaAttestation;
}

export interface AuditLogEntry {
  timestamp: string;
  event: string;
  actorId: string;
  actorName: string;
  actorRole: TeamRole;
  submissionId?: string;
  detail?: string;
}

export interface TeamServerOptions {
  host?: string;
  port?: number;
  dataDir: string;
  tokens: TeamTokenEntry[];
  policy?: FirmPolicy;
  config?: AnswerableConfig;
  signingKeyPath?: string;
  disableCloudLlm?: boolean;
}

interface CompiledToken {
  id: string;
  name: string;
  role: TeamRole;
  digest: Buffer;
}

const MAX_BODY_BYTES = 10 * 1024 * 1024;
const VALID_ROLES = new Set<TeamRole>(['tester', 'qa_lead', 'admin']);
const VALID_PROFILES = new Set<Profile>(['pr', 'adr', 'doc', 'finding', 'memo', 'email', 'commit']);
const VALID_MODES = new Set<Mode>(['quick', 'default', 'strict']);

const SECURITY_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
};

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, SECURITY_HEADERS);
  res.end(JSON.stringify(payload));
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let tooLarge = false;

    req.on('data', (chunk: Buffer) => {
      if (tooLarge) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        const err = new Error('Request body exceeds 10 MB limit.');
        (err as { statusCode?: number }).statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('Request body must be a JSON object.');
          (err as { statusCode?: number }).statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        const err = new Error('Malformed JSON body.');
        (err as { statusCode?: number }).statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function compileTokens(entries: TeamTokenEntry[]): CompiledToken[] {
  const out: CompiledToken[] = [];
  for (const e of entries) {
    if (!e || typeof e.id !== 'string' || !e.id.trim()) continue;
    if (!VALID_ROLES.has(e.role)) continue;
    let digest: Buffer | null = null;
    if (typeof e.tokenSha256 === 'string' && /^[a-f0-9]{64}$/i.test(e.tokenSha256)) {
      digest = Buffer.from(e.tokenSha256.toLowerCase(), 'hex');
    } else if (typeof e.token === 'string' && e.token.length >= 8) {
      digest = createHash('sha256').update(e.token, 'utf8').digest();
    }
    if (!digest) continue;
    out.push({
      id: e.id.trim(),
      name: (e.name || e.id).trim(),
      role: e.role,
      digest,
    });
  }
  if (out.length === 0) {
    throw new Error('Team QA Server requires at least one valid token entry (min 8 chars or 64-hex tokenSha256).');
  }
  return out;
}

function authenticate(req: IncomingMessage, compiled: CompiledToken[]): CompiledToken | null {
  const auth = req.headers.authorization;
  if (!auth || typeof auth !== 'string') return null;
  const m = auth.match(/^Bearer\s+(\S+)$/i);
  if (!m) return null;
  const incoming = createHash('sha256').update(m[1], 'utf8').digest();
  let matched: CompiledToken | null = null;
  for (const entry of compiled) {
    if (entry.digest.length === incoming.length && timingSafeEqual(entry.digest, incoming)) {
      matched = entry;
    }
  }
  return matched;
}

function atomicWriteJson(filePath: string, data: unknown): void {
  const tmpPath = `${filePath}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  chmodSync(tmpPath, 0o600);
  renameSync(tmpPath, filePath);
  chmodSync(filePath, 0o600);
}

function isLeadOrAdmin(role: TeamRole): boolean {
  return role === 'qa_lead' || role === 'admin';
}

function parseProfile(raw: unknown, fallback: Profile = 'finding'): Profile {
  return typeof raw === 'string' && VALID_PROFILES.has(raw as Profile) ? (raw as Profile) : fallback;
}

function parseMode(raw: unknown, fallback: Mode = 'default'): Mode {
  return typeof raw === 'string' && VALID_MODES.has(raw as Mode) ? (raw as Mode) : fallback;
}

export interface TeamServerContext {
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  keyId: string;
  publicKeyPem: string;
  cloudLlmDisabled: boolean;
  policyName?: string;
}

export function createTeamServerHandler(options: TeamServerOptions): TeamServerContext {
  const compiledTokens = compileTokens(options.tokens);
  const cloudLlmDisabled = options.disableCloudLlm !== false;
  if (cloudLlmDisabled) {
    process.env.ANSWERABLE_DISABLE_CLOUD_LLM = '1';
  }

  mkdirSync(options.dataDir, { recursive: true, mode: 0o700 });
  chmodSync(options.dataDir, 0o700);

  // Load or generate persistent Ed25519 signing key.
  let privateKeyPem: string;
  let publicKeyPem: string;
  let keyId: string;
  if (options.signingKeyPath && existsSync(options.signingKeyPath)) {
    privateKeyPem = readFileSync(options.signingKeyPath, 'utf8');
    const pubPath = options.signingKeyPath.replace(/\.key$/, '.pub');
    if (existsSync(pubPath)) {
      publicKeyPem = readFileSync(pubPath, 'utf8');
    } else {
      const dummy = signAttestation(
        {
          schema: 'answerable.attestation.v1',
          artifactName: 'init',
          artifactKind: 'markdown',
          artifactSha256: sha256Buffer('init'),
          profile: 'finding',
          ruleVersion: RULE_VERSION,
          passed: true,
          summary: { tells: 0, bloat: 0, mismatches: 0, scopeFindings: 0 },
          issuedAt: new Date().toISOString(),
        },
        privateKeyPem,
      );
      publicKeyPem = dummy.signature.publicKeyPem;
    }
    keyId = computeKeyFingerprint(publicKeyPem);
  } else {
    const keyDir = join(options.dataDir, 'keys');
    const defaultPriv = join(keyDir, 'answerable-ed25519.key');
    const defaultPub = join(keyDir, 'answerable-ed25519.pub');
    if (!existsSync(defaultPriv)) {
      writeSigningKeyPair(keyDir);
    }
    privateKeyPem = readFileSync(defaultPriv, 'utf8');
    publicKeyPem = readFileSync(defaultPub, 'utf8');
    keyId = computeKeyFingerprint(publicKeyPem);
  }

  const submissionsPath = join(options.dataDir, 'submissions.json');
  const auditLogPath = join(options.dataDir, 'audit-log.jsonl');

  const loadSubmissions = (): QaSubmissionRecord[] => {
    if (!existsSync(submissionsPath)) return [];
    try {
      const raw = JSON.parse(readFileSync(submissionsPath, 'utf8')) as unknown;
      return Array.isArray(raw) ? (raw as QaSubmissionRecord[]) : [];
    } catch {
      return [];
    }
  };

  const saveSubmissions = (items: QaSubmissionRecord[]): void => {
    atomicWriteJson(submissionsPath, items);
  };

  const appendAudit = (entry: Omit<AuditLogEntry, 'timestamp'>): void => {
    const line = JSON.stringify({ timestamp: new Date().toISOString(), ...entry }) + '\n';
    appendFileSync(auditLogPath, line, { encoding: 'utf8', mode: 0o600 });
    chmodSync(auditLogPath, 0o600);
  };

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const rawUrl = req.url || '/';
      const pathname = rawUrl.split('?')[0];

      // Unauthenticated liveness probe
      if (method === 'GET' && pathname === '/healthz') {
        sendJson(res, 200, {
          status: 'ok',
          ruleVersion: RULE_VERSION,
          keyId,
          cloudLlmDisabled,
          policyName: options.policy?.name ?? null,
        });
        return;
      }

      const user = authenticate(req, compiledTokens);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized: missing or invalid Bearer token.' });
        return;
      }

      if (method === 'GET' && pathname === '/v1/me') {
        sendJson(res, 200, { id: user.id, name: user.name, role: user.role });
        return;
      }

      if (method === 'GET' && pathname === '/v1/signing-key') {
        sendJson(res, 200, { keyId, algorithm: 'ed25519', publicKeyPem });
        return;
      }

      if (method === 'GET' && pathname === '/v1/audit-log') {
        if (!isLeadOrAdmin(user.role)) {
          sendJson(res, 403, { error: 'Forbidden: qa_lead or admin role required.' });
          return;
        }
        if (!existsSync(auditLogPath)) {
          sendJson(res, 200, { entries: [] });
          return;
        }
        const entries = readFileSync(auditLogPath, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map((line) => {
            try {
              return JSON.parse(line) as AuditLogEntry;
            } catch {
              return null;
            }
          })
          .filter((x): x is AuditLogEntry => x !== null);
        sendJson(res, 200, { entries });
        return;
      }

      if (method === 'POST' && pathname === '/v1/check') {
        const body = await readJsonBody(req);
        if (typeof body.text !== 'string') {
          sendJson(res, 400, { error: 'Missing string field "text".' });
          return;
        }
        const analysis = await analyzeDraft(body.text, {
          profile: parseProfile(body.profile, options.policy?.profile ?? 'finding'),
          mode: parseMode(body.mode, options.policy?.mode ?? 'default'),
          groundTruth: typeof body.groundTruth === 'string' ? body.groundTruth : undefined,
          scope: body.scope as EngagementScope | undefined,
          policy: options.policy,
          config: options.config,
        });
        sendJson(res, 200, analysis);
        return;
      }

      if (method === 'POST' && pathname === '/v1/docx') {
        const body = await readJsonBody(req);
        if (typeof body.docxBase64 !== 'string' || !body.docxBase64.trim()) {
          sendJson(res, 400, { error: 'Missing string field "docxBase64".' });
          return;
        }
        const buf = Buffer.from(body.docxBase64, 'base64');
        const report = await analyzeDocxBuffer(buf, {
          profile: parseProfile(body.profile, options.policy?.profile ?? 'finding'),
          mode: parseMode(body.mode, options.policy?.mode ?? 'default'),
          groundTruth: typeof body.groundTruth === 'string' ? body.groundTruth : undefined,
          scope: body.scope as EngagementScope | undefined,
          policy: options.policy,
          config: options.config,
        });
        const annotatedDocxBase64 =
          body.annotate === true
            ? annotateDocxBuffer(buf, report.comments).toString('base64')
            : undefined;
        sendJson(res, 200, {
          ...report,
          ...(annotatedDocxBase64 ? { annotatedDocxBase64 } : {}),
        });
        return;
      }

      if (method === 'POST' && pathname === '/v1/audit') {
        const body = await readJsonBody(req);
        const input: Buffer | string | null =
          typeof body.exportBase64 === 'string' && body.exportBase64
            ? Buffer.from(body.exportBase64, 'base64')
            : typeof body.exportText === 'string'
              ? body.exportText
              : null;
        if (!input) {
          sendJson(res, 400, { error: 'Missing "exportBase64" or "exportText".' });
          return;
        }
        const fmt = (typeof body.format === 'string' ? body.format : 'auto') as PlatformFormat;
        const parsed = parsePlatformExport(input, fmt);
        const report = await auditPlatformExport(parsed, {
          mode: parseMode(body.mode, options.policy?.mode ?? 'default'),
          groundTruth: typeof body.groundTruth === 'string' ? body.groundTruth : undefined,
          scope: body.scope as EngagementScope | undefined,
          policy: options.policy,
          config: options.config,
        });
        sendJson(res, 200, report);
        return;
      }

      if (method === 'POST' && pathname === '/v1/submissions') {
        const body = await readJsonBody(req);
        const engagement = typeof body.engagement === 'string' ? body.engagement.trim() : '';
        const artifactNameRaw = typeof body.artifactName === 'string' ? body.artifactName.trim() : '';
        const artifactKind = body.artifactKind as AttestationArtifactKind;
        if (!engagement || !artifactNameRaw) {
          sendJson(res, 400, { error: 'Missing "engagement" or "artifactName".' });
          return;
        }
        if (artifactKind !== 'markdown' && artifactKind !== 'docx' && artifactKind !== 'platform_export') {
          sendJson(res, 400, { error: 'Invalid "artifactKind". Expected markdown, docx, or platform_export.' });
          return;
        }

        const profile = parseProfile(body.profile, options.policy?.profile ?? 'finding');
        const mode = parseMode(body.mode, options.policy?.mode ?? 'default');
        const groundTruth = typeof body.groundTruth === 'string' ? body.groundTruth : undefined;
        const scope = body.scope as EngagementScope | undefined;

        let artifactBytes: Buffer;
        let gatePassed = false;
        let summary: QaSubmissionRecord['summary'];

        if (artifactKind === 'markdown') {
          if (typeof body.contentText !== 'string') {
            sendJson(res, 400, { error: 'Missing "contentText" for markdown submission.' });
            return;
          }
          artifactBytes = Buffer.from(body.contentText, 'utf8');
          const analysis = await analyzeDraft(body.contentText, {
            profile,
            mode,
            groundTruth,
            scope,
            policy: options.policy,
            config: options.config,
          });
          const mismatches = analysis.claims.filter((c) => c.groundTruthMismatch || c.diffMismatch).length;
          const scopeCount = analysis.scopeFindings?.length ?? 0;
          const policyErr = (analysis.policyViolations ?? []).filter((v) => v.severity === 'error').length;
          gatePassed =
            analysis.tells.length === 0 &&
            analysis.bloat.length === 0 &&
            mismatches === 0 &&
            scopeCount === 0 &&
            policyErr === 0;
          summary = {
            tells: analysis.tells.length,
            bloat: analysis.bloat.length,
            mismatches,
            scopeFindings: scopeCount,
            policyViolations: policyErr,
            claimsTriaged: analysis.claims.length,
          };
        } else if (artifactKind === 'docx') {
          if (typeof body.contentBase64 !== 'string' || !body.contentBase64) {
            sendJson(res, 400, { error: 'Missing "contentBase64" for docx submission.' });
            return;
          }
          artifactBytes = Buffer.from(body.contentBase64, 'base64');
          const report = await analyzeDocxBuffer(artifactBytes, {
            profile,
            mode,
            groundTruth,
            scope,
            policy: options.policy,
            config: options.config,
          });
          gatePassed = report.passed;
          summary = {
            tells: report.totals.tells,
            bloat: report.totals.bloat,
            mismatches: report.totals.mismatches,
            scopeFindings: report.totals.scopeFindings + report.totals.headerFooterLeaks,
            policyViolations: report.totals.policyViolations,
            claimsTriaged: report.totals.claims,
          };
        } else {
          const input: Buffer | string | null =
            typeof body.contentBase64 === 'string' && body.contentBase64
              ? Buffer.from(body.contentBase64, 'base64')
              : typeof body.contentText === 'string'
                ? body.contentText
                : null;
          if (!input) {
            sendJson(res, 400, { error: 'Missing "contentBase64" or "contentText" for platform_export.' });
            return;
          }
          artifactBytes = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
          const parsed = parsePlatformExport(input, 'auto');
          const report = await auditPlatformExport(parsed, {
            mode,
            groundTruth,
            scope,
            policy: options.policy,
            config: options.config,
          });
          gatePassed = report.passed;
          summary = {
            tells: report.totals.tells,
            bloat: report.totals.bloat,
            mismatches: report.totals.mismatches,
            scopeFindings: report.totals.scopeFindings,
            policyViolations: report.totals.policyViolations,
            claimsTriaged: report.totals.claims,
          };
        }

        // Persist metadata & hashes ONLY. Never write raw finding prose or evidence to disk.
        const record: QaSubmissionRecord = {
          id: randomUUID(),
          engagement,
          artifactName: basename(artifactNameRaw),
          artifactKind,
          artifactSha256: sha256Buffer(artifactBytes),
          profile,
          submittedBy: { id: user.id, name: user.name },
          submittedAt: new Date().toISOString(),
          gatePassed,
          summary,
          status: gatePassed ? 'pending_qa' : 'needs_fix',
        };
        const items = loadSubmissions();
        items.push(record);
        saveSubmissions(items);
        appendAudit({
          event: 'submission_created',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          submissionId: record.id,
          detail: `${record.engagement}:${record.artifactName} (${record.status})`,
        });
        sendJson(res, 201, record);
        return;
      }

      if (method === 'GET' && pathname === '/v1/submissions') {
        const items = loadSubmissions();
        const visible = isLeadOrAdmin(user.role)
          ? items
          : items.filter((s) => s.submittedBy.id === user.id);
        sendJson(res, 200, { submissions: visible });
        return;
      }

      const subMatch = pathname.match(/^\/v1\/submissions\/([a-zA-Z0-9-]+)(?:\/(approve|reject))?$/);
      if (subMatch) {
        const subId = subMatch[1];
        const action = subMatch[2];
        const items = loadSubmissions();
        const idx = items.findIndex((s) => s.id === subId);
        if (idx === -1) {
          sendJson(res, 404, { error: 'Submission not found.' });
          return;
        }
        const sub = items[idx];

        if (!action && method === 'GET') {
          if (!isLeadOrAdmin(user.role) && sub.submittedBy.id !== user.id) {
            sendJson(res, 403, { error: 'Forbidden: testers may only view their own submissions.' });
            return;
          }
          sendJson(res, 200, sub);
          return;
        }

        if (action === 'approve' && method === 'POST') {
          if (!isLeadOrAdmin(user.role)) {
            sendJson(res, 403, { error: 'Forbidden: qa_lead or admin role required to approve.' });
            return;
          }
          const body = await readJsonBody(req);
          const note = typeof body.note === 'string' ? body.note.trim() : undefined;
          const overrideReason =
            typeof body.overrideReason === 'string' ? body.overrideReason.trim() : undefined;
          if (!sub.gatePassed && (!overrideReason || overrideReason.length < 10)) {
            sendJson(res, 400, {
              error: 'Cannot approve a failing submission without overrideReason (min 10 characters).',
            });
            return;
          }

          const attestation = signAttestation(
            {
              schema: 'answerable.attestation.v1',
              artifactName: sub.artifactName,
              artifactKind: sub.artifactKind,
              artifactSha256: sub.artifactSha256,
              profile: sub.profile,
              ruleVersion: RULE_VERSION,
              passed: sub.gatePassed,
              summary: {
                tells: sub.summary.tells,
                bloat: sub.summary.bloat,
                mismatches: sub.summary.mismatches,
                scopeFindings: sub.summary.scopeFindings,
                claimsTriaged: sub.summary.claimsTriaged,
              },
              signer: user.name,
              issuedAt: new Date().toISOString(),
            },
            privateKeyPem,
          );

          const updated: QaSubmissionRecord = {
            ...sub,
            status: 'approved',
            reviewedBy: { id: user.id, name: user.name },
            reviewedAt: new Date().toISOString(),
            ...(note ? { reviewNote: note } : {}),
            ...(overrideReason ? { overrideReason } : {}),
            attestation,
          };
          items[idx] = updated;
          saveSubmissions(items);
          appendAudit({
            event: 'submission_approved',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            submissionId: updated.id,
            detail: overrideReason ? `override: ${overrideReason}` : (note || 'approved'),
          });
          sendJson(res, 200, { submission: updated, attestation });
          return;
        }

        if (action === 'reject' && method === 'POST') {
          if (!isLeadOrAdmin(user.role)) {
            sendJson(res, 403, { error: 'Forbidden: qa_lead or admin role required to reject.' });
            return;
          }
          const body = await readJsonBody(req);
          const note = typeof body.note === 'string' ? body.note.trim() : '';
          if (!note) {
            sendJson(res, 400, { error: 'Missing required "note" explaining rejection.' });
            return;
          }
          const updated: QaSubmissionRecord = {
            ...sub,
            status: 'rejected',
            reviewedBy: { id: user.id, name: user.name },
            reviewedAt: new Date().toISOString(),
            reviewNote: note,
          };
          items[idx] = updated;
          saveSubmissions(items);
          appendAudit({
            event: 'submission_rejected',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            submissionId: updated.id,
            detail: note,
          });
          sendJson(res, 200, { submission: updated });
          return;
        }
      }

      sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
      const statusCode = (err as { statusCode?: number })?.statusCode ?? 500;
      const message = err instanceof Error ? err.message : 'Internal server error.';
      sendJson(res, statusCode, { error: message });
    }
  };

  return {
    handler,
    keyId,
    publicKeyPem,
    cloudLlmDisabled,
    policyName: options.policy?.name,
  };
}

export function startTeamServer(
  options: TeamServerOptions,
): Promise<{ server: Server; host: string; port: number; keyId: string; cloudLlmDisabled: boolean; policyName?: string }> {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 8443;
  const ctx = createTeamServerHandler(options);

  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      void ctx.handler(req, res);
    });
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        keyId: ctx.keyId,
        cloudLlmDisabled: ctx.cloudLlmDisabled,
        policyName: ctx.policyName,
      });
    });
  });
}
