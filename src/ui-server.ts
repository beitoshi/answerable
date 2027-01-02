import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBloatScan } from './bloat-scanner.ts';
import { loadConfig } from './config.ts';
import {
  analyzeDraft,
  evaluateShipGate,
  redactSecretsInText,
  scanScopeAndSecrets,
  stageAKeyForBloat,
  stageAKeyForTell,
} from './engine.ts';
import { applyResolutionsWithMap } from './patcher.ts';
import { resolveLlmConfig } from './llm.ts';
import type {
  AnalysisResult,
  ClaimResolution,
  EngagementScope,
  FirmPolicy,
  LlmProvider,
  Mode,
  Profile,
} from './types.ts';
import { renderWorkbenchHtml } from './ui-html.ts';
import {
  loadUserSettings,
  probeOllamaModels,
  sanitizeEffectiveEngineForUi,
  saveUserSettings,
  validateLocalOllamaUrl,
} from './user-settings.ts';
import { applySingleStageAFix } from './vale-core.ts';
import { applyQuickToneFixes, runTellScan } from './vale-runner.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const ICON_PATH = join(ROOT_DIR, 'assets', 'icon.jpg');
const ICON_SVG_PATH = join(ROOT_DIR, 'assets', 'icon.svg');
const WEB_DIR = join(ROOT_DIR, 'web');
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const UNIFIED_DIFF_RE = /^diff --git |^---\s+\S+\r?\n\+\+\+\s+\S+/m;

function resolveDiffAndGroundTruth(
  profile: Profile,
  diff?: string,
  groundTruth?: string,
): { diff?: string; groundTruth?: string } {
  if (diff && diff.trim()) {
    return { diff, groundTruth };
  }
  if (profile === 'pr' && groundTruth && UNIFIED_DIFF_RE.test(groundTruth)) {
    return { diff: groundTruth, groundTruth };
  }
  return { diff, groundTruth };
}

const ALLOWED_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const ALLOWED_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;

const SECURITY_HEADERS: Record<string, string> = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy':
    "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};

const STATIC_WEB_FILES: Record<string, { file: string; type: string }> = {
  '/web/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/web/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/web/word-export.js': { file: 'word-export.js', type: 'text/javascript; charset=utf-8' },
  '/web/diff.js': { file: 'diff.js', type: 'text/javascript; charset=utf-8' },
};

function isAllowedRequest(req: IncomingMessage): { ok: boolean; reason?: string } {
  const host = req.headers?.host;
  if (typeof host === 'string' && host.length > 0 && !ALLOWED_HOST_RE.test(host)) {
    return { ok: false, reason: 'Forbidden host header' };
  }
  const method = req.method ?? 'GET';
  const pathname = (req.url ?? '/').split('?')[0];
  if (method === 'POST' || pathname.startsWith('/api/')) {
    const origin = req.headers?.origin;
    if (typeof origin === 'string' && origin.length > 0 && !ALLOWED_ORIGIN_RE.test(origin)) {
      return { ok: false, reason: 'Forbidden cross-origin request' };
    }
    const fetchSite = req.headers?.['sec-fetch-site'];
    if (
      typeof fetchSite === 'string' &&
      fetchSite.length > 0 &&
      fetchSite !== 'same-origin' &&
      fetchSite !== 'none'
    ) {
      return { ok: false, reason: 'Forbidden cross-site request' };
    }
  }
  return { ok: true };
}

function readJsonBody<T>(req: IncomingMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    let tooLarge = false;
    const fail = (message: string, statusCode?: number) => {
      if (settled) return;
      settled = true;
      const err = new Error(message) as Error & { statusCode?: number };
      if (statusCode) err.statusCode = statusCode;
      reject(err);
    };
    req.on('data', (chunk: Buffer) => {
      if (tooLarge) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        req.resume();
        fail('Request body too large', 413);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled || tooLarge) return;
      try {
        settled = true;
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as T);
      } catch {
        fail('Invalid JSON', 400);
      }
    });
    req.on('error', (err) => {
      fail(err instanceof Error ? err.message : 'Request stream error', 400);
    });
  });
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

export async function handleUiRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/';
  const pathname = url.split('?')[0];
  const method = req.method ?? 'GET';

  const guard = isAllowedRequest(req);
  if (!guard.ok) {
    sendJson(res, 403, { error: guard.reason ?? 'Forbidden' });
    return;
  }

  try {
    if (method === 'GET' && pathname === '/') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'text/html; charset=utf-8',
      });
      res.end(renderWorkbenchHtml());
      return;
    }

    const staticAsset = STATIC_WEB_FILES[pathname];
    if (method === 'GET' && staticAsset) {
      const fullPath = join(WEB_DIR, staticAsset.file);
      if (!existsSync(fullPath)) {
        sendJson(res, 404, { error: 'Asset not found' });
        return;
      }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': staticAsset.type,
        'cache-control': 'no-cache',
      });
      res.end(readFileSync(fullPath));
      return;
    }

    if (method === 'GET' && pathname === '/assets/icon.svg') {
      if (!existsSync(ICON_SVG_PATH)) {
        res.writeHead(404, SECURITY_HEADERS);
        res.end();
        return;
      }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'image/svg+xml; charset=utf-8',
        'cache-control': 'no-cache',
      });
      res.end(readFileSync(ICON_SVG_PATH));
      return;
    }

    if (method === 'GET' && pathname === '/assets/icon.jpg') {
      if (!existsSync(ICON_PATH)) {
        res.writeHead(404, SECURITY_HEADERS);
        res.end();
        return;
      }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'image/jpeg',
      });
      res.end(readFileSync(ICON_PATH));
      return;
    }

    if (method === 'GET' && pathname === '/api/settings') {
      sendJson(res, 200, sanitizeEffectiveEngineForUi(resolveLlmConfig(), loadUserSettings()));
      return;
    }

    if (method === 'POST' && pathname === '/api/settings') {
      const body = await readJsonBody<{
        provider?: LlmProvider;
        model?: string;
        baseUrl?: string;
        apiKey?: string;
      }>(req);
      const saved = saveUserSettings(body);
      sendJson(res, 200, sanitizeEffectiveEngineForUi(resolveLlmConfig(), saved));
      return;
    }

    if (method === 'GET' && pathname === '/api/ollama/models') {
      const queryIndex = url.indexOf('?');
      let baseUrl = loadUserSettings().baseUrl;
      if (queryIndex !== -1) {
        const params = new URLSearchParams(url.slice(queryIndex + 1));
        const requested = params.get('baseUrl');
        if (requested !== null) {
          const check = validateLocalOllamaUrl(requested);
          if (!check.valid) {
            sendJson(res, 400, { error: check.error ?? 'Invalid Ollama base URL' });
            return;
          }
          baseUrl = check.normalized!;
        }
      }
      const result = await probeOllamaModels(baseUrl);
      sendJson(res, 200, result);
      return;
    }

    if (method === 'POST' && pathname === '/api/analyze') {
      const body = await readJsonBody<{
        text: string;
        profile?: Profile;
        mode?: Mode;
        diff?: string;
        groundTruth?: string;
        scope?: EngagementScope;
        policy?: FirmPolicy;
        dismissedStageA?: string[];
      }>(req);
      const config = loadConfig();
      const profile = body.profile ?? 'finding';
      const resolved = resolveDiffAndGroundTruth(profile, body.diff, body.groundTruth);
      const analysis = await analyzeDraft(body.text ?? '', {
        profile,
        mode: body.mode ?? 'default',
        diff: resolved.diff,
        groundTruth: resolved.groundTruth,
        scope: body.scope,
        policy: body.policy ?? config.policy,
        config,
        dismissedStageA: body.dismissedStageA ?? [],
      });
      const engineInfo = sanitizeEffectiveEngineForUi(resolveLlmConfig(), loadUserSettings());
      sendJson(res, 200, { ...analysis, engineInfo });
      return;
    }

    if (method === 'POST' && pathname === '/api/redact-secrets') {
      const body = await readJsonBody<{
        text: string;
        profile?: Profile;
        scope?: EngagementScope;
        onlyId?: string;
      }>(req);
      const text = body.text ?? '';
      const findings = scanScopeAndSecrets(text, {
        profile: body.profile ?? 'finding',
        scope: body.scope,
      });
      sendJson(res, 200, redactSecretsInText(text, findings, body.onlyId));
      return;
    }

    if (method === 'POST' && pathname === '/api/apply-stage-a') {
      const body = await readJsonBody<{
        text: string;
        profile?: Profile;
        dismissedStageA?: string[];
        onlyMatch?: {
          kind: 'tell' | 'bloat' | 'clarity';
          match: string;
          sentence?: string;
          suggestion?: string;
          offset?: number;
        };
      }>(req);
      const text = body.text ?? '';
      if (body.onlyMatch) {
        sendJson(res, 200, applySingleStageAFix(text, body.onlyMatch));
        return;
      }
      const config = loadConfig();
      const dismissed = new Set(body.dismissedStageA ?? []);
      const tells = runTellScan(text, {
        profile: body.profile ?? 'finding',
        config,
      }).filter((t) => !dismissed.has(stageAKeyForTell(t)));
      const bloat = runBloatScan(text, undefined, config).filter(
        (b) => !dismissed.has(stageAKeyForBloat(b)),
      );
      const result = applyQuickToneFixes(text, tells, bloat);
      sendJson(res, 200, result);
      return;
    }

    if (method === 'POST' && pathname === '/api/gate') {
      const body = await readJsonBody<{
        text: string;
        analysis: AnalysisResult;
        resolutions: ClaimResolution[];
        initialTellsCount?: number;
        initialBloatCount?: number;
        dismissedStageA?: string[];
        manualText?: string;
        diff?: string;
        groundTruth?: string;
        scope?: EngagementScope;
        policy?: FirmPolicy;
      }>(req);
      const { patchedText, replacements, replacementRanges } = applyResolutionsWithMap(
        body.text ?? '',
        body.analysis?.claims ?? [],
        body.resolutions ?? [],
      );
      const config = loadConfig();
      const profile = body.analysis?.profile ?? 'finding';
      const resolved = resolveDiffAndGroundTruth(profile, body.diff, body.groundTruth);
      const report = evaluateShipGate(
        patchedText,
        body.analysis,
        body.resolutions ?? [],
        body.initialTellsCount,
        body.initialBloatCount,
        config,
        body.dismissedStageA ?? [],
        {
          diff: resolved.diff,
          groundTruth: resolved.groundTruth,
          scope: body.scope,
          policy: body.policy ?? config.policy,
          manualText: body.manualText,
        },
      );
      sendJson(res, 200, { ...report, patchedText, replacements, replacementRanges });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'Bad request';
    const statusCode =
      err instanceof Error && typeof (err as Error & { statusCode?: number }).statusCode === 'number'
        ? (err as Error & { statusCode?: number }).statusCode!
        : 400;
    const isClientSafe =
      rawMsg === 'Invalid JSON' ||
      rawMsg === 'Request body too large' ||
      rawMsg.includes('Ollama base URL') ||
      rawMsg.includes('Cloud LLM providers are disabled');
    sendJson(res, statusCode, { error: isClientSafe ? rawMsg : 'Bad request' });
  }
}

export function createUiServer(): Server {
  return createServer((req, res) => {
    void handleUiRequest(req, res);
  });
}

export function startUiServer(port: number = 4321): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = createUiServer();
    server.on('error', reject);
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({ server, port: actualPort });
    });
  });
}
