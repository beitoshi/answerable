import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBloatScan } from './bloat-scanner.ts';
import { loadConfig } from './config.ts';
import {
  analyzeDraft,
  evaluateShipGate,
  stageAKeyForBloat,
  stageAKeyForTell,
} from './engine.ts';
import { applyResolutionsWithMap } from './patcher.ts';
import type { AnalysisResult, ClaimResolution, LlmProvider, Mode, Profile } from './types.ts';
import { renderWorkbenchHtml } from './ui-html.ts';
import {
  loadUserSettings,
  probeOllamaModels,
  sanitizeSettingsForUi,
  saveUserSettings,
} from './user-settings.ts';
import { applyQuickToneFixes, runTellScan } from './vale-runner.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const ICON_PATH = join(ROOT_DIR, 'assets', 'icon.jpg');
const ICON_SVG_PATH = join(ROOT_DIR, 'assets', 'icon.svg');
const WEB_DIR = join(ROOT_DIR, 'web');
const MAX_BODY_BYTES = 1_048_576;

const ALLOWED_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const ALLOWED_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;

const SECURITY_HEADERS: Record<string, string> = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy':
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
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
  if (method === 'POST') {
    const origin = req.headers?.origin;
    if (typeof origin === 'string' && origin.length > 0 && !ALLOWED_ORIGIN_RE.test(origin)) {
      return { ok: false, reason: 'Forbidden cross-origin request' };
    }
  }
  return { ok: true };
}

function readJsonBody<T>(req: IncomingMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as T);
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function applySingleStageAFix(
  text: string,
  target: { kind: 'tell' | 'bloat'; match: string; sentence?: string; suggestion?: string },
): { text: string; removedCount: number } {
  let updated = text;
  if (target.kind === 'bloat' && target.sentence && updated.includes(target.sentence)) {
    updated = updated.replace(target.sentence, '');
    return {
      text: updated.replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim(),
      removedCount: 1,
    };
  }
  if (target.kind === 'tell' && target.match) {
    if (target.suggestion) {
      const idx = updated.indexOf(target.match);
      if (idx !== -1) {
        updated = updated.slice(0, idx) + target.suggestion + updated.slice(idx + target.match.length);
        return { text: updated, removedCount: 1 };
      }
    }
    if (updated.includes(target.match)) {
      updated = updated.replace(target.match, '');
      return {
        text: updated.replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim(),
        removedCount: 1,
      };
    }
  }
  return { text: updated, removedCount: 0 };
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
      sendJson(res, 200, sanitizeSettingsForUi(loadUserSettings()));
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
      sendJson(res, 200, sanitizeSettingsForUi(saved));
      return;
    }

    if (method === 'GET' && pathname === '/api/ollama/models') {
      const queryIndex = url.indexOf('?');
      let baseUrl = loadUserSettings().baseUrl;
      if (queryIndex !== -1) {
        const params = new URLSearchParams(url.slice(queryIndex + 1));
        const requested = params.get('baseUrl');
        if (requested && /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?/i.test(requested)) {
          baseUrl = requested;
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
        dismissedStageA?: string[];
      }>(req);
      const config = loadConfig();
      const analysis = await analyzeDraft(body.text ?? '', {
        profile: body.profile ?? 'finding',
        mode: body.mode ?? 'default',
        config,
        dismissedStageA: body.dismissedStageA ?? [],
      });
      const engineInfo = sanitizeSettingsForUi(loadUserSettings());
      sendJson(res, 200, { ...analysis, engineInfo });
      return;
    }

    if (method === 'POST' && pathname === '/api/apply-stage-a') {
      const body = await readJsonBody<{
        text: string;
        profile?: Profile;
        dismissedStageA?: string[];
        onlyMatch?: {
          kind: 'tell' | 'bloat';
          match: string;
          sentence?: string;
          suggestion?: string;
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
      const bloat = runBloatScan(text).filter(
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
      }>(req);
      const { patchedText, replacements, replacementRanges } = applyResolutionsWithMap(
        body.text ?? '',
        body.analysis?.claims ?? [],
        body.resolutions ?? [],
      );
      const config = loadConfig();
      const report = evaluateShipGate(
        patchedText,
        body.analysis,
        body.resolutions ?? [],
        body.initialTellsCount,
        body.initialBloatCount,
        config,
        body.dismissedStageA ?? [],
      );
      sendJson(res, 200, { ...report, patchedText, replacements, replacementRanges });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, 400, { error: err instanceof Error ? err.message : 'Bad request' });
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
