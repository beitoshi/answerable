import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBloatScan } from './bloat-scanner.ts';
import { analyzeDraft, evaluateShipGate } from './engine.ts';
import { applyResolutionsWithMap } from './patcher.ts';
import type { AnalysisResult, ClaimResolution, Mode, Profile } from './types.ts';
import { renderWorkbenchHtml } from './ui-html.ts';
import { applyQuickToneFixes, runTellScan } from './vale-runner.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ICON_PATH = join(THIS_DIR, '..', 'assets', 'icon.jpg');
const ICON_SVG_PATH = join(THIS_DIR, '..', 'assets', 'icon.svg');
const MAX_BODY_BYTES = 1_048_576;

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
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

export async function handleUiRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/';
  const pathname = url.split('?')[0];
  const method = req.method ?? 'GET';

  try {
    if (method === 'GET' && pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(renderWorkbenchHtml());
      return;
    }

    if (method === 'GET' && pathname === '/assets/icon.svg') {
      if (!existsSync(ICON_SVG_PATH)) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, {
        'content-type': 'image/svg+xml; charset=utf-8',
        'cache-control': 'no-cache',
      });
      res.end(readFileSync(ICON_SVG_PATH));
      return;
    }

    if (method === 'GET' && pathname === '/assets/icon.jpg') {
      if (!existsSync(ICON_PATH)) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'image/jpeg' });
      res.end(readFileSync(ICON_PATH));
      return;
    }

    if (method === 'POST' && pathname === '/api/analyze') {
      const body = await readJsonBody<{ text: string; profile?: Profile; mode?: Mode }>(req);
      const analysis = await analyzeDraft(body.text ?? '', {
        profile: body.profile ?? 'finding',
        mode: body.mode ?? 'default',
      });
      sendJson(res, 200, analysis);
      return;
    }

    if (method === 'POST' && pathname === '/api/apply-stage-a') {
      const body = await readJsonBody<{ text: string }>(req);
      const text = body.text ?? '';
      const tells = runTellScan(text);
      const bloat = runBloatScan(text);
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
      }>(req);
      const { patchedText, replacements, replacementRanges } = applyResolutionsWithMap(
        body.text ?? '',
        body.analysis?.claims ?? [],
        body.resolutions ?? [],
      );
      const report = evaluateShipGate(
        patchedText,
        body.analysis,
        body.resolutions ?? [],
        body.initialTellsCount,
        body.initialBloatCount,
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
