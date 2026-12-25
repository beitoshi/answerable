import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT_DIR = join(fileURLToPath(new URL('.', import.meta.url)), '..');

function listAllFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listAllFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

async function invokeHandler(
  handleUiRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
  method: string,
  url: string,
): Promise<{ status: number; body: string }> {
  const chunks: Buffer[] = [];
  let status = 200;
  const req = new PassThrough() as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = { host: '127.0.0.1:4321' };

  const res = {
    writeHead(code: number) {
      status = code;
      return this;
    },
    end(chunk?: string | Buffer) {
      if (chunk !== undefined) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      return this;
    },
  } as unknown as ServerResponse;

  const done = handleUiRequest(req, res);
  (req as unknown as PassThrough).end();
  await done;
  return { status, body: Buffer.concat(chunks).toString('utf8') };
}

test('packed npm tarball runs cleanly from inside node_modules without .ts files', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'answerable-pack-'));
  try {
    const cacheDir = join(tmpDir, 'npm-cache');
    mkdirSync(cacheDir, { recursive: true });

    const packOut = execFileSync('npm', ['pack', '--pack-destination', tmpDir], {
      cwd: ROOT_DIR,
      encoding: 'utf8',
      env: {
        ...process.env,
        npm_config_cache: cacheDir,
      },
    }).trim();

    const pkg = JSON.parse(readFileSync(join(ROOT_DIR, 'package.json'), 'utf8')) as { version: string };
    const tgzName = packOut.split(/\r?\n/).pop() ?? '';
    assert.equal(tgzName, `answerable-${pkg.version}.tgz`);
    const tgzPath = join(tmpDir, tgzName);
    assert.ok(existsSync(tgzPath), `Expected packed tarball at ${tgzPath}`);

    const tgzSize = statSync(tgzPath).size;
    assert.ok(tgzSize < 200_000, `Expected lean tarball (<200 KB), got ${tgzSize} bytes`);

    const pkgDir = join(tmpDir, 'node_modules', 'answerable');
    mkdirSync(pkgDir, { recursive: true });
    execFileSync('tar', ['-xzf', tgzPath, '--strip-components=1', '-C', pkgDir]);

    // Verify whitelist contents and zero TypeScript source files shipped.
    assert.equal(existsSync(join(pkgDir, 'src')), false, 'src/ must not be shipped');
    for (const rel of [
      join('bin', 'answerable.js'),
      join('dist', 'cli.js'),
      join('dist', 'engine.js'),
      join('rules', 'ai-tells'),
      join('web', 'index.html'),
      join('assets', 'icon.svg'),
      'CHANGELOG.md',
    ]) {
      assert.ok(existsSync(join(pkgDir, rel)), `Missing packaged path: ${rel}`);
    }

    const tsFiles = listAllFiles(pkgDir).filter((file) => file.endsWith('.ts'));
    assert.deepEqual(tsFiles, [], `Expected zero .ts files in tarball, found: ${tsFiles.join(', ')}`);

    // Verify CLI --version from inside node_modules/.
    const binPath = join(pkgDir, 'bin', 'answerable.js');
    const versionOut = execFileSync(process.execPath, [binPath, '--version'], {
      cwd: tmpDir,
      encoding: 'utf8',
    }).trim();
    assert.equal(versionOut, `answerable ${pkg.version}`);

    // Verify CLI check - --profile finding --json via stdin from inside node_modules/.
    const sampleFinding =
      'During testing, /api/v2/export allowed unauthenticated reads resulting in HTTP 200 and a 40% latency drop.';
    const checkOut = execFileSync(
      process.execPath,
      [binPath, 'check', '-', '--profile', 'finding', '--json'],
      {
        cwd: tmpDir,
        input: sampleFinding,
        encoding: 'utf8',
      },
    );
    const parsed = JSON.parse(checkOut) as Record<string, unknown>;
    for (const key of ['tells', 'bloat', 'claims', 'clarity', 'groundedSpecifics']) {
      assert.ok(key in parsed, `Expected "${key}" in JSON output`);
    }

    // Verify programmatic import of dist/engine.js from inside node_modules/.
    const engineMod = (await import(pathToFileURL(join(pkgDir, 'dist', 'engine.js')).href)) as {
      analyzeDraft: (text: string, opts: { profile: string }) => Promise<Record<string, unknown>>;
    };
    const analyzed = await engineMod.analyzeDraft(sampleFinding, { profile: 'finding' });
    assert.ok('claims' in analyzed);

    // Verify local UI handler serves static assets from inside node_modules/.
    const uiMod = (await import(pathToFileURL(join(pkgDir, 'dist', 'ui-server.js')).href)) as {
      handleUiRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
    };
    for (const path of ['/', '/web/app.js', '/assets/icon.svg']) {
      const resp = await invokeHandler(uiMod.handleUiRequest, 'GET', path);
      assert.equal(resp.status, 200, `Expected HTTP 200 for ${path}, got ${resp.status}`);
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
