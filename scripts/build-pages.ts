import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  DEFAULT_AI_TELLS_COMMITS_DIR,
  DEFAULT_AI_TELLS_DIR,
  DEFAULT_BLOAT_DIR,
  loadRulesFromDir,
} from '../src/vale-runner.ts';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const DEFAULT_OUT_DIR = join(ROOT_DIR, 'dist-pages');

export const CORE_ENGINE_MODULES = [
  'hash.ts',
  'parser.ts',
  'vale-core.ts',
  'clarity-core.ts',
  'evidence-core.ts',
  'claims-core.ts',
  'validator-core.ts',
  'scope-core.ts',
  'policy-core.ts',
  'patcher.ts',
  'engine-core.ts',
] as const;

const WEB_ASSETS = [
  'styles.css',
  'app.js',
  'diff.js',
  'word-export.js',
  'static-api.js',
] as const;

export function buildPages(outDir: string = DEFAULT_OUT_DIR): {
  outDir: string;
  modules: string[];
  rulesCount: number;
} {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(join(outDir, 'web', 'engine'), { recursive: true });
  mkdirSync(join(outDir, 'assets'), { recursive: true });

  // Prevent GitHub Pages Jekyll processing so dotfiles/directories serve as-is.
  writeFileSync(join(outDir, '.nojekyll'), '', 'utf8');

  // Compile pure core TypeScript modules to browser-ready ES modules.
  const compiledModules: string[] = [];
  for (const filename of CORE_ENGINE_MODULES) {
    const srcPath = join(ROOT_DIR, 'src', filename);
    const tsSource = readFileSync(srcPath, 'utf8');
    const stripped = stripTypeScriptTypes(tsSource, { mode: 'strip' });
    const rewritten = stripped.replace(/(from\s+['"]\.\/[^'"]+)\.ts(['"])/g, '$1.js$2');

    if (/(?:from|import)\s+['"]node:/.test(rewritten)) {
      throw new Error(`Browser engine module ${filename} contains a node: import.`);
    }
    if (/(?:from|import)\s+['"][^'"]+\.ts['"]/.test(rewritten)) {
      throw new Error(`Browser engine module ${filename} still contains a .ts import specifier.`);
    }

    const outName = filename.replace(/\.ts$/, '.js');
    writeFileSync(join(outDir, 'web', 'engine', outName), rewritten, 'utf8');
    compiledModules.push(outName);
  }

  // Bundle declarative YAML rules into JSON for offline browser loading.
  const bundle = {
    aiTells: loadRulesFromDir(DEFAULT_AI_TELLS_DIR),
    aiTellsCommits: loadRulesFromDir(DEFAULT_AI_TELLS_COMMITS_DIR),
    bloat: loadRulesFromDir(DEFAULT_BLOAT_DIR),
  };
  writeFileSync(
    join(outDir, 'web', 'rules-bundle.json'),
    JSON.stringify(bundle),
    'utf8',
  );

  // Copy browser UI assets.
  for (const asset of WEB_ASSETS) {
    copyFileSync(join(ROOT_DIR, 'web', asset), join(outDir, 'web', asset));
  }

  // Copy vector brand icon.
  copyFileSync(join(ROOT_DIR, 'assets', 'icon.svg'), join(outDir, 'assets', 'icon.svg'));

  // Emit static index.html with static-mode meta flag and subpath-safe relative URLs.
  let indexHtml = readFileSync(join(ROOT_DIR, 'web', 'index.html'), 'utf8');
  if (!indexHtml.includes('name="answerable-mode"')) {
    indexHtml = indexHtml.replace(
      /(<meta name="viewport"[^>]*>)/,
      '$1\n  <meta name="answerable-mode" content="static">',
    );
  }
  indexHtml = indexHtml.replace(
    /<title>[^<]*<\/title>/,
    '<title>Answerable | Paste-to-Report Workbench</title>',
  );

  if (/(?:href|src)=["']\/(?:web|assets)\//.test(indexHtml)) {
    throw new Error('Static index.html contains a root-absolute /web/ or /assets/ path.');
  }

  writeFileSync(join(outDir, 'index.html'), indexHtml, 'utf8');

  const rulesCount = bundle.aiTells.length + bundle.aiTellsCommits.length + bundle.bloat.length;
  return { outDir, modules: compiledModules, rulesCount };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = buildPages();
  console.log(
    `Built static GitHub Pages bundle at ${result.outDir} (${result.modules.length} engine modules, ${result.rulesCount} rules).`,
  );
}
