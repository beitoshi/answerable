import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(THIS_DIR, '..');
const SRC_DIR = join(ROOT_DIR, 'src');
const DEFAULT_OUT_DIR = join(ROOT_DIR, 'dist');

export function buildNpm(outDir: string = DEFAULT_OUT_DIR): {
  outDir: string;
  modules: string[];
} {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  const tsFiles = readdirSync(SRC_DIR)
    .filter((name) => name.endsWith('.ts'))
    .sort();

  const modules: string[] = [];
  for (const filename of tsFiles) {
    const srcPath = join(SRC_DIR, filename);
    const tsSource = readFileSync(srcPath, 'utf8');
    const stripped = stripTypeScriptTypes(tsSource, { mode: 'strip' });
    const rewritten = stripped.replace(/(from\s+['"]\.\/[^'"]+)\.ts(['"])/g, '$1.js$2');

    if (/(?:from|import)\s+['"][^'"]+\.ts['"]/.test(rewritten)) {
      throw new Error(`Compiled module ${filename} still contains a .ts import specifier.`);
    }

    const outName = filename.replace(/\.ts$/, '.js');
    writeFileSync(join(outDir, outName), rewritten, 'utf8');
    modules.push(outName);
  }

  return { outDir, modules };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = buildNpm();
  console.log(`Built npm distribution at ${result.outDir} (${result.modules.length} modules).`);
}
