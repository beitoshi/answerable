#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const SRC_CLI = join(THIS_DIR, '..', 'src', 'cli.ts');
const DIST_CLI = join(THIS_DIR, '..', 'dist', 'cli.js');
const inNodeModules = THIS_DIR.includes(`${sep}node_modules${sep}`);
const entry = !inNodeModules && existsSync(SRC_CLI) ? SRC_CLI : DIST_CLI;

if (!existsSync(entry)) {
  console.error('Answerable build output missing. Run "npm run build:npm" first.');
  process.exitCode = 1;
} else {
  const { main } = await import(pathToFileURL(entry).href);
  main(process.argv.slice(2)).catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
