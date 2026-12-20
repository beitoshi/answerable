import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = join(THIS_DIR, '..', 'web', 'index.html');

export function renderWorkbenchHtml(): string {
  return readFileSync(INDEX_HTML_PATH, 'utf8');
}
