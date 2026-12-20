import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AnswerableConfig } from './config.ts';
import type { Profile, TellMatch } from './types.ts';
import {
  applyQuickToneFixes,
  parseValeYaml,
  scanTellsWithRules,
  type ValeRule,
  type ValeRuleKind,
} from './vale-core.ts';

export { applyQuickToneFixes, parseValeYaml, type ValeRule, type ValeRuleKind };

export interface TellScanOptions {
  rulesDir?: string;
  profile?: Profile;
  config?: AnswerableConfig;
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_AI_TELLS_DIR = join(THIS_DIR, '..', 'rules', 'ai-tells');
export const DEFAULT_AI_TELLS_COMMITS_DIR = join(THIS_DIR, '..', 'rules', 'ai-tells-commits');
export const DEFAULT_BLOAT_DIR = join(THIS_DIR, '..', 'rules', 'bloat');

export function loadRulesFromDir(dirPath: string): ValeRule[] {
  if (!existsSync(dirPath)) return [];
  const entries = readdirSync(dirPath, { withFileTypes: true });
  const rules: ValeRule[] = [];
  for (const entry of entries) {
    if (!entry.isFile() || (!entry.name.endsWith('.yml') && !entry.name.endsWith('.yaml'))) continue;
    const ruleName = entry.name.replace(/\.(yml|yaml)$/, '');
    const content = readFileSync(join(dirPath, entry.name), 'utf8');
    rules.push(parseValeYaml(content, ruleName));
  }
  return rules;
}

export function runTellScan(
  text: string,
  rulesDirOrOptions?: string | TellScanOptions,
): TellMatch[] {
  const opts: TellScanOptions =
    typeof rulesDirOrOptions === 'string'
      ? { rulesDir: rulesDirOrOptions }
      : (rulesDirOrOptions ?? {});

  const config = opts.config ?? {};
  const dirsToLoad: string[] = [opts.rulesDir ?? DEFAULT_AI_TELLS_DIR];
  if (!opts.rulesDir && (opts.profile === 'commit' || opts.profile === 'pr')) {
    dirsToLoad.push(DEFAULT_AI_TELLS_COMMITS_DIR);
  }
  if (config.extraRulesDir) {
    dirsToLoad.push(config.extraRulesDir);
  }

  const rules: ValeRule[] = [];
  for (const dir of dirsToLoad) {
    rules.push(...loadRulesFromDir(dir));
  }

  return scanTellsWithRules(text, rules, {
    disabledRules: config.disabledRules,
    acceptVocab: config.acceptVocab,
  });
}
