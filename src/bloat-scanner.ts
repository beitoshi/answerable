import type { AnswerableConfig } from './config.ts';
import type { BloatMatch } from './types.ts';
import { scanBloatWithRules } from './vale-core.ts';
import { DEFAULT_BLOAT_DIR, loadRulesFromDir } from './vale-runner.ts';

export function runBloatScan(
  text: string,
  rulesDir: string = DEFAULT_BLOAT_DIR,
  config?: AnswerableConfig,
): BloatMatch[] {
  const rules = loadRulesFromDir(rulesDir);
  return scanBloatWithRules(text, rules, {
    disabledRules: config?.disabledRules,
    acceptVocab: config?.acceptVocab,
  });
}
