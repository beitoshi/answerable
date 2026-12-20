import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Mode, Profile } from './types.ts';

export interface AnswerableConfig {
  disabledRules?: string[];
  acceptVocab?: string[];
  extraRulesDir?: string;
  profile?: Profile;
  mode?: Mode;
}

const DEFAULT_CONFIG_REL = join('.answerable', 'config.json');

export function loadConfig(cwd: string = process.cwd()): AnswerableConfig {
  const path = join(cwd, DEFAULT_CONFIG_REL);
  if (!existsSync(path)) return {};
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as AnswerableConfig;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}
