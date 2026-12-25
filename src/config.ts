import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import type { FirmPolicy, Mode, Profile } from './types.ts';

export interface AnswerableConfig {
  disabledRules?: string[];
  acceptVocab?: string[];
  extraRulesDir?: string;
  extraRulesDirs?: string[];
  profile?: Profile;
  mode?: Mode;
  policy?: FirmPolicy;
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

export function loadPolicyFile(policyPath: string): {
  policy: FirmPolicy;
  config: AnswerableConfig;
} {
  const absPath = resolve(policyPath);
  const baseDir = dirname(absPath);
  const raw = JSON.parse(readFileSync(absPath, 'utf8')) as unknown;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid policy file "${policyPath}": expected a JSON object.`);
  }
  const policy = raw as FirmPolicy;

  const resolvedRulesDirs = Array.isArray(policy.extraRulesDirs)
    ? policy.extraRulesDirs
        .filter((d): d is string => typeof d === 'string' && d.trim().length > 0)
        .map((d) => (isAbsolute(d) ? d : resolve(baseDir, d)))
    : undefined;

  const normalizedPolicy: FirmPolicy = {
    ...policy,
    ...(resolvedRulesDirs && resolvedRulesDirs.length > 0
      ? { extraRulesDirs: resolvedRulesDirs }
      : {}),
  };

  const config: AnswerableConfig = {
    ...(Array.isArray(policy.disabledRules) ? { disabledRules: policy.disabledRules } : {}),
    ...(Array.isArray(policy.acceptVocab) ? { acceptVocab: policy.acceptVocab } : {}),
    ...(resolvedRulesDirs && resolvedRulesDirs.length > 0
      ? { extraRulesDirs: resolvedRulesDirs }
      : {}),
    ...(policy.profile ? { profile: policy.profile } : {}),
    ...(policy.mode ? { mode: policy.mode } : {}),
    policy: normalizedPolicy,
  };

  return { policy: normalizedPolicy, config };
}

export function mergeConfigs(
  base: AnswerableConfig,
  override?: AnswerableConfig,
): AnswerableConfig {
  if (!override) return base;
  const disabledRules = [
    ...new Set([...(base.disabledRules ?? []), ...(override.disabledRules ?? [])]),
  ];
  const acceptVocab = [
    ...new Set([...(base.acceptVocab ?? []), ...(override.acceptVocab ?? [])]),
  ];
  const extraRulesDirs = [
    ...new Set([
      ...(base.extraRulesDirs ?? []),
      ...(base.extraRulesDir ? [base.extraRulesDir] : []),
      ...(override.extraRulesDirs ?? []),
      ...(override.extraRulesDir ? [override.extraRulesDir] : []),
    ]),
  ];

  return {
    ...base,
    ...override,
    ...(disabledRules.length > 0 ? { disabledRules } : {}),
    ...(acceptVocab.length > 0 ? { acceptVocab } : {}),
    ...(extraRulesDirs.length > 0 ? { extraRulesDirs } : {}),
    ...(override.policy || base.policy ? { policy: override.policy ?? base.policy } : {}),
  };
}
