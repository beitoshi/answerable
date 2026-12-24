import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { LlmConfig, LlmProvider } from './types.ts';

export type CloudProvider = 'openai' | 'anthropic' | 'gemini';

export interface UserSettings {
  provider: LlmProvider;
  model: string;
  baseUrl: string;
  apiKey: string;
  apiKeys?: Partial<Record<CloudProvider, string>>;
}

export interface SanitizedUserSettings {
  provider: LlmProvider;
  model: string;
  baseUrl: string;
  hasApiKey: boolean;
  isLocal: boolean;
  privacyLabel: string;
  cloudDisabled?: boolean;
}

const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';

export function isCloudProvider(provider: LlmProvider): provider is CloudProvider {
  return provider === 'openai' || provider === 'anthropic' || provider === 'gemini';
}

export function isCloudLlmDisabled(): boolean {
  const val = (process.env.ANSWERABLE_DISABLE_CLOUD_LLM || '').trim().toLowerCase();
  return val === '1' || val === 'true';
}

function getAllowedLlmHosts(): Set<string> {
  const hosts = new Set<string>(['127.0.0.1', 'localhost', '::1', '[::1]']);
  const extra = process.env.ANSWERABLE_ALLOWED_LLM_HOSTS || '';
  for (const raw of extra.split(',')) {
    const cleaned = raw.trim().toLowerCase();
    if (cleaned) hosts.add(cleaned);
  }
  return hosts;
}

export function validateLocalOllamaUrl(rawUrl: string): {
  valid: boolean;
  normalized?: string;
  error?: string;
} {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Ollama base URL cannot be empty.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Invalid Ollama base URL.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: 'Ollama base URL must use http:// or https://.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Ollama base URL must not contain credentials.' };
  }
  const host = parsed.hostname.toLowerCase();
  const allowedHosts = getAllowedLlmHosts();
  if (!allowedHosts.has(host)) {
    return {
      valid: false,
      error:
        'Ollama base URL must target a loopback host (127.0.0.1, localhost, or [::1]) or an allowlisted host in ANSWERABLE_ALLOWED_LLM_HOSTS.',
    };
  }
  const normalized = trimmed.replace(/\/+$/, '');
  return { valid: true, normalized };
}

export function getUserSettingsPath(customPath?: string): string {
  if (customPath) return customPath;
  if (process.env.ANSWERABLE_USER_CONFIG) return process.env.ANSWERABLE_USER_CONFIG;
  const xdg = process.env.XDG_CONFIG_HOME;
  const baseDir = xdg ? xdg : join(homedir(), '.config');
  return join(baseDir, 'answerable', 'config.json');
}

function sanitizeApiKeysMap(raw: unknown): Partial<Record<CloudProvider, string>> {
  const out: Partial<Record<CloudProvider, string>> = {};
  if (!raw || typeof raw !== 'object') return out;
  const record = raw as Record<string, unknown>;
  for (const provider of ['openai', 'anthropic', 'gemini'] as const) {
    if (typeof record[provider] === 'string' && record[provider].trim()) {
      out[provider] = record[provider].trim();
    }
  }
  return out;
}

export function loadUserSettings(customPath?: string): UserSettings {
  const path = getUserSettingsPath(customPath);
  const defaults: UserSettings = {
    provider: 'none',
    model: '',
    baseUrl: DEFAULT_OLLAMA_URL,
    apiKey: '',
    apiKeys: {},
  };
  if (!existsSync(path)) return defaults;
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<UserSettings>;
    const provider = parsed.provider;
    const validProvider: LlmProvider =
      provider === 'ollama' ||
      provider === 'openai' ||
      provider === 'anthropic' ||
      provider === 'gemini' ||
      provider === 'none'
        ? provider
        : 'none';
    const apiKeys = sanitizeApiKeysMap(parsed.apiKeys);
    // Migrate legacy flat apiKey only onto the matching cloud provider.
    if (
      isCloudProvider(validProvider) &&
      !apiKeys[validProvider] &&
      typeof parsed.apiKey === 'string' &&
      parsed.apiKey.trim()
    ) {
      apiKeys[validProvider] = parsed.apiKey.trim();
    }
    return {
      provider: validProvider,
      model: typeof parsed.model === 'string' ? parsed.model : '',
      baseUrl:
        typeof parsed.baseUrl === 'string' && parsed.baseUrl.trim()
          ? parsed.baseUrl.trim()
          : DEFAULT_OLLAMA_URL,
      apiKey: isCloudProvider(validProvider) ? (apiKeys[validProvider] ?? '') : '',
      apiKeys,
    };
  } catch {
    return defaults;
  }
}

export function saveUserSettings(
  patch: Partial<UserSettings>,
  customPath?: string,
): UserSettings {
  const path = getUserSettingsPath(customPath);
  const current = loadUserSettings(customPath);

  const nextProvider: LlmProvider =
    patch.provider === 'ollama' ||
    patch.provider === 'openai' ||
    patch.provider === 'anthropic' ||
    patch.provider === 'gemini' ||
    patch.provider === 'none'
      ? patch.provider
      : current.provider;

  if (isCloudLlmDisabled() && isCloudProvider(nextProvider)) {
    throw new Error('Cloud LLM providers are disabled by ANSWERABLE_DISABLE_CLOUD_LLM policy.');
  }

  const rawBaseUrl =
    typeof patch.baseUrl === 'string' && patch.baseUrl.trim()
      ? patch.baseUrl.trim()
      : current.baseUrl || DEFAULT_OLLAMA_URL;
  const urlCheck = validateLocalOllamaUrl(rawBaseUrl);
  if (!urlCheck.valid) {
    throw new Error(urlCheck.error ?? 'Invalid Ollama base URL.');
  }

  const nextApiKeys: Partial<Record<CloudProvider, string>> = {
    ...(current.apiKeys ?? {}),
    ...(patch.apiKeys ? sanitizeApiKeysMap(patch.apiKeys) : {}),
  };

  if (isCloudProvider(nextProvider) && patch.apiKey !== undefined) {
    const trimmedKey = patch.apiKey.trim();
    if (trimmedKey) {
      nextApiKeys[nextProvider] = trimmedKey;
    } else {
      delete nextApiKeys[nextProvider];
    }
  } else if (patch.apiKey === '' && isCloudProvider(current.provider)) {
    delete nextApiKeys[current.provider];
  }

  const persisted = {
    provider: nextProvider,
    model: typeof patch.model === 'string' ? patch.model.trim() : current.model,
    baseUrl: urlCheck.normalized!,
    apiKeys: nextApiKeys,
  };

  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(persisted, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
  });
  try {
    chmodSync(dir, 0o700);
    chmodSync(path, 0o600);
  } catch {
    // Best-effort permission hardening on platforms without POSIX chmod
  }

  return {
    ...persisted,
    apiKey: isCloudProvider(nextProvider) ? (nextApiKeys[nextProvider] ?? '') : '',
  };
}

export function sanitizeSettingsForUi(settings: UserSettings): SanitizedUserSettings {
  const cloudDisabled = isCloudLlmDisabled();
  if (settings.provider === 'ollama') {
    const label = settings.model ? `Local Ollama (${settings.model})` : 'Local Ollama';
    return {
      provider: settings.provider,
      model: settings.model,
      baseUrl: settings.baseUrl,
      hasApiKey: false,
      isLocal: true,
      privacyLabel: label,
      cloudDisabled,
    };
  }

  if (isCloudProvider(settings.provider)) {
    const nameMap = {
      openai: 'OpenAI',
      anthropic: 'Anthropic',
      gemini: 'Gemini',
    };
    const activeKey = settings.apiKeys?.[settings.provider] ?? settings.apiKey ?? '';
    return {
      provider: settings.provider,
      model: settings.model,
      baseUrl: settings.baseUrl,
      hasApiKey: activeKey.length > 0,
      isLocal: false,
      privacyLabel: `Cloud: ${nameMap[settings.provider]}`,
      cloudDisabled,
    };
  }

  return {
    provider: 'none',
    model: '',
    baseUrl: settings.baseUrl,
    hasApiKey: false,
    isLocal: true,
    privacyLabel: '100% Local (Offline)',
    cloudDisabled,
  };
}

export function sanitizeEffectiveEngineForUi(
  config: LlmConfig,
  saved: UserSettings,
): SanitizedUserSettings {
  const apiKeys = saved.apiKeys ?? {};
  return sanitizeSettingsForUi({
    provider: config.provider,
    model: config.model ?? '',
    baseUrl: config.baseUrl ?? saved.baseUrl,
    apiKey: config.apiKey ?? '',
    apiKeys: isCloudProvider(config.provider) && config.apiKey
      ? { ...apiKeys, [config.provider]: config.apiKey }
      : apiKeys,
  });
}

export async function probeOllamaModels(
  baseUrl: string = DEFAULT_OLLAMA_URL,
): Promise<{ reachable: boolean; models: string[]; error?: string }> {
  const check = validateLocalOllamaUrl(baseUrl);
  if (!check.valid) {
    return { reachable: false, models: [], error: check.error };
  }
  const cleanUrl = check.normalized!;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2000);
  try {
    const res = await fetch(`${cleanUrl}/api/tags`, {
      signal: controller.signal,
      redirect: 'error',
    });
    if (!res.ok) {
      return { reachable: false, models: [], error: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as { models?: Array<{ name?: string }> };
    const models = (data.models ?? [])
      .map((m) => m.name)
      .filter((n): n is string => typeof n === 'string' && n.length > 0);
    return { reachable: true, models };
  } catch (err) {
    return {
      reachable: false,
      models: [],
      error: err instanceof Error ? err.message : 'Ollama not reachable',
    };
  } finally {
    clearTimeout(timer);
  }
}
