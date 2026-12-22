import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { LlmConfig, LlmProvider } from './types.ts';

export interface UserSettings {
  provider: LlmProvider;
  model: string;
  baseUrl: string;
  apiKey: string;
}

export interface SanitizedUserSettings {
  provider: LlmProvider;
  model: string;
  baseUrl: string;
  hasApiKey: boolean;
  isLocal: boolean;
  privacyLabel: string;
}

const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';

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
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1' && host !== '[::1]') {
    return {
      valid: false,
      error: 'Ollama base URL must target a loopback host (127.0.0.1, localhost, or [::1]).',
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

export function loadUserSettings(customPath?: string): UserSettings {
  const path = getUserSettingsPath(customPath);
  const defaults: UserSettings = {
    provider: 'none',
    model: '',
    baseUrl: DEFAULT_OLLAMA_URL,
    apiKey: '',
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
    return {
      provider: validProvider,
      model: typeof parsed.model === 'string' ? parsed.model : '',
      baseUrl:
        typeof parsed.baseUrl === 'string' && parsed.baseUrl.trim()
          ? parsed.baseUrl.trim()
          : DEFAULT_OLLAMA_URL,
      apiKey: typeof parsed.apiKey === 'string' ? parsed.apiKey : '',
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

  const rawBaseUrl =
    typeof patch.baseUrl === 'string' && patch.baseUrl.trim()
      ? patch.baseUrl.trim()
      : current.baseUrl || DEFAULT_OLLAMA_URL;
  const urlCheck = validateLocalOllamaUrl(rawBaseUrl);
  if (!urlCheck.valid) {
    throw new Error(urlCheck.error ?? 'Invalid Ollama base URL.');
  }

  const next: UserSettings = {
    provider: nextProvider,
    model: typeof patch.model === 'string' ? patch.model.trim() : current.model,
    baseUrl: urlCheck.normalized!,
    // Preserve existing apiKey if omitted (undefined); clear only if explicitly set to ''
    apiKey: patch.apiKey !== undefined ? patch.apiKey.trim() : current.apiKey,
  };

  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(next, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
  });
  try {
    chmodSync(dir, 0o700);
    chmodSync(path, 0o600);
  } catch {
    // Best-effort permission hardening on platforms without POSIX chmod
  }

  return next;
}

export function sanitizeSettingsForUi(settings: UserSettings): SanitizedUserSettings {
  if (settings.provider === 'ollama') {
    const label = settings.model ? `Local Ollama (${settings.model})` : 'Local Ollama';
    return {
      provider: settings.provider,
      model: settings.model,
      baseUrl: settings.baseUrl,
      hasApiKey: false,
      isLocal: true,
      privacyLabel: label,
    };
  }

  if (
    settings.provider === 'openai' ||
    settings.provider === 'anthropic' ||
    settings.provider === 'gemini'
  ) {
    const nameMap = {
      openai: 'OpenAI',
      anthropic: 'Anthropic',
      gemini: 'Gemini',
    };
    return {
      provider: settings.provider,
      model: settings.model,
      baseUrl: settings.baseUrl,
      hasApiKey: settings.apiKey.length > 0,
      isLocal: false,
      privacyLabel: `Cloud: ${nameMap[settings.provider]}`,
    };
  }

  return {
    provider: 'none',
    model: '',
    baseUrl: settings.baseUrl,
    hasApiKey: false,
    isLocal: true,
    privacyLabel: '100% Local (Offline)',
  };
}

export function sanitizeEffectiveEngineForUi(
  config: LlmConfig,
  saved: UserSettings,
): SanitizedUserSettings {
  return sanitizeSettingsForUi({
    provider: config.provider,
    model: config.model ?? '',
    baseUrl: config.baseUrl ?? saved.baseUrl,
    apiKey: config.apiKey ?? '',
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
