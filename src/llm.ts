import type { LlmConfig, LlmProvider } from './types.ts';
import { loadUserSettings } from './user-settings.ts';

export function resolveLlmConfig(override?: Partial<LlmConfig>): LlmConfig {
  const saved = loadUserSettings();
  const envProvider = (process.env.ANSWERABLE_LLM || '').toLowerCase() as LlmProvider | '';
  let provider: LlmProvider = override?.provider ?? (envProvider || saved.provider || 'none');

  if (provider === 'none') {
    if (process.env.OPENAI_API_KEY) provider = 'openai';
    else if (process.env.ANTHROPIC_API_KEY) provider = 'anthropic';
    else if (process.env.GEMINI_API_KEY) provider = 'gemini';
  }

  const envKey =
    process.env.OPENAI_API_KEY ??
    process.env.ANTHROPIC_API_KEY ??
    process.env.GEMINI_API_KEY;

  return {
    provider,
    model: override?.model ?? (process.env.ANSWERABLE_MODEL || saved.model || undefined),
    apiKey: override?.apiKey ?? (envKey || saved.apiKey || undefined),
    baseUrl:
      override?.baseUrl ??
      (process.env.OLLAMA_HOST || saved.baseUrl || 'http://127.0.0.1:11434'),
    timeoutMs: override?.timeoutMs ?? 10_000,
  };
}

function parseJsonFromText<T>(raw: string): T | null {
  const cleaned = raw.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    return null;
  }
}

export async function completeJson<T>(
  systemPrompt: string,
  userPrompt: string,
  config: LlmConfig = resolveLlmConfig(),
): Promise<T | null> {
  if (config.provider === 'none') return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? 10_000);

  try {
    if (config.provider === 'ollama') {
      const res = await fetch(`${config.baseUrl}/api/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model: config.model ?? 'llama3.2',
          stream: false,
          format: 'json',
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      if (!res.ok) return null;
      const data = (await res.json()) as { message?: { content?: string } };
      return data.message?.content ? parseJsonFromText<T>(data.message.content) : null;
    }

    if (config.provider === 'openai' && config.apiKey) {
      const res = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${config.apiKey}`,
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: config.model ?? 'gpt-4o-mini',
          response_format: { type: 'json_object' },
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      if (!res.ok) return null;
      const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const content = data.choices?.[0]?.message?.content;
      return content ? parseJsonFromText<T>(content) : null;
    }

    if (config.provider === 'anthropic' && config.apiKey) {
      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: config.model ?? 'claude-3-5-haiku-latest',
          max_tokens: 1024,
          system: systemPrompt,
          messages: [{ role: 'user', content: userPrompt }],
        }),
      });
      if (!res.ok) return null;
      const data = (await res.json()) as { content?: Array<{ text?: string }> };
      const content = data.content?.[0]?.text;
      return content ? parseJsonFromText<T>(content) : null;
    }

    if (config.provider === 'gemini' && config.apiKey) {
      const model = config.model ?? 'gemini-2.5-flash';
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(config.apiKey)}`;
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          generationConfig: { responseMimeType: 'application/json' },
          contents: [{ role: 'user', parts: [{ text: `${systemPrompt}\n\n${userPrompt}` }] }],
        }),
      });
      if (!res.ok) return null;
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const content = data.candidates?.[0]?.content?.parts?.[0]?.text;
      return content ? parseJsonFromText<T>(content) : null;
    }

    return null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
