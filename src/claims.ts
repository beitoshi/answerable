import { capForMode, extractDeterministicClaims } from './claims-core.ts';
import { completeJson, resolveLlmConfig } from './llm.ts';
import { hashText } from './parser.ts';
import type { Claim, LlmConfig, Mode, Profile } from './types.ts';

export async function extractAndTriageClaims(
  text: string,
  options: {
    profile: Profile;
    mode: Mode;
    diff?: string;
    llmConfig?: LlmConfig;
  },
): Promise<Claim[]> {
  const cap = capForMode(options.mode);
  const config = options.llmConfig ?? resolveLlmConfig();

  if (config.provider !== 'none') {
    const systemPrompt =
      'Extract high-stakes factual claims, unattributed numbers, broad scope claims, and unverified impact/remediation claims from the draft. Return JSON: {"claims": [{"text": string, "category": "metric"|"scope"|"causal"|"remediation"|"assertion", "priority": 1|2|3|4, "question": string, "suggestions": string[]}]}';
    const userPrompt = `Profile: ${options.profile}\n${options.diff ? `Git diff:\n${options.diff.slice(0, 4000)}\n` : ''}Draft:\n${text}`;
    const llmResult = await completeJson<{
      claims?: Array<{
        text: string;
        category: Claim['category'];
        priority: number;
        question: string;
        suggestions?: string[];
      }>;
    }>(systemPrompt, userPrompt, config);

    if (llmResult?.claims && Array.isArray(llmResult.claims) && llmResult.claims.length > 0) {
      return llmResult.claims
        .slice(0, cap)
        .map((c) => ({
          id: hashText(c.text).slice(0, 16),
          text: c.text,
          category: c.category ?? 'assertion',
          priority: c.priority ?? 3,
          question: c.question,
          suggestions: c.suggestions?.slice(0, 3) ?? ['Narrow claim', 'Cut claim', 'Keep with reason'],
          line: 1,
        }));
    }
  }

  return extractDeterministicClaims(text, options.profile, options.diff).slice(0, cap);
}
