import { capForMode, extractDeterministicClaims } from './claims-core.ts';
import { completeJsonDetailed, resolveLlmConfig } from './llm.ts';
import { hashText } from './parser.ts';
import type { Claim, LlmConfig, Mode, Profile } from './types.ts';

export async function extractAndTriageClaimsDetailed(
  text: string,
  options: {
    profile: Profile;
    mode: Mode;
    diff?: string;
    groundTruth?: string;
    llmConfig?: LlmConfig;
  },
): Promise<{ claims: Claim[]; llmWarning?: string }> {
  const cap = capForMode(options.mode);
  const config = options.llmConfig ?? resolveLlmConfig();

  if (config.provider !== 'none') {
    const systemPrompt =
      'Extract high-stakes factual claims, unattributed numbers, broad scope claims, and unverified impact/remediation claims from the draft. Return JSON: {"claims": [{"text": string, "category": "metric"|"scope"|"causal"|"remediation"|"assertion", "priority": 1|2|3|4, "question": string, "suggestions": string[]}]}';
    const contextParts: string[] = [];
    if (options.diff?.trim()) contextParts.push(`Git diff:\n${options.diff.slice(0, 4000)}`);
    if (options.groundTruth?.trim()) contextParts.push(`Ground truth:\n${options.groundTruth.slice(0, 4000)}`);
    const userPrompt = `Profile: ${options.profile}\n${contextParts.length ? contextParts.join('\n\n') + '\n\n' : ''}Draft:\n${text}`;
    const llmResult = await completeJsonDetailed<{
      claims?: Array<{
        text: string;
        category: Claim['category'];
        priority: number;
        question: string;
        suggestions?: string[];
      }>;
    }>(systemPrompt, userPrompt, config);

    if (llmResult.data?.claims && Array.isArray(llmResult.data.claims) && llmResult.data.claims.length > 0) {
      return {
        claims: llmResult.data.claims
          .slice(0, cap)
          .map((c) => ({
            id: hashText(c.text).slice(0, 16),
            text: c.text,
            category: c.category ?? 'assertion',
            priority: c.priority ?? 3,
            question: c.question,
            suggestions: c.suggestions?.slice(0, 3) ?? ['Narrow claim', 'Cut claim', 'Keep with reason'],
            line: 1,
          })),
      };
    }

    const reason = llmResult.error || 'empty response';
    return {
      claims: extractDeterministicClaims(text, options.profile, options.diff, options.groundTruth).slice(0, cap),
      llmWarning: `LLM (${config.provider}) unavailable (${reason}); fell back to offline rules.`,
    };
  }

  return {
    claims: extractDeterministicClaims(text, options.profile, options.diff, options.groundTruth).slice(0, cap),
  };
}

export async function extractAndTriageClaims(
  text: string,
  options: {
    profile: Profile;
    mode: Mode;
    diff?: string;
    groundTruth?: string;
    llmConfig?: LlmConfig;
  },
): Promise<Claim[]> {
  const result = await extractAndTriageClaimsDetailed(text, options);
  return result.claims;
}
