import type { AnswerableConfig } from './config.ts';
import type { ResolutionType } from './types.ts';
import { runTellScan } from './vale-runner.ts';
import {
  checkGroundedSpecifics,
  validateAnswerWithScanner,
  type ValidationResult,
} from './validator-core.ts';

export { checkGroundedSpecifics, type ValidationResult };

export function validateAnswer(
  answer: string,
  resolution: ResolutionType,
  config?: AnswerableConfig,
): ValidationResult {
  return validateAnswerWithScanner(answer, resolution, (sample) =>
    runTellScan(sample, { config }),
  );
}
