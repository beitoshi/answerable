import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { stdin as input, stdout as output } from 'node:process';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import {
  auditPlatformExport,
  formatEngagementAuditMarkdown,
  formatEngagementAuditReport,
  formatEngagementAuditSarif,
  parsePlatformExport,
  type PlatformFormat,
} from './connectors.ts';
import { analyzeDocxBuffer, annotateDocxBuffer, formatDocxQaReport } from './docx.ts';
import { analyzeDraft, evaluateShipGate, formatGateReport } from './engine.ts';
import { applyResolutionsToDraft } from './patcher.ts';
import { loadReceipt, RULE_VERSION, saveReceipt, verifyReceiptForText } from './receipts.ts';
import type { AnalysisResult, ClaimResolution, EngagementScope, Mode, Profile, ResolutionType } from './types.ts';
import { startUiServer } from './ui-server.ts';
import { validateAnswer } from './validator.ts';
import { applyQuickToneFixes } from './vale-runner.ts';

const VALID_PROFILES = new Set<Profile>(['pr', 'adr', 'doc', 'finding', 'memo', 'email', 'commit']);
const VALID_PLATFORM_FORMATS = new Set<PlatformFormat>(['auto', 'sysreptor', 'pwndoc', 'dradis', 'plextrac']);
const THIS_DIR = dirname(fileURLToPath(import.meta.url));

function readPackageVersion(): string {
  try {
    const raw = readFileSync(join(THIS_DIR, '..', 'package.json'), 'utf8');
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.trim()
      ? parsed.version.trim()
      : '0.2.0';
  } catch {
    return '0.2.0';
  }
}

const HELP_TEXT = `Answerable | Writing coach that won't let you ship text you can't defend.

Usage:
  answerable check <file|-> [--profile pr|adr|doc|finding|memo|email|commit] [--diff <ref>] [--diff-file <path>] [--ground-truth <file>] [--scope <file.json>] [--quick|--strict] [--ci] [--json]
  answerable docx <report.docx> [--annotate <out.docx>] [--profile finding] [--ground-truth <file>] [--scope <file.json>] [--quick|--strict] [--ci] [--json]
  answerable audit <export-file> [--format auto|sysreptor|pwndoc|dradis|plextrac] [--ground-truth <file>] [--scope <file.json>] [--quick|--strict] [--ci] [--json|--sarif|--markdown]
  answerable paste [--profile finding] [--ground-truth <file>] [--scope <file.json>] [--quick|--strict]
  answerable ui [--port 4321]
  answerable --help | --version
`;

function parseArgs(argv: string[]): {
  command: string;
  target?: string;
  profile: Profile;
  mode: Mode;
  diffRef?: string;
  diffFile?: string;
  groundTruthPath?: string;
  scopePath?: string;
  annotatePath?: string;
  format: PlatformFormat;
  ci: boolean;
  json: boolean;
  sarif: boolean;
  markdown: boolean;
  port: number;
} {
  const command = argv[0] ?? '--help';
  let target: string | undefined;
  let profile: Profile = command === 'paste' || command === 'docx' || command === 'audit' ? 'finding' : 'doc';
  let mode: Mode = 'default';
  let diffRef: string | undefined;
  let diffFile: string | undefined;
  let groundTruthPath: string | undefined;
  let scopePath: string | undefined;
  let annotatePath: string | undefined;
  let format: PlatformFormat = 'auto';
  let ci = false;
  let json = false;
  let sarif = false;
  let markdown = false;
  let port = 4321;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--profile') {
      const next = argv[++i];
      if (!next || !VALID_PROFILES.has(next as Profile)) {
        throw new Error(`Invalid profile "${next ?? ''}". Expected one of: ${[...VALID_PROFILES].join(', ')}.`);
      }
      profile = next as Profile;
    } else if (arg === '--diff') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --diff.');
      diffRef = next;
    } else if (arg === '--diff-file') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --diff-file.');
      diffFile = next;
    } else if (arg === '--ground-truth') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --ground-truth.');
      groundTruthPath = next;
    } else if (arg === '--scope') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --scope.');
      scopePath = next;
    } else if (arg === '--annotate') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --annotate.');
      annotatePath = next;
    } else if (arg === '--format') {
      const next = argv[++i];
      if (!next || !VALID_PLATFORM_FORMATS.has(next as PlatformFormat)) {
        throw new Error(`Invalid --format "${next ?? ''}". Expected one of: ${[...VALID_PLATFORM_FORMATS].join(', ')}.`);
      }
      format = next as PlatformFormat;
    } else if (arg === '--sarif') {
      sarif = true;
    } else if (arg === '--markdown') {
      markdown = true;
    } else if (arg === '--port') {
      const next = argv[++i];
      port = Number(next) || 4321;
    } else if (arg === '--quick') {
      mode = 'quick';
    } else if (arg === '--strict') {
      mode = 'strict';
    } else if (arg === '--ci') {
      ci = true;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '-' && !target) {
      target = '-';
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}`);
    } else if (!target) {
      target = arg;
    }
  }

  return { command, target, profile, mode, diffRef, diffFile, groundTruthPath, scopePath, annotatePath, format, ci, json, sarif, markdown, port };
}

function loadGitDiff(diffRef?: string, diffFile?: string): string | undefined {
  if (diffFile) {
    return readFileSync(diffFile, 'utf8');
  }
  if (!diffRef) return undefined;
  if (diffRef.startsWith('-')) {
    throw new Error(`Invalid --diff revision "${diffRef}": revisions must not start with '-'.`);
  }
  try {
    return execFileSync('git', ['diff', '--no-ext-diff', diffRef, '--'], {
      encoding: 'utf8',
      maxBuffer: 20 * 1024 * 1024,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to read git diff for "${diffRef}": ${msg}`);
  }
}

function loadGroundTruthFile(filePath?: string): string | undefined {
  if (!filePath) return undefined;
  return readFileSync(filePath, 'utf8');
}

function loadScopeFile(filePath?: string): EngagementScope | undefined {
  if (!filePath) return undefined;
  const raw = JSON.parse(readFileSync(filePath, 'utf8')) as EngagementScope;
  return raw && typeof raw === 'object' ? raw : undefined;
}

function readClipboard(): string {
  if (process.platform === 'darwin') {
    return execFileSync('pbpaste', { encoding: 'utf8' });
  }
  if (process.platform === 'win32') {
    return execFileSync('powershell', ['-NoProfile', '-Command', 'Get-Clipboard -Raw'], {
      encoding: 'utf8',
    });
  }
  const attempts: Array<[string, string[]]> = [
    ['wl-paste', ['-n']],
    ['xclip', ['-selection', 'clipboard', '-o']],
    ['xsel', ['--clipboard', '--output']],
  ];
  for (const [cmd, args] of attempts) {
    try {
      return execFileSync(cmd, args, { encoding: 'utf8' });
    } catch {
      // Try next clipboard utility
    }
  }
  throw new Error('No clipboard utility found (tried wl-paste, xclip, xsel).');
}

function writeClipboard(text: string): void {
  if (process.platform === 'darwin') {
    execFileSync('pbcopy', { input: text });
    return;
  }
  if (process.platform === 'win32') {
    execFileSync('clip', [], { input: text });
    return;
  }
  const attempts: Array<[string, string[]]> = [
    ['wl-copy', []],
    ['xclip', ['-selection', 'clipboard']],
    ['xsel', ['--clipboard', '--input']],
  ];
  for (const [cmd, args] of attempts) {
    try {
      execFileSync(cmd, args, { input: text });
      return;
    } catch {
      // Try next clipboard utility
    }
  }
  throw new Error('No clipboard utility found (tried wl-copy, xclip, xsel).');
}

async function runInteractiveSession(
  initialText: string,
  profile: Profile,
  mode: Mode,
  fileKey: string,
  diff?: string,
  groundTruth?: string,
  initialAnalysis?: AnalysisResult,
  scope?: EngagementScope,
): Promise<{ text: string; passed: boolean; resolutions: ClaimResolution[] }> {
  const rl = createInterface({ input, output });
  try {
    let text = initialText;
    const existingReceipt = loadReceipt(fileKey);
    let analysis =
      initialAnalysis ?? (await analyzeDraft(text, { profile, mode, diff, groundTruth, scope, existingReceipt }));
    if (analysis.llmWarning) {
      console.warn(`\nNote: ${analysis.llmWarning}`);
    }
    const initialTells = analysis.tells.length;
    const initialBloat = analysis.bloat.length;

    if (analysis.tells.length > 0 || analysis.bloat.length > 0) {
      console.log(`\nStage A: Found ${analysis.tells.length} AI tells and ${analysis.bloat.length} bloat blocks (${analysis.bloatPercent}% padding).`);
      for (const b of analysis.bloat) {
        console.log(`  - [Bloat] "${b.match}"`);
      }
      for (const t of analysis.tells.slice(0, 5)) {
        console.log(`  - [${t.category}] "${t.match}"`);
      }
      const fixReply = (await rl.question('\nCut bloat and apply quick tone fixes first? [Y/n] ')).trim().toLowerCase();
      if (fixReply !== 'n' && fixReply !== 'no') {
        const fixed = applyQuickToneFixes(text, analysis.tells, analysis.bloat);
        text = fixed.text;
        analysis = await analyzeDraft(text, { profile, mode, diff, groundTruth, existingReceipt });
        console.log(`Applied ${fixed.removedCount} cleanup fixes.`);
      }
    }

    const resolutions: ClaimResolution[] = [];
    if (analysis.claims.length > 0) {
      console.log(`\nStage B: ${analysis.claims.length} high-stakes claims to defend (reply plainly, or [c] cut, [k] keep with reason):`);
      for (const claim of analysis.claims) {
        if (claim.cachedResolution) {
          resolutions.push(claim.cachedResolution);
          console.log(`  [cached] ${claim.text.slice(0, 70)}...`);
          continue;
        }
        console.log(`\n> ${claim.question}`);
        let resolution: ResolutionType = 'woven';
        let normalizedAnswer = '';
        for (let attempt = 0; attempt < 2; attempt += 1) {
          const answer = (await rl.question('  Rewrite sentence (or [c] cut, [k] <reason> keep): ')).trim();
          resolution = 'woven';
          normalizedAnswer = answer;
          if (answer.toLowerCase() === 'c' || answer.toLowerCase().startsWith('cut')) {
            resolution = 'softened';
            normalizedAnswer = '';
          } else if (answer.toLowerCase() === 'k' || answer.toLowerCase().startsWith('keep')) {
            resolution = 'waived';
            normalizedAnswer = answer.toLowerCase() === 'k' ? '' : answer.replace(/^keep\s*:?\s*/i, '').trim();
          }
          const check = validateAnswer(normalizedAnswer, resolution);
          if (check.valid) break;
          console.log(`  Note: ${check.reason}`);
        }
        resolutions.push({
          claimId: claim.id,
          claimText: claim.text,
          resolution,
          answer: normalizedAnswer,
          ...(resolution === 'woven' && normalizedAnswer ? { updatedText: normalizedAnswer } : {}),
        });
      }
    }

    const patchedText = applyResolutionsToDraft(text, analysis.claims, resolutions);
    const report = evaluateShipGate(
      patchedText,
      analysis,
      resolutions,
      initialTells,
      initialBloat,
      undefined,
      [],
      { diff, groundTruth, scope },
    );
    console.log('\n' + formatGateReport(report));
    if (report.passed) {
      saveReceipt(fileKey, patchedText, profile, resolutions);
    }
    return { text: patchedText, passed: report.passed, resolutions };
  } finally {
    rl.close();
  }
}

export async function main(argv: string[]): Promise<void> {
  const opts = parseArgs(argv);

  if (opts.command === '--help' || opts.command === '-h' || opts.command === 'help') {
    console.log(HELP_TEXT);
    return;
  }

  if (opts.command === '--version' || opts.command === '-v') {
    console.log(`answerable ${readPackageVersion()}`);
    return;
  }

  if (opts.command === 'ui') {
    const { port } = await startUiServer(opts.port);
    console.log(`Answerable local Paste-to-Word workbench running at http://127.0.0.1:${port}`);
    console.log('Press Ctrl+C to stop.');
    return;
  }

  if (opts.command === 'audit') {
    if (!opts.target) {
      throw new Error('Missing file argument. Usage: answerable audit <export-file>');
    }
    const rawBuf = readFileSync(opts.target);
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const scope = loadScopeFile(opts.scopePath);
    const parsed = parsePlatformExport(rawBuf, opts.format);
    const report = await auditPlatformExport(parsed, {
      mode: opts.mode,
      groundTruth,
      scope,
    });
    if (opts.sarif) {
      console.log(formatEngagementAuditSarif(report, opts.target));
    } else if (opts.markdown) {
      console.log(formatEngagementAuditMarkdown(report, opts.target));
    } else if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatEngagementAuditReport(report, opts.target));
    }
    if (opts.ci && !report.passed) {
      process.exitCode = 1;
    }
    return;
  }

  if (opts.command === 'docx') {
    if (!opts.target) {
      throw new Error('Missing file argument. Usage: answerable docx <report.docx>');
    }
    const docxBuffer = readFileSync(opts.target);
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const scope = loadScopeFile(opts.scopePath);
    const report = await analyzeDocxBuffer(docxBuffer, {
      profile: opts.profile,
      mode: opts.mode,
      groundTruth,
      scope,
    });
    if (opts.annotatePath) {
      const annotated = annotateDocxBuffer(docxBuffer, report.comments);
      writeFileSync(opts.annotatePath, annotated);
    }
    if (opts.json) {
      console.log(
        JSON.stringify(
          {
            ...report,
            ...(opts.annotatePath ? { annotatedPath: opts.annotatePath } : {}),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(formatDocxQaReport(report, opts.target, opts.annotatePath));
    }
    if (opts.ci && !report.passed) {
      process.exitCode = 1;
    }
    return;
  }

  if (opts.command === 'paste') {
    const raw = readClipboard();
    if (!raw.trim()) {
      throw new Error('Clipboard is empty. Copy AI-generated text first.');
    }
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const scope = loadScopeFile(opts.scopePath);
    const result = await runInteractiveSession(raw, opts.profile, opts.mode, 'clipboard', undefined, groundTruth, undefined, scope);
    if (result.passed) {
      writeClipboard(result.text);
      console.log('\nUpdated text copied to clipboard (ready to paste into Word).');
    } else {
      console.log('\nShip Gate failed. Clipboard was not overwritten.');
      process.exitCode = 1;
    }
    return;
  }

  if (opts.command === 'check') {
    if (!opts.target) {
      throw new Error('Missing file argument. Usage: answerable check <file|->');
    }
    const isStdin = opts.target === '-';
    const text = isStdin ? readFileSync(0, 'utf8') : readFileSync(opts.target, 'utf8');
    const diff = loadGitDiff(opts.diffRef, opts.diffFile);
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const scope = loadScopeFile(opts.scopePath);
    const existingReceipt = isStdin ? null : loadReceipt(opts.target);
    const analysis = await analyzeDraft(text, {
      profile: opts.profile,
      mode: opts.mode,
      diff,
      groundTruth,
      scope,
      existingReceipt,
    });

    if (opts.ci) {
      const receiptCheck = verifyReceiptForText(opts.target, text, process.cwd(), {
        expectedProfile: opts.profile,
        expectedRuleVersion: RULE_VERSION,
      });
      const hasDisableDirective = /<!--\s*answerable-disable\b/i.test(text);
      const mismatchCount = analysis.claims.filter(
        (c) => c.diffMismatch || c.groundTruthMismatch,
      ).length;
      const unresolvedClaims = analysis.claims.filter(
        (c) => !receiptCheck.receipt?.claims?.[c.id],
      ).length;
      const reasons: string[] = [];
      if (hasDisableDirective) reasons.push('inline answerable-disable is disallowed in CI mode');
      if (analysis.tells.length > 0) reasons.push(`${analysis.tells.length} AI tell(s) remaining`);
      if (analysis.bloat.length > 0) reasons.push(`${analysis.bloat.length} bloat block(s) remaining`);
      if (!analysis.groundedSpecifics.passed) reasons.push(`grounded specifics failed: ${analysis.groundedSpecifics.detail}`);
      if ((analysis.scopeFindings?.length ?? 0) > 0) {
        reasons.push(`${analysis.scopeFindings!.length} scope/NDA/secret leak(s) detected`);
      }
      if (mismatchCount > 0) reasons.push(`${mismatchCount} ground-truth/diff mismatch(es)`);
      if (!receiptCheck.valid || receiptCheck.source === 'pr-footer') {
        if (unresolvedClaims > 0) reasons.push(`${unresolvedClaims} unresolved claim(s) without a local defense receipt`);
        if (!receiptCheck.valid) reasons.push('missing or stale receipt');
      } else if (unresolvedClaims > 0) {
        reasons.push(`${unresolvedClaims} unresolved claim(s) not covered by receipt`);
      }

      const passed = reasons.length === 0;
      if (opts.json) {
        console.log(
          JSON.stringify(
            {
              ...analysis,
              ci: {
                passed,
                receiptValid: receiptCheck.valid,
                receiptSource: receiptCheck.source,
                reasons,
              },
            },
            null,
            2,
          ),
        );
      } else {
        console.log(
          `Answerable CI Gate: ${passed ? 'PASS' : 'FAIL'} (${opts.target}: tells=${analysis.tells.length}, bloat=${analysis.bloat.length}, mismatches=${mismatchCount}, receipt=${receiptCheck.valid ? receiptCheck.source : 'missing/stale'})`,
        );
        for (const r of reasons) {
          console.log(`  - ${r}`);
        }
      }
      if (!passed) process.exitCode = 1;
      return;
    }

    if (opts.json) {
      console.log(JSON.stringify(analysis, null, 2));
      return;
    }

    const result = await runInteractiveSession(
      text,
      opts.profile,
      opts.mode,
      opts.target,
      diff,
      groundTruth,
      analysis,
      scope,
    );
    if (!isStdin && result.text !== text) {
      writeFileSync(opts.target, result.text, 'utf8');
    }
    if (!result.passed) process.exitCode = 1;
    return;
  }

  console.log(HELP_TEXT);
  process.exitCode = 1;
}
