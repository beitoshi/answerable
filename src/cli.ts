import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { stdin as input, stdout as output } from 'node:process';
import { createInterface } from 'node:readline/promises';
import { analyzeDraft, evaluateShipGate, formatGateReport } from './engine.ts';
import { applyResolutionsToDraft } from './patcher.ts';
import { loadReceipt, saveReceipt, verifyReceiptForText } from './receipts.ts';
import type { ClaimResolution, Mode, Profile, ResolutionType } from './types.ts';
import { startUiServer } from './ui-server.ts';
import { validateAnswer } from './validator.ts';
import { applyQuickToneFixes } from './vale-runner.ts';

const HELP_TEXT = `Answerable | Writing coach that won't let you ship text you can't defend.

Usage:
  answerable check <file> [--profile pr|adr|doc|finding|memo|email] [--diff <ref>] [--ground-truth <file>] [--quick|--strict] [--ci] [--json]
  answerable paste [--profile finding] [--quick|--strict]
  answerable ui [--port 4321]
  answerable --help | --version
`;

function parseArgs(argv: string[]): {
  command: string;
  target?: string;
  profile: Profile;
  mode: Mode;
  diffRef?: string;
  groundTruthPath?: string;
  ci: boolean;
  json: boolean;
  port: number;
} {
  let command = argv[0] ?? '--help';
  let target: string | undefined;
  let profile: Profile = command === 'paste' ? 'finding' : 'doc';
  let mode: Mode = 'default';
  let diffRef: string | undefined;
  let groundTruthPath: string | undefined;
  let ci = false;
  let json = false;
  let port = 4321;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--profile' && argv[i + 1]) {
      profile = argv[++i] as Profile;
    } else if (arg === '--diff' && argv[i + 1]) {
      diffRef = argv[++i];
    } else if (arg === '--ground-truth' && argv[i + 1]) {
      groundTruthPath = argv[++i];
    } else if (arg === '--port' && argv[i + 1]) {
      port = Number(argv[++i]) || 4321;
    } else if (arg === '--quick') {
      mode = 'quick';
    } else if (arg === '--strict') {
      mode = 'strict';
    } else if (arg === '--ci') {
      ci = true;
    } else if (arg === '--json') {
      json = true;
    } else if (!arg.startsWith('-') && !target) {
      target = arg;
    }
  }

  return { command, target, profile, mode, diffRef, groundTruthPath, ci, json, port };
}

function loadGitDiff(diffRef?: string): string | undefined {
  if (!diffRef) return undefined;
  try {
    return execFileSync('git', ['diff', diffRef], { encoding: 'utf8' });
  } catch {
    return undefined;
  }
}

function loadGroundTruthFile(filePath?: string): string | undefined {
  if (!filePath) return undefined;
  return readFileSync(filePath, 'utf8');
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
): Promise<{ text: string; passed: boolean; resolutions: ClaimResolution[] }> {
  const rl = createInterface({ input, output });
  try {
    let text = initialText;
    const existingReceipt = loadReceipt(fileKey);
    let analysis = await analyzeDraft(text, { profile, mode, diff, groundTruth, existingReceipt });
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
        const answer = (await rl.question('  Answer: ')).trim();
        let resolution: ResolutionType = 'woven';
        let normalizedAnswer = answer;
        if (answer.toLowerCase() === 'c' || answer.toLowerCase().startsWith('cut')) {
          resolution = 'softened';
          normalizedAnswer = '';
        } else if (answer.toLowerCase() === 'k' || answer.toLowerCase().startsWith('keep')) {
          resolution = 'waived';
          normalizedAnswer = answer.toLowerCase() === 'k' ? '' : answer.replace(/^keep\s*:?\s*/i, '').trim();
        }
        const check = validateAnswer(normalizedAnswer, resolution);
        if (!check.valid) {
          console.log(`  Note: ${check.reason}`);
        }
        resolutions.push({
          claimId: claim.id,
          claimText: claim.text,
          resolution,
          answer: normalizedAnswer,
        });
      }
    }

    const patchedText = applyResolutionsToDraft(text, analysis.claims, resolutions);
    const report = evaluateShipGate(patchedText, analysis, resolutions, initialTells, initialBloat);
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
    console.log('answerable 0.1.0');
    return;
  }

  if (opts.command === 'ui') {
    const { port } = await startUiServer(opts.port);
    console.log(`Answerable local Paste-to-Word workbench running at http://127.0.0.1:${port}`);
    console.log('Press Ctrl+C to stop.');
    return;
  }

  if (opts.command === 'paste') {
    const raw = readClipboard();
    if (!raw.trim()) {
      throw new Error('Clipboard is empty. Copy AI-generated text first.');
    }
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const result = await runInteractiveSession(raw, opts.profile, opts.mode, 'clipboard', undefined, groundTruth);
    writeClipboard(result.text);
    console.log('\nUpdated text copied to clipboard (ready to paste into Word).');
    if (!result.passed) process.exitCode = 1;
    return;
  }

  if (opts.command === 'check') {
    if (!opts.target) {
      throw new Error('Missing file argument. Usage: answerable check <file>');
    }
    const text = readFileSync(opts.target, 'utf8');
    const diff = loadGitDiff(opts.diffRef);
    const groundTruth = loadGroundTruthFile(opts.groundTruthPath);
    const existingReceipt = loadReceipt(opts.target);
    const analysis = await analyzeDraft(text, {
      profile: opts.profile,
      mode: opts.mode,
      diff,
      groundTruth,
      existingReceipt,
    });

    if (opts.json) {
      console.log(JSON.stringify(analysis, null, 2));
      return;
    }

    if (opts.ci) {
      const receiptCheck = verifyReceiptForText(opts.target, text);
      const passed = analysis.tells.length === 0 && analysis.bloat.length === 0 && receiptCheck.valid;
      console.log(
        `Answerable CI Gate: ${passed ? 'PASS' : 'FAIL'} (${opts.target}: tells=${analysis.tells.length}, bloat=${analysis.bloat.length}, receipt=${receiptCheck.valid ? 'valid' : 'missing/stale'})`,
      );
      if (!passed) process.exitCode = 1;
      return;
    }

    const result = await runInteractiveSession(text, opts.profile, opts.mode, opts.target, diff, groundTruth);
    if (result.text !== text) {
      writeFileSync(opts.target, result.text, 'utf8');
    }
    if (!result.passed) process.exitCode = 1;
    return;
  }

  console.log(HELP_TEXT);
  process.exitCode = 1;
}
