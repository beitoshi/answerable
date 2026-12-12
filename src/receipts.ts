import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { hashText } from './parser.ts';
import type { ClaimResolution, DefenseReceipt, Profile } from './types.ts';

export const RULE_VERSION = '0.1.0';
const DEFAULT_RECEIPTS_REL = join('.answerable', 'receipts.json');

interface ReceiptStore {
  files: Record<string, DefenseReceipt>;
}

export function getReceiptsPath(cwd: string = process.cwd()): string {
  return join(cwd, DEFAULT_RECEIPTS_REL);
}

export function loadReceipt(fileKey: string, cwd: string = process.cwd()): DefenseReceipt | null {
  const path = getReceiptsPath(cwd);
  if (!existsSync(path)) return null;
  try {
    const store = JSON.parse(readFileSync(path, 'utf8')) as ReceiptStore;
    return store.files?.[fileKey] ?? null;
  } catch {
    return null;
  }
}

export function saveReceipt(
  fileKey: string,
  draftText: string,
  profile: Profile,
  resolutions: ClaimResolution[],
  cwd: string = process.cwd(),
): DefenseReceipt {
  const path = getReceiptsPath(cwd);
  mkdirSync(dirname(path), { recursive: true });

  let store: ReceiptStore = { files: {} };
  if (existsSync(path)) {
    try {
      store = JSON.parse(readFileSync(path, 'utf8')) as ReceiptStore;
      if (!store.files) store.files = {};
    } catch {
      store = { files: {} };
    }
  }

  const now = new Date().toISOString();
  const claims: DefenseReceipt['claims'] = {};
  for (const r of resolutions) {
    claims[r.claimId] = {
      resolution: r.resolution,
      timestamp: now,
    };
  }

  const receipt: DefenseReceipt = {
    draftHash: hashText(draftText),
    profile,
    ruleVersion: RULE_VERSION,
    timestamp: now,
    claims,
  };

  store.files[fileKey] = receipt;
  writeFileSync(path, JSON.stringify(store, null, 2) + '\n', 'utf8');
  return receipt;
}

export function verifyReceiptForText(
  fileKey: string,
  draftText: string,
  cwd: string = process.cwd(),
): { valid: boolean; receipt: DefenseReceipt | null } {
  const prHash = extractPrReceiptFooter(draftText);
  const cleanText = stripPrReceiptFooter(draftText);
  const currentHash = hashText(cleanText);

  if (prHash && prHash === currentHash) {
    return {
      valid: true,
      receipt: {
        draftHash: prHash,
        profile: 'pr',
        ruleVersion: RULE_VERSION,
        timestamp: new Date().toISOString(),
        claims: {},
      },
    };
  }

  const receipt = loadReceipt(fileKey, cwd);
  if (!receipt) return { valid: false, receipt: null };
  return {
    valid: receipt.draftHash === currentHash,
    receipt,
  };
}

export function formatPrReceiptFooter(draftText: string): string {
  const hash = hashText(stripPrReceiptFooter(draftText));
  return `<!-- answerable-receipt: sha256:${hash} -->`;
}

export function extractPrReceiptFooter(text: string): string | null {
  const m = text.match(/<!--\s*answerable-receipt:\s*sha256:([a-f0-9]{64})\s*-->/i);
  return m ? m[1].toLowerCase() : null;
}

export function stripPrReceiptFooter(text: string): string {
  return text.replace(/\n?<!--\s*answerable-receipt:\s*sha256:[a-f0-9]{64}\s*-->\s*/gi, '').trim();
}
