import { hashText } from './hash.ts';
import { computeLineStarts, offsetToLineCol } from './parser.ts';
import type { EngagementScope, Profile, ScopeSecurityFinding } from './types.ts';

const SAFE_REFERENCE_DOMAINS = [
  'owasp.org',
  'github.com',
  'githubusercontent.com',
  'nist.gov',
  'mitre.org',
  'first.org',
  'portswigger.net',
  'ietf.org',
  'w3.org',
  'mozilla.org',
  'hackerone.com',
  'microsoft.com',
  'aws.amazon.com',
  'amazon.com',
  'google.com',
  'cloud.google.com',
  'example.com',
  'example.org',
  'example.net',
  'example.local',
  'localhost',
];

const PLACEHOLDER_SECRET_RE =
  /(?:redacted|example|placeholder|your[_-]|dummy|sample|changeme|replace[_-]|<[^>]+>|\*{3,}|xxx+)/i;

function parseIpv4(raw: string): number | null {
  const parts = raw.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = ((num << 8) | octet) >>> 0;
  }
  return num;
}

function parseCidr(raw: string): { network: number; mask: number } | null {
  const trimmed = raw.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    const ip = parseIpv4(trimmed);
    return ip === null ? null : { network: ip, mask: 0xffffffff };
  }
  const ip = parseIpv4(trimmed.slice(0, slashIdx));
  const prefixStr = trimmed.slice(slashIdx + 1);
  if (ip === null || !/^\d{1,2}$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  return { network: (ip & mask) >>> 0, mask };
}

function ipInCidr(ip: number, cidr: { network: number; mask: number }): boolean {
  return ((ip & cidr.mask) >>> 0) === cidr.network;
}

const IGNORED_IPV4_RANGES = [
  '127.0.0.0/8',
  '0.0.0.0/8',
  '169.254.169.254/32',
  '192.0.2.0/24',
  '198.51.100.0/24',
  '203.0.113.0/24',
].map((c) => parseCidr(c)!);

function isIgnoredIpv4(ip: number): boolean {
  return IGNORED_IPV4_RANGES.some((cidr) => ipInCidr(ip, cidr));
}

function normalizeDomainPattern(raw: string): string {
  return raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
}

function domainMatchesPattern(domain: string, pattern: string): boolean {
  const host = domain.toLowerCase();
  const clean = normalizeDomainPattern(pattern);
  if (!clean) return false;
  if (clean.startsWith('*.')) {
    const suffix = clean.slice(2);
    return host === suffix || host.endsWith('.' + suffix);
  }
  return host === clean || host.endsWith('.' + clean);
}

function isSafeReferenceDomain(domain: string): boolean {
  const host = domain.toLowerCase();
  return SAFE_REFERENCE_DOMAINS.some((ref) => host === ref || host.endsWith('.' + ref));
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function redactPreview(secret: string): string {
  if (secret.length <= 10) return '[REDACTED]';
  return `${secret.slice(0, 6)}...${secret.slice(-4)}`;
}

export function hasScopeRules(scope?: EngagementScope): boolean {
  if (!scope) return false;
  return Boolean(
    (scope.allowedDomains && scope.allowedDomains.some((s) => s.trim())) ||
      (scope.allowedCidrs && scope.allowedCidrs.some((s) => s.trim())) ||
      (scope.allowedAwsAccounts && scope.allowedAwsAccounts.some((s) => s.trim())) ||
      (scope.forbiddenClients && scope.forbiddenClients.some((s) => s.trim())),
  );
}

/**
 * Scans BOTH prose AND fenced PoC code blocks for:
 * 1. Unredacted secrets (JWTs, AWS keys, PEM private keys, API keys, Bearer tokens, DB URLs)
 * 2. Cross-client contamination (forbidden client names, domains, CIDRs/IPs)
 * 3. Out-of-scope assets (IPs, FQDNs, AWS account IDs outside authorized scope)
 */
export function scanScopeAndSecrets(
  text: string,
  options: { profile: Profile; scope?: EngagementScope },
): ScopeSecurityFinding[] {
  const { profile, scope } = options;
  const checkSecrets = profile === 'finding' || hasScopeRules(scope);
  if (!checkSecrets && !hasScopeRules(scope)) return [];

  const lineStarts = computeLineStarts(text);
  const findings: ScopeSecurityFinding[] = [];
  const seenSpans = new Set<string>();

  const pushFinding = (item: Omit<ScopeSecurityFinding, 'id' | 'line'>) => {
    const spanKey = `${item.category}:${item.offset}:${item.length}`;
    if (seenSpans.has(spanKey)) return;
    seenSpans.add(spanKey);
    const pos = offsetToLineCol(lineStarts, item.offset);
    findings.push({
      ...item,
      id: hashText(`${item.category}:${item.offset}:${item.match}`).slice(0, 16),
      line: pos.line,
    });
  };

  // 1. Unredacted secrets (scans raw text including fenced Burp/curl/code blocks)
  if (checkSecrets) {
    // 1a. PEM private key blocks/headers
    const pemRe = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?/g;
    for (const m of text.matchAll(pemRe)) {
      const raw = m[0];
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: raw,
        redactedPreview: redactPreview(raw.split('\n')[0]),
        message: 'Unredacted private key material detected. Remove or redact before sharing.',
        offset: m.index ?? 0,
        length: raw.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_PRIVATE_KEY]',
      });
    }

    // 1b. 3-segment real JWTs (skip obvious .demo/.test placeholders)
    const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g;
    for (const m of text.matchAll(jwtRe)) {
      const raw = m[0];
      if (PLACEHOLDER_SECRET_RE.test(raw)) continue;
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: raw,
        redactedPreview: redactPreview(raw),
        message: 'Unredacted JWT detected in draft or PoC block.',
        offset: m.index ?? 0,
        length: raw.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_JWT]',
      });
    }

    // 1c. AWS Access Key IDs
    const awsKeyRe = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
    for (const m of text.matchAll(awsKeyRe)) {
      const raw = m[0];
      if (PLACEHOLDER_SECRET_RE.test(raw)) continue;
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: raw,
        redactedPreview: redactPreview(raw),
        message: 'Unredacted AWS access key ID detected.',
        offset: m.index ?? 0,
        length: raw.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_AWS_KEY]',
      });
    }

    // 1d. Cloud/service API keys (OpenAI/Anthropic/GitHub/Google/Slack)
    const apiKeyRe = /\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{32,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/g;
    for (const m of text.matchAll(apiKeyRe)) {
      const raw = m[0];
      if (PLACEHOLDER_SECRET_RE.test(raw)) continue;
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: raw,
        redactedPreview: redactPreview(raw),
        message: 'Unredacted API token detected.',
        offset: m.index ?? 0,
        length: raw.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_API_KEY]',
      });
    }

    // 1e. Authorization: Bearer <token> (skip JWTs already flagged above & obvious placeholders)
    const bearerRe = /(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{20,})/gi;
    for (const m of text.matchAll(bearerRe)) {
      const token = m[2];
      if (PLACEHOLDER_SECRET_RE.test(token)) continue;
      if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(token)) continue;
      const fullStart = m.index ?? 0;
      const tokStart = fullStart + m[1].length;
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: token,
        redactedPreview: redactPreview(token),
        message: 'Unredacted Bearer token in Authorization header.',
        offset: tokStart,
        length: token.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_TOKEN]',
      });
    }

    // 1f. Database/broker connection strings with embedded credentials
    const connRe = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@]+:([^@\s/]{4,})@[^\s)>\]"']+/gi;
    for (const m of text.matchAll(connRe)) {
      const raw = m[0];
      const pass = m[1];
      if (PLACEHOLDER_SECRET_RE.test(pass) || /^(?:password|secret|pass)$/i.test(pass)) continue;
      pushFinding({
        category: 'unredacted_secret',
        severity: 'critical',
        match: raw,
        redactedPreview: redactPreview(raw),
        message: 'Unredacted database/service connection string with credentials.',
        offset: m.index ?? 0,
        length: raw.length,
        canRedact: true,
        redactedReplacement: '[REDACTED_CONN_STRING]',
      });
    }
  }

  // 2. Cross-client contamination (forbidden prior clients, domains, CIDRs)
  const forbiddenRaw = (scope?.forbiddenClients ?? []).map((s) => s.trim()).filter(Boolean);
  const forbiddenCidrs: Array<{ raw: string; parsed: { network: number; mask: number } }> = [];
  const forbiddenDomains: string[] = [];
  const forbiddenNames: string[] = [];

  for (const entry of forbiddenRaw) {
    const cidr = parseCidr(entry);
    if (cidr) {
      forbiddenCidrs.push({ raw: entry, parsed: cidr });
    } else if (entry.includes('.')) {
      forbiddenDomains.push(normalizeDomainPattern(entry));
    } else {
      forbiddenNames.push(entry);
    }
  }

  if (forbiddenNames.length > 0) {
    for (const name of forbiddenNames) {
      const re = new RegExp(`\\b${escapeRegExp(name)}\\b`, 'gi');
      for (const m of text.matchAll(re)) {
        pushFinding({
          category: 'cross_client_leak',
          severity: 'critical',
          match: m[0],
          redactedPreview: m[0],
          message: `Possible cross-client leak: forbidden client name "${name}" found.`,
          offset: m.index ?? 0,
          length: m[0].length,
        });
      }
    }
  }

  // Parse allowed scope rules once
  const allowedDomains = (scope?.allowedDomains ?? [])
    .map((d) => d.trim())
    .filter(Boolean);
  const allowedCidrs = (scope?.allowedCidrs ?? [])
    .map((c) => parseCidr(c))
    .filter((c): c is { network: number; mask: number } => c !== null);
  const allowedAwsAccounts = new Set(
    (scope?.allowedAwsAccounts ?? []).map((a) => a.trim()).filter(Boolean),
  );

  // Check IPv4 addresses against forbidden CIDRs and allowed CIDRs
  if (forbiddenCidrs.length > 0 || allowedCidrs.length > 0) {
    for (const m of text.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
      const rawIp = m[1];
      const ip = parseIpv4(rawIp);
      if (ip === null) continue;
      const offset = m.index ?? 0;

      const hitForbidden = forbiddenCidrs.find((c) => ipInCidr(ip, c.parsed));
      if (hitForbidden) {
        pushFinding({
          category: 'cross_client_leak',
          severity: 'critical',
          match: rawIp,
          redactedPreview: rawIp,
          message: `Possible cross-client leak: IP ${rawIp} belongs to forbidden range ${hitForbidden.raw}.`,
          offset,
          length: rawIp.length,
        });
        continue;
      }

      if (allowedCidrs.length > 0 && !isIgnoredIpv4(ip)) {
        const inScope = allowedCidrs.some((cidr) => ipInCidr(ip, cidr));
        if (!inScope) {
          pushFinding({
            category: 'out_of_scope_asset',
            severity: 'high',
            match: rawIp,
            redactedPreview: rawIp,
            message: `Out-of-scope IP address ${rawIp} (not in authorized CIDRs).`,
            offset,
            length: rawIp.length,
          });
        }
      }
    }
  }

  // Check FQDNs against forbidden domains and allowed domains
  if (forbiddenDomains.length > 0 || allowedDomains.length > 0) {
    const fqdnRe =
      /\b((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:local|internal|corp|lan|home|com|net|org|io|dev|app|edu|gov|cloud|aws|azure|gcp|uk|de|sg|au|ca|us|info|biz|co|me|xyz))\b/gi;
    for (const m of text.matchAll(fqdnRe)) {
      const rawDomain = m[1];
      const offset = m.index ?? 0;
      const hitForbidden = forbiddenDomains.find((d) => domainMatchesPattern(rawDomain, d));
      if (hitForbidden) {
        pushFinding({
          category: 'cross_client_leak',
          severity: 'critical',
          match: rawDomain,
          redactedPreview: rawDomain,
          message: `Possible cross-client leak: domain ${rawDomain} matches forbidden client domain ${hitForbidden}.`,
          offset,
          length: rawDomain.length,
        });
        continue;
      }

      if (allowedDomains.length > 0 && !isSafeReferenceDomain(rawDomain)) {
        const inScope = allowedDomains.some((d) => domainMatchesPattern(rawDomain, d));
        if (!inScope) {
          pushFinding({
            category: 'out_of_scope_asset',
            severity: 'high',
            match: rawDomain,
            redactedPreview: rawDomain,
            message: `Out-of-scope domain ${rawDomain} (not in authorized domains).`,
            offset,
            length: rawDomain.length,
          });
        }
      }
    }
  }

  // Check AWS Account IDs in ARNs
  if (allowedAwsAccounts.size > 0) {
    const arnRe = /\barn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):[^\s)>\]]+/gi;
    for (const m of text.matchAll(arnRe)) {
      const acct = m[1];
      if (!allowedAwsAccounts.has(acct)) {
        pushFinding({
          category: 'out_of_scope_asset',
          severity: 'high',
          match: m[0],
          redactedPreview: m[0],
          message: `Out-of-scope AWS account ID ${acct} in ARN.`,
          offset: m.index ?? 0,
          length: m[0].length,
        });
      }
    }
  }

  findings.sort((a, b) => a.offset - b.offset);
  return findings;
}

export function redactSecretsInText(
  text: string,
  findings: ScopeSecurityFinding[],
  onlyId?: string,
): { text: string; redactedCount: number } {
  const candidates = findings
    .filter((f) => f.canRedact && typeof f.redactedReplacement === 'string')
    .filter((f) => !onlyId || f.id === onlyId)
    .sort((a, b) => b.offset - a.offset);

  if (candidates.length === 0) return { text, redactedCount: 0 };

  let updated = text;
  let lastStart = text.length + 1;
  let redactedCount = 0;

  for (const f of candidates) {
    const end = f.offset + f.length;
    if (f.offset < 0 || end > updated.length || end > lastStart) continue;
    if (updated.slice(f.offset, end) !== f.match) continue;
    updated = updated.slice(0, f.offset) + f.redactedReplacement! + updated.slice(end);
    lastStart = f.offset;
    redactedCount += 1;
  }

  return { text: updated, redactedCount };
}
