export type EvidenceFormat =
  | 'burp_xml'
  | 'nuclei_jsonl'
  | 'nmap_xml'
  | 'nessus_xml'
  | 'raw_http'
  | 'plain_text';

export interface HttpEvidenceExchange {
  method: string;
  host?: string;
  path: string;
  status?: number;
  hasAuthHeader: boolean;
  authHeaders: string[];
}

export interface ParsedEvidence {
  formats: EvidenceFormat[];
  normalizedText: string;
  exchanges: HttpEvidenceExchange[];
  summary: string;
}

const MAX_HTTP_TEXT_BYTES = 8 * 1024;
const AUTH_HEADER_RE = /^(Authorization|Cookie|X-Api-Key|X-Auth-Token)\s*:\s*(\S.*)$/i;
const HTTP_REQUEST_LINE_RE = /^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S+)\s+HTTP\/\d(?:\.\d)?\s*$/i;
const HTTP_RESPONSE_LINE_RE = /^HTTP\/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?\s*$/i;

const CANONICAL_AUTH_HEADERS: Record<string, string> = {
  authorization: 'Authorization',
  cookie: 'Cookie',
  'x-api-key': 'X-Api-Key',
  'x-auth-token': 'X-Auth-Token',
};

function unwrapCdata(raw: string): string {
  const trimmed = raw.trim();
  const cdata = trimmed.match(/^<!\[CDATA\[([\s\S]*)\]\]>$/);
  return cdata ? cdata[1] : raw;
}

function unescapeXmlEntities(raw: string): string {
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : _m;
    })
    .replace(/&amp;/g, '&');
}

function decodeBase64Utf8(input: string): string | null {
  const cleaned = input.replace(/\s+/g, '');
  if (!cleaned) return '';
  if (typeof globalThis.atob !== 'function') return null;
  try {
    const binary = globalThis.atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    if (typeof TextDecoder === 'function') {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    }
    return binary;
  } catch {
    return null;
  }
}

function capHttpMessage(message: string): string {
  if (message.length <= MAX_HTTP_TEXT_BYTES) return message;
  const splitIdx = message.search(/\r?\n\r?\n/);
  if (splitIdx !== -1 && splitIdx < MAX_HTTP_TEXT_BYTES) {
    const head = message.slice(0, splitIdx);
    const remaining = Math.max(0, MAX_HTTP_TEXT_BYTES - head.length - 4);
    const body = message.slice(splitIdx).slice(0, remaining);
    return `${head}${body}\n[...truncated...]`;
  }
  return `${message.slice(0, MAX_HTTP_TEXT_BYTES)}\n[...truncated...]`;
}

function getXmlAttr(attrs: string, name: string): string {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m = attrs.match(re);
  return unescapeXmlEntities((m?.[1] ?? m?.[2] ?? '').trim());
}

function getXmlTagBody(xml: string, tag: string): { attrs: string; body: string } | null {
  const re = new RegExp(`<${tag}(\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i');
  const m = xml.match(re);
  if (!m) return null;
  return {
    attrs: m[1] ?? '',
    body: unescapeXmlEntities(unwrapCdata(m[2] ?? '')),
  };
}

function normalizePathFromTarget(target: string): string {
  const trimmed = target.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      return u.pathname || '/';
    } catch {
      return trimmed.split('?')[0] || '/';
    }
  }
  return (trimmed.split('?')[0] || '/').replace(/^\/?/, '/');
}

function parseRawHttpExchanges(
  text: string,
  fallbackHost?: string,
  fallbackStatus?: number,
): HttpEvidenceExchange[] {
  const lines = text.split(/\r?\n/);
  const exchanges: HttpEvidenceExchange[] = [];
  let current: HttpEvidenceExchange | null = null;
  let inHeaders = false;

  const flushCurrent = () => {
    if (!current) return;
    if (!current.host && fallbackHost) current.host = fallbackHost;
    if (current.status === undefined && fallbackStatus !== undefined) {
      current.status = fallbackStatus;
    }
    exchanges.push(current);
    current = null;
    inHeaders = false;
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();

    const reqMatch = line.match(HTTP_REQUEST_LINE_RE);
    if (reqMatch) {
      flushCurrent();
      const target = reqMatch[2];
      let targetHost: string | undefined;
      if (/^https?:\/\//i.test(target)) {
        try {
          targetHost = new URL(target).host;
        } catch {
          targetHost = undefined;
        }
      }
      current = {
        method: reqMatch[1].toUpperCase(),
        host: targetHost,
        path: normalizePathFromTarget(target),
        hasAuthHeader: false,
        authHeaders: [],
      };
      inHeaders = true;
      continue;
    }

    const resMatch = line.match(HTTP_RESPONSE_LINE_RE);
    if (resMatch && current && current.status === undefined) {
      const code = Number.parseInt(resMatch[1], 10);
      if (Number.isFinite(code)) {
        current.status = code;
      }
      inHeaders = false;
      continue;
    }

    if (current && inHeaders) {
      if (!line) {
        inHeaders = false;
        continue;
      }
      const hostMatch = line.match(/^Host\s*:\s*(\S+)/i);
      if (hostMatch && !current.host) {
        current.host = hostMatch[1].trim();
        continue;
      }
      const authMatch = line.match(AUTH_HEADER_RE);
      if (authMatch) {
        const canonical = CANONICAL_AUTH_HEADERS[authMatch[1].toLowerCase()] ?? authMatch[1];
        if (!current.authHeaders.includes(canonical)) {
          current.authHeaders.push(canonical);
        }
        current.hasAuthHeader = true;
      }
    }
  }

  flushCurrent();
  return exchanges;
}

function parseBurpXml(raw: string): {
  text: string;
  exchanges: HttpEvidenceExchange[];
  count: number;
} | null {
  if (!/<items(?:\s[^>]*)?>/i.test(raw) || !/<item(?:\s[^>]*)?>/i.test(raw)) {
    return null;
  }
  const chunks: string[] = [];
  const exchanges: HttpEvidenceExchange[] = [];
  let count = 0;

  for (const m of raw.matchAll(/<item(?:\s[^>]*)?>([\s\S]*?)<\/item>/gi)) {
    const itemXml = m[1] ?? '';
    count += 1;

    const urlTag = getXmlTagBody(itemXml, 'url');
    const hostTag = getXmlTagBody(itemXml, 'host');
    const portTag = getXmlTagBody(itemXml, 'port');
    const statusTag = getXmlTagBody(itemXml, 'status');
    const reqTag = getXmlTagBody(itemXml, 'request');
    const resTag = getXmlTagBody(itemXml, 'response');

    const url = urlTag?.body.trim() ?? '';
    const host = hostTag?.body.trim() ?? '';
    const port = portTag?.body.trim() ?? '';
    const hostPort = host && port ? `${host}:${port}` : host;
    const statusNum = statusTag && /^\d{3}$/.test(statusTag.body.trim())
      ? Number.parseInt(statusTag.body.trim(), 10)
      : undefined;

    const lines: string[] = [`[Burp Item ${count}]`];
    if (url) lines.push(`URL: ${url}`);
    if (hostPort) lines.push(`Host: ${hostPort}`);
    if (statusNum !== undefined) lines.push(`HTTP Status: ${statusNum}`);

    let reqText = '';
    if (reqTag) {
      const isB64 = getXmlAttr(reqTag.attrs, 'base64').toLowerCase() === 'true';
      const decoded = isB64 ? decodeBase64Utf8(reqTag.body) : reqTag.body;
      reqText = decoded !== null ? decoded : reqTag.body;
      lines.push(capHttpMessage(reqText.trim()));
    }

    let resText = '';
    if (resTag) {
      const isB64 = getXmlAttr(resTag.attrs, 'base64').toLowerCase() === 'true';
      const decoded = isB64 ? decodeBase64Utf8(resTag.body) : resTag.body;
      resText = decoded !== null ? decoded : resTag.body;
      lines.push(capHttpMessage(resText.trim()));
    }

    const parsedExchanges = parseRawHttpExchanges(
      `${reqText}\n\n${resText}`,
      hostPort || undefined,
      statusNum,
    );
    if (parsedExchanges.length > 0) {
      exchanges.push(...parsedExchanges);
    } else if (url) {
      let parsedHost = hostPort || undefined;
      let parsedPath = '/';
      try {
        const u = new URL(url);
        parsedHost = parsedHost || u.host;
        parsedPath = u.pathname || '/';
      } catch {
        parsedPath = normalizePathFromTarget(url);
      }
      const methodTag = getXmlTagBody(itemXml, 'method');
      exchanges.push({
        method: (methodTag?.body.trim() || 'GET').toUpperCase(),
        host: parsedHost,
        path: parsedPath,
        status: statusNum,
        hasAuthHeader: false,
        authHeaders: [],
      });
    }

    chunks.push(lines.join('\n'));
  }

  return count > 0 ? { text: chunks.join('\n\n'), exchanges, count } : null;
}

function parseNucleiJsonl(raw: string): {
  text: string;
  plainRemainder: string;
  exchanges: HttpEvidenceExchange[];
  count: number;
} | null {
  const chunks: string[] = [];
  const plainLines: string[] = [];
  const exchanges: HttpEvidenceExchange[] = [];
  let count = 0;

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
      plainLines.push(rawLine);
      continue;
    }

    let obj: Record<string, unknown>;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        plainLines.push(rawLine);
        continue;
      }
      obj = parsed as Record<string, unknown>;
    } catch {
      plainLines.push(rawLine);
      continue;
    }

    const isNuclei =
      'template-id' in obj || 'matched-at' in obj || 'matcher-name' in obj;
    if (!isNuclei) {
      plainLines.push(rawLine);
      continue;
    }

    count += 1;
    const lines: string[] = [`[Nuclei Match ${count}]`];
    const templateId = typeof obj['template-id'] === 'string' ? obj['template-id'] : '';
    const matchedAt = typeof obj['matched-at'] === 'string' ? obj['matched-at'] : '';
    const host = typeof obj.host === 'string' ? obj.host : '';
    const ip = typeof obj.ip === 'string' ? obj.ip : '';
    const port = obj.port !== undefined && obj.port !== null ? String(obj.port) : '';

    if (templateId) lines.push(`Template: ${templateId}`);
    if (matchedAt) lines.push(`Matched At: ${matchedAt}`);
    if (host) lines.push(`Host: ${host}`);
    if (ip && port) {
      lines.push(`Target: ${ip}:${port}`);
    } else if (ip) {
      lines.push(`IP: ${ip}`);
    }

    const info = obj.info && typeof obj.info === 'object' ? (obj.info as Record<string, unknown>) : null;
    if (info) {
      if (typeof info.severity === 'string' && info.severity.trim()) {
        lines.push(`Severity: ${info.severity.trim()}`);
      }
      const cls =
        info.classification && typeof info.classification === 'object'
          ? (info.classification as Record<string, unknown>)
          : null;
      if (cls) {
        const cveRaw = cls['cve-id'];
        const cves = Array.isArray(cveRaw)
          ? cveRaw.filter((x): x is string => typeof x === 'string')
          : typeof cveRaw === 'string'
            ? [cveRaw]
            : [];
        if (cves.length > 0) lines.push(`CVE: ${cves.join(', ')}`);
        const cweRaw = cls['cwe-id'];
        const cwes = Array.isArray(cweRaw)
          ? cweRaw.filter((x): x is string => typeof x === 'string')
          : typeof cweRaw === 'string'
            ? [cweRaw]
            : [];
        if (cwes.length > 0) lines.push(`CWE: ${cwes.join(', ')}`);
      }
    }

    const extracted = obj['extracted-results'];
    if (Array.isArray(extracted) && extracted.length > 0) {
      const vals = extracted.filter((x): x is string => typeof x === 'string').slice(0, 10);
      if (vals.length > 0) lines.push(`Extracted: ${vals.join(', ')}`);
    }

    const reqStr = typeof obj.request === 'string' ? obj.request : '';
    const resStr = typeof obj.response === 'string' ? obj.response : '';
    if (reqStr) lines.push(capHttpMessage(reqStr.trim()));
    if (resStr) lines.push(capHttpMessage(resStr.trim()));

    if (reqStr || resStr) {
      const parsedExchanges = parseRawHttpExchanges(
        `${reqStr}\n\n${resStr}`,
        host || (ip && port ? `${ip}:${port}` : ip) || undefined,
      );
      exchanges.push(...parsedExchanges);
    }

    chunks.push(lines.join('\n'));
  }

  return count > 0
    ? {
        text: chunks.join('\n\n'),
        plainRemainder: plainLines.join('\n').trim(),
        exchanges,
        count,
      }
    : null;
}

function parseNmapXml(raw: string): {
  text: string;
  hostCount: number;
  openPortCount: number;
} | null {
  if (!/<nmaprun(?:\s|>)/i.test(raw) || !/<host(?:\s|>)/i.test(raw)) {
    return null;
  }
  const chunks: string[] = [];
  let hostCount = 0;
  let openPortCount = 0;

  for (const hm of raw.matchAll(/<host(?:\s[^>]*)?>([\s\S]*?)<\/host>/gi)) {
    const hostXml = hm[1] ?? '';
    const addresses: string[] = [];
    for (const am of hostXml.matchAll(/<address\s+([^>]*?)\/?>/gi)) {
      const attrs = am[1] ?? '';
      const addrType = getXmlAttr(attrs, 'addrtype').toLowerCase();
      const addr = getXmlAttr(attrs, 'addr');
      if (addr && (addrType === 'ipv4' || addrType === 'ipv6' || !addrType)) {
        addresses.push(addr);
      }
    }
    const hostnames: string[] = [];
    for (const hnm of hostXml.matchAll(/<hostname\s+([^>]*?)\/?>/gi)) {
      const name = getXmlAttr(hnm[1] ?? '', 'name');
      if (name && !hostnames.includes(name)) hostnames.push(name);
    }

    const lines: string[] = [];
    if (addresses.length > 0 || hostnames.length > 0) {
      hostCount += 1;
      lines.push(`[Nmap Host] ${[...addresses, ...hostnames].join(' ')}`);
    } else {
      continue;
    }

    for (const pm of hostXml.matchAll(/<port\s+([^>]*)>([\s\S]*?)<\/port>/gi)) {
      const portAttrs = pm[1] ?? '';
      const portXml = pm[2] ?? '';
      const stateMatch = portXml.match(/<state\s+([^>]*?)\/?>/i);
      const state = stateMatch ? getXmlAttr(stateMatch[1] ?? '', 'state').toLowerCase() : '';
      if (state !== 'open') continue;

      const portId = getXmlAttr(portAttrs, 'portid');
      const proto = getXmlAttr(portAttrs, 'protocol') || 'tcp';
      if (!portId) continue;

      openPortCount += 1;
      const endpointTokens = [
        ...addresses.map((ip) => `${ip}:${portId}`),
        ...hostnames.map((hn) => `${hn}:${portId}`),
      ];

      let svcDesc = '';
      const svcMatch = portXml.match(/<service\s+([^>]*?)\/?>/i);
      if (svcMatch) {
        const sAttrs = svcMatch[1] ?? '';
        const name = getXmlAttr(sAttrs, 'name');
        const product = getXmlAttr(sAttrs, 'product');
        const version = getXmlAttr(sAttrs, 'version');
        svcDesc = [name, product, version].filter(Boolean).join(' ');
      }

      lines.push(`Open ${proto}: ${endpointTokens.join(', ')}${svcDesc ? ` (${svcDesc})` : ''}`);

      for (const sm of portXml.matchAll(/<script\s+([^>]*?)(?:\/>|>([\s\S]*?)<\/script>)/gi)) {
        const sAttrs = sm[1] ?? '';
        const id = getXmlAttr(sAttrs, 'id');
        const output = getXmlAttr(sAttrs, 'output');
        if (output) {
          lines.push(`NSE ${id || 'script'}: ${output.slice(0, 1200)}`);
        }
      }
    }

    for (const hs of hostXml.matchAll(/<hostscript>([\s\S]*?)<\/hostscript>/gi)) {
      const hsXml = hs[1] ?? '';
      for (const sm of hsXml.matchAll(/<script\s+([^>]*?)(?:\/>|>([\s\S]*?)<\/script>)/gi)) {
        const sAttrs = sm[1] ?? '';
        const id = getXmlAttr(sAttrs, 'id');
        const output = getXmlAttr(sAttrs, 'output');
        if (output) {
          lines.push(`NSE ${id || 'script'}: ${output.slice(0, 1200)}`);
        }
      }
    }

    chunks.push(lines.join('\n'));
  }

  return hostCount > 0 ? { text: chunks.join('\n\n'), hostCount, openPortCount } : null;
}

function parseNessusXml(raw: string): {
  text: string;
  hostCount: number;
  itemCount: number;
} | null {
  if (!/<NessusClientData_v2(?:\s|>)/i.test(raw) && !/<ReportHost(?:\s|>)/i.test(raw)) {
    return null;
  }
  const chunks: string[] = [];
  let hostCount = 0;
  let itemCount = 0;

  for (const hm of raw.matchAll(/<ReportHost\s+([^>]*)>([\s\S]*?)<\/ReportHost>/gi)) {
    const hAttrs = hm[1] ?? '';
    const hXml = hm[2] ?? '';
    const hostName = getXmlAttr(hAttrs, 'name');
    let hostIp = '';
    const ipTag = hXml.match(/<tag\s+name="host-ip"[^>]*>([\s\S]*?)<\/tag>/i);
    if (ipTag) hostIp = unescapeXmlEntities(ipTag[1].trim());

    hostCount += 1;
    const lines: string[] = [`[Nessus Host] ${[hostName, hostIp].filter(Boolean).join(' ')}`];

    for (const im of hXml.matchAll(/<ReportItem\s+([^>]*)>([\s\S]*?)<\/ReportItem>/gi)) {
      const iAttrs = im[1] ?? '';
      const iXml = im[2] ?? '';
      itemCount += 1;

      const port = getXmlAttr(iAttrs, 'port');
      const svc = getXmlAttr(iAttrs, 'svc_name');
      const pluginName = getXmlAttr(iAttrs, 'pluginName');
      const proto = getXmlAttr(iAttrs, 'protocol');
      const targets: string[] = [];
      if (port && port !== '0') {
        if (hostIp) targets.push(`${hostIp}:${port}`);
        if (hostName && hostName !== hostIp) targets.push(`${hostName}:${port}`);
      }

      const itemParts: string[] = [];
      if (targets.length > 0) itemParts.push(targets.join(', '));
      if (proto) itemParts.push(proto);
      if (svc) itemParts.push(svc);
      if (pluginName) itemParts.push(pluginName);
      lines.push(`Item: ${itemParts.join(' | ')}`);

      const cves: string[] = [];
      for (const cm of iXml.matchAll(/<cve>([\s\S]*?)<\/cve>/gi)) {
        const cve = unescapeXmlEntities(cm[1].trim()).toUpperCase();
        if (cve && !cves.includes(cve)) cves.push(cve);
      }
      if (cves.length > 0) lines.push(`CVE: ${cves.join(', ')}`);

      const cvss3Score = getXmlTagBody(iXml, 'cvss3_base_score')?.body.trim();
      const cvss3Vec = getXmlTagBody(iXml, 'cvss3_vector')?.body.trim();
      if (cvss3Score || cvss3Vec) {
        lines.push(`CVSS 3: ${[cvss3Score, cvss3Vec].filter(Boolean).join(' ')}`);
      }
      const cvssScore = getXmlTagBody(iXml, 'cvss_base_score')?.body.trim();
      if (!cvss3Score && cvssScore) {
        lines.push(`CVSS: ${cvssScore}`);
      }

      const pluginOutput = getXmlTagBody(iXml, 'plugin_output')?.body.trim();
      if (pluginOutput) {
        lines.push(`Output: ${pluginOutput.slice(0, 1500)}`);
      }
    }

    chunks.push(lines.join('\n'));
  }

  return hostCount > 0 ? { text: chunks.join('\n\n'), hostCount, itemCount } : null;
}

function plural(n: number, singular: string, pluralForm?: string): string {
  return `${n} ${n === 1 ? singular : (pluralForm ?? `${singular}s`)}`;
}

export function parseEvidenceArtifacts(raw: string): ParsedEvidence {
  if (!raw || !raw.trim()) {
    return {
      formats: ['plain_text'],
      normalizedText: '',
      exchanges: [],
      summary: '',
    };
  }

  const formats: EvidenceFormat[] = [];
  const textParts: string[] = [];
  const exchanges: HttpEvidenceExchange[] = [];
  const summaryParts: string[] = [];

  let remainder = raw;

  const burp = parseBurpXml(raw);
  if (burp) {
    formats.push('burp_xml');
    textParts.push(burp.text);
    exchanges.push(...burp.exchanges);
    summaryParts.push(`Burp XML (${plural(burp.count, 'request')})`);
    remainder = remainder.replace(/<items\b[^>]*>[\s\S]*?<\/items>/gi, '\n');
  }

  const nmap = parseNmapXml(raw);
  if (nmap) {
    formats.push('nmap_xml');
    textParts.push(nmap.text);
    summaryParts.push(
      `Nmap XML (${plural(nmap.hostCount, 'host')}, ${plural(nmap.openPortCount, 'open port')})`,
    );
    remainder = remainder.replace(/<nmaprun\b[^>]*>[\s\S]*?<\/nmaprun>/gi, '\n');
  }

  const nessus = parseNessusXml(raw);
  if (nessus) {
    formats.push('nessus_xml');
    textParts.push(nessus.text);
    summaryParts.push(
      `Nessus XML (${plural(nessus.hostCount, 'host')}, ${plural(nessus.itemCount, 'item')})`,
    );
    remainder = remainder.replace(/<NessusClientData_v2\b[^>]*>[\s\S]*?<\/NessusClientData_v2>/gi, '\n');
  }

  if (formats.length > 0) {
    remainder = remainder
      .replace(/<\?xml\b[^>]*\?>/gi, '\n')
      .replace(/<!DOCTYPE\b[^>]*>/gi, '\n');
  }

  const nuclei = parseNucleiJsonl(remainder);
  if (nuclei) {
    formats.push('nuclei_jsonl');
    textParts.push(nuclei.text);
    exchanges.push(...nuclei.exchanges);
    summaryParts.push(`Nuclei JSONL (${plural(nuclei.count, 'match', 'matches')})`);
    remainder = nuclei.plainRemainder;
  }

  const trimmedRemainder = remainder.trim();
  if (trimmedRemainder) {
    const rawHttp = parseRawHttpExchanges(trimmedRemainder);
    if (rawHttp.length > 0) {
      formats.push('raw_http');
      exchanges.push(...rawHttp);
      summaryParts.push(`Raw HTTP trace (${plural(rawHttp.length, 'request')})`);
    }
    if (formats.length > 0) {
      // Preserve plain text / diff / raw HTTP combined with XML or JSONL artifacts.
      textParts.push(trimmedRemainder);
    }
  }

  if (formats.length === 0) {
    return {
      formats: ['plain_text'],
      normalizedText: raw,
      exchanges,
      summary: '',
    };
  }

  if (formats.length === 1 && formats[0] === 'raw_http') {
    return {
      formats,
      normalizedText: raw,
      exchanges,
      summary: summaryParts.join(' · '),
    };
  }

  return {
    formats,
    normalizedText: textParts.join('\n\n'),
    exchanges,
    summary: summaryParts.join(' · '),
  };
}
