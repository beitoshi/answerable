import { computeDiffBlocks } from './diff.js';
import { markdownToPlainText, markdownToWordHtml } from './word-export.js';

const SAMPLE_FINDING = `**High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**

In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. This allows malicious actors to bypass authorization and access resources directly, potentially leading to catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage.

During testing, it was observed that the /api/v2/invoices/{id} endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter. Furthermore, an attacker could leverage this flaw to modify or delete financial records at scale.

**Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture. Implement strict role-based access control (RBAC), migrate all identifiers to UUIDv4, deploy a Web Application Firewall (WAF) with custom anomaly detection rules, conduct regular security awareness training, and perform quarterly penetration tests.`;

const SAMPLE_PR = `Let's delve into our upgraded authentication security layer. It's not just a rate limiter, it's a paradigm shift in how we safeguard user accounts. This change introduces a robust distributed Redis rate limiter across all API endpoints, cutting brute-force login attempts by 95% with zero latency impact.`;

const SAMPLE_ADVISORY = `<!--
Affected versions: <= 2.4.1 (present since 2019; tested on 2.4.1)
Severity:          High. CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N (7.1)
CWE:               CWE-78 (OS Command Injection)
-->

### Summary

Opening a crafted project file triggers \`docbuild\` with an unescaped \`%\`
filename placeholder in \`plugins/render.conf\`.  Unlike the other bundled
plugins, this configuration passes the raw file path to the shell command
without escaping.

### Details

- \`plugins/render.conf\` (around lines 410-415) sets \`cmd=docbuild --in %\`.
  The file has not been changed since 2019.
- Commit \`7b4d2c91a\` fixed path escaping in the preview plugin, but the
  render plugin still uses raw \`%\`.

### Proof of concept

\`\`\`sh
printf 'title: demo\\n' > 'x;id>OWNED;.doc'
docbuild --open 'x;id>OWNED;.doc'
\`\`\`

### Impact

Arbitrary shell command execution as the current user when opening a crafted
filename from an untrusted repository or archive.

## Disclosure

AI assistance was used in finding this issue.  I manually reviewed the finding
and personally reproduced the steps above on docbuild 2.4.1 before submitting.`;

const SAMPLE_FINDING_GT = `GET /api/v1/invoices/1042 HTTP/1.1
Host: app.example.local
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.demo

HTTP/1.1 200 OK
Content-Type: application/json
{"invoiceId": 1042, "tenant": "tenant-b", "total": 1490}`;

const SAMPLE_PR_DIFF = `diff --git a/src/middleware/rateLimit.ts b/src/middleware/rateLimit.ts
index 1234567..89abcde 100644
--- a/src/middleware/rateLimit.ts
+++ b/src/middleware/rateLimit.ts
@@ -1,4 +1,6 @@
+export const LOGIN_MAX_PER_MIN = 10;
+// Uses Redis sliding window on POST /api/login only`;

const DRAFT_STORAGE_KEY = 'answerable-workbench-draft-v1';
let draftSaveTimer = null;

function saveDraftToStorage() {
  try {
    const text = draftInput.value;
    if (!text.trim()) {
      sessionStorage.removeItem(DRAFT_STORAGE_KEY);
      return;
    }
    // Keep confidential groundTruth strictly in memory; persist only draft text in tab-scoped sessionStorage.
    sessionStorage.setItem(DRAFT_STORAGE_KEY, JSON.stringify({
      draft: text,
      profile: profileSelect.value,
      mode: modeSelect.value,
      savedAt: Date.now()
    }));
  } catch {
    // Ignore storage quota or private-mode failures
  }
}

function updateGroundTruthStatus(summary) {
  if (!groundTruthStatus || !groundTruthInput) return;
  const hasGt = groundTruthInput.value.trim().length > 0;
  if (!hasGt) {
    groundTruthStatus.textContent = '';
    return;
  }
  groundTruthStatus.textContent = summary ? 'Attached · ' + summary : 'Attached';
}

function showWarning(msg) {
  if (!warningBanner) return;
  if (!msg) {
    warningBanner.hidden = true;
    warningBanner.textContent = '';
    return;
  }
  warningBanner.hidden = false;
  warningBanner.textContent = msg;
}

function scheduleSaveDraft() {
  clearTimeout(draftSaveTimer);
  draftSaveTimer = setTimeout(saveDraftToStorage, 300);
}

function clearSavedDraft() {
  clearTimeout(draftSaveTimer);
  try {
    sessionStorage.removeItem(DRAFT_STORAGE_KEY);
    localStorage.removeItem(DRAFT_STORAGE_KEY);
  } catch {
    // Ignore storage failures
  }
}

function restoreSavedDraft() {
  try {
    // Purge legacy localStorage entry so old groundTruth logs do not linger on disk.
    localStorage.removeItem(DRAFT_STORAGE_KEY);
    const raw = sessionStorage.getItem(DRAFT_STORAGE_KEY);
    if (!raw) return;
    const saved = JSON.parse(raw);
    if (!saved || typeof saved.draft !== 'string' || !saved.draft.trim()) return;
    if (saved.draft) {
      draftInput.value = saved.draft;
      originalSnapshot = saved.draft;
    }
    if (saved.profile) profileSelect.value = saved.profile;
    if (saved.mode) modeSelect.value = saved.mode;
    updateWordCount();
    resultsArea.textContent = 'Restored your last local draft from this browser tab. Click "Scan Tells, Bloat & Claims" to continue, or Clear to start fresh.';
  } catch {
    // Ignore malformed saved state
  }
}

const draftInput = document.getElementById('draftInput');
const editorBackdrop = document.getElementById('editorBackdrop');
const finalOutput = document.getElementById('finalOutput');
const finalBackdrop = document.getElementById('finalBackdrop');
const diffOutputWrap = document.getElementById('diffOutputWrap');
const finalStats = document.getElementById('finalStats');
const profileSelect = document.getElementById('profile');
const modeSelect = document.getElementById('mode');
const sampleSelect = document.getElementById('sampleSelect');
const engineBtn = document.getElementById('engineBtn');
const themeBtn = document.getElementById('themeBtn');
const wordStats = document.getElementById('wordStats');
const clarityBar = document.getElementById('clarityBar');
const resultsArea = document.getElementById('resultsArea');
const gateBadge = document.getElementById('gateBadge');
const gateDetail = document.getElementById('gateDetail');
const errorBanner = document.getElementById('errorBanner');
const warningBanner = document.getElementById('warningBanner');
const clearUndoNotice = document.getElementById('clearUndoNotice');
const undoClearBtn = document.getElementById('undoClearBtn');
const staleScanNotice = document.getElementById('staleScanNotice');
const rescanBtn = document.getElementById('rescanBtn');
const truncatedNotice = document.getElementById('truncatedNotice');
const truncatedNoticeText = document.getElementById('truncatedNoticeText');
const showAllClaimsBtn = document.getElementById('showAllClaimsBtn');
const stageAUndoBar = document.getElementById('stageAUndoBar');
const stageAUndoBtn = document.getElementById('stageAUndoBtn');
const shortcutsBtn = document.getElementById('shortcutsBtn');
const shortcutsBar = document.getElementById('shortcutsBar');
const compactTabs = document.getElementById('compactTabs');
const claimProgress = document.getElementById('claimProgress');
const groundTruthBox = document.getElementById('groundTruthBox');
const groundTruthInput = document.getElementById('groundTruthInput');
const groundTruthStatus = document.getElementById('groundTruthStatus');
const groundTruthFile = document.getElementById('groundTruthFile');
const loadGroundTruthFileBtn = document.getElementById('loadGroundTruthFileBtn');
const groundTruthFileName = document.getElementById('groundTruthFileName');
const MAX_GROUND_TRUTH_FILE_BYTES = 4.5 * 1024 * 1024;
const scopeDomains = document.getElementById('scopeDomains');
const scopeCidrs = document.getElementById('scopeCidrs');
const scopeForbidden = document.getElementById('scopeForbidden');
const scopeStatus = document.getElementById('scopeStatus');
const policySelect = document.getElementById('policySelect');
const policyFile = document.getElementById('policyFile');
const loadPolicyFileBtn = document.getElementById('loadPolicyFileBtn');
const policyFileName = document.getElementById('policyFileName');
const scopeBox = document.getElementById('scopeBox');

const PENTEST_CONSULTANCY_POLICY = {
  name: 'Pentest Consultancy Standard',
  version: '1.0.0',
  profile: 'finding',
  mode: 'default',
  requiredSections: ['Summary', 'Proof of Concept', 'Impact', 'Remediation'],
  requiredMetadata: ['severity', 'cvss', 'cwe', 'affected'],
  bannedTerms: [
    {
      term: 'hacker',
      replacement: 'threat actor',
      reason: 'Use neutral professional terminology in client deliverables.',
    },
    {
      term: '100% secure',
      replacement: 'reduces risk',
      reason: 'Avoid absolute security guarantees.',
    },
  ],
  allowUnverifiedWaivers: false,
};
let customPolicy = null;
const manualEditNotice = document.getElementById('manualEditNotice');
const resetFinalBtn = document.getElementById('resetFinalBtn');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const copyMdBtn = document.getElementById('copyMdBtn');
const copyWordBtn = document.getElementById('copyWordBtn');
const reviewDiffBtn = document.getElementById('reviewDiffBtn');
const diffBackdrop = document.getElementById('diffBackdrop');
const diffModal = document.getElementById('diffModal');
const diffModalStats = document.getElementById('diffModalStats');
const closeDiffBtn = document.getElementById('closeDiffBtn');
const diffGateStatus = document.getElementById('diffGateStatus');
const diffErrorMsg = document.getElementById('diffErrorMsg');
const diffCopyMdBtn = document.getElementById('diffCopyMdBtn');
const diffCopyWordBtn = document.getElementById('diffCopyWordBtn');
const clearApiKeyBtn = document.getElementById('clearApiKeyBtn');
const headerEl = document.querySelector('header');
const mainEl = document.querySelector('main');

// Settings modal elements
const settingsBackdrop = document.getElementById('settingsBackdrop');
const closeSettingsBtn = document.getElementById('closeSettingsBtn');
const localSettingsForm = document.getElementById('localSettingsForm');
const staticSettingsNotice = document.getElementById('staticSettingsNotice');
const settingProvider = document.getElementById('settingProvider');
const settingBaseUrl = document.getElementById('settingBaseUrl');
const settingModel = document.getElementById('settingModel');
const settingApiKey = document.getElementById('settingApiKey');
const ollamaFields = document.getElementById('ollamaFields');
const modelFields = document.getElementById('modelFields');
const apiKeyFields = document.getElementById('apiKeyFields');
const ollamaStatus = document.getElementById('ollamaStatus');
const apiKeyStatus = document.getElementById('apiKeyStatus');
const privacyCallout = document.getElementById('privacyCallout');
const settingsMsg = document.getElementById('settingsMsg');
const detectOllamaBtn = document.getElementById('detectOllamaBtn');
const saveSettingsBtn = document.getElementById('saveSettingsBtn');

let currentAnalysis = null;
let lastReport = null;
let originalSnapshot = '';
let lastReplacementRanges = {};
let initialCounts = { tells: 0, bloat: 0 };
let activeHighlightText = '';
let activeHighlightRange = null;
let activeClaimId = '';
let hasManualFinalEdit = false;
let diffViewMode = 'auto';
let expandedDiffBlocks = new Set();
let lastDiffSignature = '';
let gateSeq = 0;
let gateDebounceTimer = null;
let diffStatsTimer = null;
let lastClearedState = null;
let lastScannedKey = '';
let lastFocusedBeforeModal = null;
let stageAUndoStack = [];
let dismissedStageA = [];
let answers = {};
let cardModes = {};
let cardEditText = {};
let cardKeepReason = {};
let collapsedClaimIds = new Set();

function clarityKeyForIssue(issue) {
  return 'clarity:' + issue.rule + ':' + String(issue.sentence || '').trim().toLowerCase().slice(0, 80);
}

function formatReadingTime(seconds) {
  if (!seconds || seconds <= 0) return '0s';
  if (seconds < 60) return seconds + 's';
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return s > 0 ? m + 'm ' + s + 's' : m + 'm';
}

function renderClarityBar(metrics) {
  if (!clarityBar) return;
  clarityBar.textContent = '';
  if (!metrics || !metrics.sentenceCount) {
    clarityBar.hidden = true;
    return;
  }
  clarityBar.hidden = false;

  const avgChip = document.createElement('span');
  avgChip.className = 'clarity-chip ' + (metrics.avgSentenceWords > 26 ? 'warn' : 'good');
  avgChip.textContent = 'Avg: ' + metrics.avgSentenceWords + 'w/sent';
  clarityBar.appendChild(avgChip);

  if (metrics.longestSentenceWords > 0) {
    const longBtn = document.createElement('button');
    longBtn.type = 'button';
    longBtn.className = 'clarity-chip' + (metrics.longestSentenceWords >= 38 ? ' warn' : '');
    longBtn.textContent = 'Longest: ' + metrics.longestSentenceWords + 'w';
    longBtn.title = 'Click to highlight the longest sentence in the draft';
    longBtn.addEventListener('click', () => {
      setActiveHighlight(metrics.longestSentenceText || '', true);
    });
    clarityBar.appendChild(longBtn);
  }

  const readChip = document.createElement('span');
  readChip.className = 'clarity-chip';
  readChip.textContent = 'Read: ~' + formatReadingTime(metrics.readingTimeSeconds);
  clarityBar.appendChild(readChip);
}

function stageAKeyForTell(t) {
  return 'tell:' + t.rule + ':' + String(t.match || '').toLowerCase();
}

function stageAKeyForBloat(b) {
  return 'bloat:' + String(b.sentence || '').trim().toLowerCase();
}

function countWords(text) {
  const trimmed = String(text || '').trim();
  return trimmed ? trimmed.split(/\s+/).length : 0;
}

function showError(msg) {
  if (!msg) {
    errorBanner.hidden = true;
    errorBanner.textContent = '';
    return;
  }
  errorBanner.hidden = false;
  errorBanner.textContent = msg;
}

function parseScopeList(el) {
  if (!el || !el.value) return [];
  return el.value.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
}

function getScopePayload() {
  const allowedDomains = parseScopeList(scopeDomains);
  const allowedCidrs = parseScopeList(scopeCidrs);
  const forbiddenClients = parseScopeList(scopeForbidden);
  if (allowedDomains.length === 0 && allowedCidrs.length === 0 && forbiddenClients.length === 0) {
    return undefined;
  }
  return { allowedDomains, allowedCidrs, forbiddenClients };
}

function getPolicyPayload() {
  if (!policySelect) return undefined;
  const val = policySelect.value;
  if (val === 'pentest-consultancy') return PENTEST_CONSULTANCY_POLICY;
  if (val === 'custom' && customPolicy) return customPolicy;
  return undefined;
}

function updateScopeStatus() {
  if (!scopeStatus) return;
  const scope = getScopePayload();
  const policy = getPolicyPayload();
  const parts = [];
  if (scope) {
    const count = scope.allowedDomains.length + scope.allowedCidrs.length + scope.forbiddenClients.length;
    parts.push(count + ' scope rule' + (count === 1 ? '' : 's'));
  }
  if (policy) {
    parts.push('policy: ' + (policy.name || 'custom'));
  }
  scopeStatus.textContent = parts.join(' | ');
}

function currentScanKey() {
  const gt = groundTruthInput ? groundTruthInput.value : '';
  const sc = getScopePayload();
  const pol = getPolicyPayload();
  return profileSelect.value + '\0' + modeSelect.value + '\0' + draftInput.value + '\0' + gt + '\0' + JSON.stringify(sc || null) + '\0' + JSON.stringify(pol || null);
}

function setBackgroundInert(isOpen) {
  if (headerEl) headerEl.inert = isOpen;
  if (mainEl) mainEl.inert = isOpen;
  document.body.classList.toggle('modal-open', isOpen);
}

function updateStaleNotice() {
  if (!staleScanNotice) return;
  const isStale = Boolean(currentAnalysis && lastScannedKey && currentScanKey() !== lastScannedKey);
  staleScanNotice.hidden = !isStale;
  if (!analyzeBtn.disabled) {
    analyzeBtn.textContent = isStale ? 'Re-scan Draft' : 'Scan Tells, Bloat & Claims';
  }
  if (isStale) {
    gateBadge.className = 'pill amber';
    gateBadge.textContent = 'Out of date: re-scan';
    if (diffGateStatus) {
      diffGateStatus.className = 'pill amber';
      diffGateStatus.textContent = 'Out of date: re-scan';
    }
    const staleTitle = 'Draft or ground truth changed. Re-scan before exporting.';
    copyMdBtn.disabled = true;
    copyWordBtn.disabled = true;
    copyMdBtn.title = staleTitle;
    copyWordBtn.title = staleTitle;
    if (diffCopyMdBtn) { diffCopyMdBtn.disabled = true; diffCopyMdBtn.title = staleTitle; }
    if (diffCopyWordBtn) { diffCopyWordBtn.disabled = true; diffCopyWordBtn.title = staleTitle; }
  }
}

function loadSampleByKey(choice, autoScan = false) {
  if (!choice) return;
  if (clearUndoNotice) clearUndoNotice.hidden = true;
  lastClearedState = null;
  resetDraftState();
  if (choice === 'finding') {
    profileSelect.value = 'finding';
    draftInput.value = SAMPLE_FINDING;
    if (groundTruthInput) {
      groundTruthInput.value = SAMPLE_FINDING_GT;
      if (groundTruthBox) groundTruthBox.open = true;
    }
  } else if (choice === 'advisory') {
    profileSelect.value = 'finding';
    draftInput.value = SAMPLE_ADVISORY;
    if (groundTruthInput) {
      groundTruthInput.value = '';
      if (groundTruthBox) groundTruthBox.open = false;
    }
  } else if (choice === 'pr') {
    profileSelect.value = 'pr';
    draftInput.value = SAMPLE_PR;
    if (groundTruthInput) {
      groundTruthInput.value = SAMPLE_PR_DIFF;
      if (groundTruthBox) groundTruthBox.open = true;
    }
  }
  if (groundTruthFileName) groundTruthFileName.textContent = '';
  updateGroundTruthStatus();
  originalSnapshot = draftInput.value;
  updateWordCount();
  saveDraftToStorage();
  if (autoScan) {
    runAnalyze(false);
  }
}

function renderEmptyState(customMessage) {
  resultsArea.textContent = '';
  const box = document.createElement('div');
  box.className = 'empty-starter';
  const p = document.createElement('p');
  p.textContent = customMessage || 'Paste AI-generated text on the left and click "Scan Tells, Bloat & Claims", or start immediately with a sample:';
  box.appendChild(p);

  const row = document.createElement('div');
  row.className = 'starter-row';
  const starters = [
    { key: 'finding', label: 'Try Pentest Finding (IDOR)' },
    { key: 'advisory', label: 'Try Security Advisory' },
    { key: 'pr', label: 'Try PR Description' }
  ];
  for (const s of starters) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'starter-btn';
    btn.textContent = s.label;
    btn.addEventListener('click', () => loadSampleByKey(s.key, true));
    row.appendChild(btn);
  }
  box.appendChild(row);
  resultsArea.appendChild(box);
}

function resetDraftState() {
  currentAnalysis = null;
  lastReport = null;
  lastScannedKey = '';
  lastReplacementRanges = {};
  initialCounts = { tells: 0, bloat: 0 };
  activeHighlightText = '';
  activeHighlightRange = null;
  activeClaimId = '';
  hasManualFinalEdit = false;
  manualEditNotice.hidden = true;
  if (staleScanNotice) staleScanNotice.hidden = true;
  if (truncatedNotice) truncatedNotice.hidden = true;
  if (stageAUndoBar) stageAUndoBar.hidden = true;
  if (claimProgress) claimProgress.textContent = '';
  stageAUndoStack = [];
  dismissedStageA = [];
  answers = {};
  cardModes = {};
  cardEditText = {};
  cardKeepReason = {};
  collapsedClaimIds.clear();
  finalOutput.value = '';
  finalStats.textContent = '';
  diffOutputWrap.textContent = '';
  diffViewMode = 'auto';
  expandedDiffBlocks.clear();
  lastDiffSignature = '';
  renderEmptyState();
  gateBadge.className = 'pill fail';
  gateBadge.textContent = 'Not scanned';
  gateDetail.textContent = '';
  copyMdBtn.disabled = true;
  copyWordBtn.disabled = true;
  copyMdBtn.title = 'Scan a draft and resolve flagged items to unlock export';
  copyWordBtn.title = 'Scan a draft and resolve flagged items to unlock export';
  if (diffCopyMdBtn) {
    diffCopyMdBtn.disabled = true;
    diffCopyMdBtn.title = copyMdBtn.title;
  }
  if (diffCopyWordBtn) {
    diffCopyWordBtn.disabled = true;
    diffCopyWordBtn.title = copyWordBtn.title;
  }
  if (diffGateStatus) {
    diffGateStatus.className = 'pill fail';
    diffGateStatus.textContent = 'Not scanned';
  }
  if (diffErrorMsg) { diffErrorMsg.hidden = true; diffErrorMsg.textContent = ''; }
  if (diffModalStats) diffModalStats.textContent = '';
  if (diffBackdrop && !diffBackdrop.hidden) {
    diffBackdrop.hidden = true;
    setBackgroundInert(false);
  }
  updateReviewDiffButton();
  renderClarityBar(null);
  if (!analyzeBtn.disabled) analyzeBtn.textContent = 'Scan Tells, Bloat & Claims';
  renderBackdrop(false);
  renderFinalBackdrop(false);
  showError('');
  showWarning('');
}

function initTheme() {
  const saved = localStorage.getItem('answerable-theme');
  const preferredDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const theme = saved || (preferredDark ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', theme);
  themeBtn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
}

themeBtn.addEventListener('click', () => {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const next = isDark ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('answerable-theme', next);
  themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
});

function updateEnginePill(info) {
  if (!info) return;
  engineBtn.textContent = info.privacyLabel || '100% Local (Offline)';
  engineBtn.className = 'engine-pill ' + (info.isLocal ? 'local' : 'cloud');
}

const IS_STATIC_MODE =
  document.querySelector('meta[name="answerable-mode"]')?.getAttribute('content') === 'static';
let staticApiPromise = null;

function getStaticApi() {
  if (!staticApiPromise) {
    staticApiPromise = import('./static-api.js').then((m) => m.createStaticApi());
  }
  return staticApiPromise;
}

async function fetchJson(url, options) {
  const res = await fetch(url, options);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    throw new Error(data?.error || 'Request failed (HTTP ' + res.status + ')');
  }
  return data;
}

async function apiGetSettings() {
  if (IS_STATIC_MODE) {
    const api = await getStaticApi();
    return api.getSettings();
  }
  return fetchJson('/api/settings');
}

async function apiAnalyze(payload) {
  if (IS_STATIC_MODE) {
    const api = await getStaticApi();
    return api.analyze(payload);
  }
  return fetchJson('/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
}

async function apiRedactSecrets(payload) {
  if (IS_STATIC_MODE) {
    const api = await getStaticApi();
    return api.redactSecrets(payload);
  }
  return fetchJson('/api/redact-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
}

async function apiApplyStageA(payload) {
  if (IS_STATIC_MODE) {
    const api = await getStaticApi();
    return api.applyStageA(payload);
  }
  return fetchJson('/api/apply-stage-a', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
}

async function apiGate(payload) {
  if (IS_STATIC_MODE) {
    const api = await getStaticApi();
    return api.gate(payload);
  }
  return fetchJson('/api/gate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
}

function syncScroll() {
  editorBackdrop.scrollTop = draftInput.scrollTop;
  editorBackdrop.scrollLeft = draftInput.scrollLeft;
}

function syncFinalScroll() {
  finalBackdrop.scrollTop = finalOutput.scrollTop;
  finalBackdrop.scrollLeft = finalOutput.scrollLeft;
}

function applyHighlightRanges(textareaEl, backdropEl, text, passiveItems, activeItem, scrollToActive, syncFn) {
  backdropEl.textContent = '';
  if (!text) return;

  const ranges = [];
  for (const item of passiveItems) {
    if (typeof item.start === 'number' && typeof item.end === 'number') {
      if (item.end > item.start && (!activeItem || item.start !== activeItem.start || item.end !== activeItem.end)) {
        ranges.push({ start: item.start, end: item.end, cls: item.cls, active: false });
      }
      continue;
    }
    if (!item.text) continue;
    const idx = text.indexOf(item.text);
    if (idx !== -1 && (!activeItem || item.text !== activeItem.text)) {
      ranges.push({ start: idx, end: idx + item.text.length, cls: item.cls, active: false });
    }
  }
  if (activeItem) {
    if (typeof activeItem.start === 'number' && typeof activeItem.end === 'number') {
      if (activeItem.end > activeItem.start) {
        ranges.push({ start: activeItem.start, end: activeItem.end, cls: activeItem.cls, active: true });
      }
    } else if (activeItem.text) {
      const idx = text.indexOf(activeItem.text);
      if (idx !== -1) {
        ranges.push({ start: idx, end: idx + activeItem.text.length, cls: activeItem.cls, active: true });
      }
    }
  }

  ranges.sort((a, b) => a.start - b.start || (a.active ? -1 : 1));
  const cleanRanges = [];
  let cursor = 0;
  for (const r of ranges) {
    if (r.start >= cursor) {
      cleanRanges.push(r);
      cursor = r.end;
    } else if (r.active) {
      while (cleanRanges.length > 0 && cleanRanges[cleanRanges.length - 1].end > r.start) {
        cleanRanges.pop();
      }
      cleanRanges.push(r);
      cursor = r.end;
    }
  }

  let pos = 0;
  let activeMark = null;
  for (const r of cleanRanges) {
    if (r.start > pos) {
      backdropEl.appendChild(document.createTextNode(text.slice(pos, r.start)));
    }
    const mark = document.createElement('mark');
    mark.className = r.cls;
    mark.textContent = text.slice(r.start, r.end);
    backdropEl.appendChild(mark);
    if (r.active) activeMark = mark;
    pos = r.end;
  }
  if (pos < text.length) {
    backdropEl.appendChild(document.createTextNode(text.slice(pos)));
  }
  if (text.endsWith('\n')) {
    backdropEl.appendChild(document.createTextNode(' '));
  }

  syncFn();
  if (scrollToActive && activeMark) {
    const targetTop = Math.max(0, activeMark.offsetTop - textareaEl.clientHeight / 3);
    textareaEl.scrollTop = targetTop;
    syncFn();
  }
}

function renderBackdrop(scrollToActive = false) {
  const passiveItems = (currentAnalysis?.claims || []).map((c) => ({
    text: c.text,
    start: typeof c.offset === 'number' ? c.offset : undefined,
    end: typeof c.offset === 'number' ? c.offset + c.text.length : undefined,
    cls: 'hl-passive',
  }));
  const activeItem = activeHighlightRange
    ? { start: activeHighlightRange.start, end: activeHighlightRange.end, text: activeHighlightText, cls: 'hl-active' }
    : (activeHighlightText ? { text: activeHighlightText, cls: 'hl-active' } : null);
  applyHighlightRanges(draftInput, editorBackdrop, draftInput.value, passiveItems, activeItem, scrollToActive, syncScroll);
}

function renderFinalBackdrop(scrollToActive = false) {
  if (hasManualFinalEdit) {
    finalBackdrop.textContent = '';
    return;
  }
  const passiveItems = [];
  for (const [cid, range] of Object.entries(lastReplacementRanges)) {
    if (range && range.end > range.start && cid !== activeClaimId) {
      passiveItems.push({ start: range.start, end: range.end, text: range.text, cls: 'hl-changed-passive' });
    }
  }
  for (const c of (currentAnalysis?.claims || [])) {
    if (!(c.id in lastReplacementRanges) && c.id !== activeClaimId) {
      passiveItems.push({ text: c.text, cls: 'hl-passive' });
    }
  }

  let activeItem = null;
  if (activeClaimId && (activeClaimId in lastReplacementRanges)) {
    const range = lastReplacementRanges[activeClaimId];
    if (range && range.end > range.start) {
      activeItem = { start: range.start, end: range.end, text: range.text, cls: 'hl-changed-active' };
    }
  } else if (activeHighlightText) {
    activeItem = { text: activeHighlightText, cls: 'hl-active' };
  }

  applyHighlightRanges(finalOutput, finalBackdrop, finalOutput.value, passiveItems, activeItem, scrollToActive, syncFinalScroll);
}

function updateReviewDiffButton() {
  if (!reviewDiffBtn) return;
  const base = originalSnapshot || draftInput.value;
  const updated = finalOutput.value;
  if ((!base && !updated) || base === updated) {
    reviewDiffBtn.disabled = true;
    reviewDiffBtn.textContent = 'Review Diff';
    reviewDiffBtn.title = 'Apply a quick fix or edit a claim to review changes';
    return;
  }
  const { stats } = computeDiffBlocks(base, updated);
  reviewDiffBtn.disabled = false;
  reviewDiffBtn.textContent = 'Review Diff (' + stats.changedBlocks + ')';
  reviewDiffBtn.title = 'Review word-level changes in a larger view';
}

function renderDiffView() {
  diffOutputWrap.textContent = '';
  if (diffModalStats) diffModalStats.textContent = finalStats.textContent || '';
  const base = originalSnapshot || draftInput.value;
  const updated = finalOutput.value;

  if (!base && !updated) {
    const empty = document.createElement('div');
    empty.className = 'diff-empty';
    empty.textContent = 'No text to compare yet.';
    diffOutputWrap.appendChild(empty);
    return;
  }

  if (base === updated) {
    const empty = document.createElement('div');
    empty.className = 'diff-empty';
    empty.textContent = 'No changes yet. Apply a quick fix or edit a claim to see your diff.';
    diffOutputWrap.appendChild(empty);
    return;
  }

  const signature = base + '\0' + updated;
  if (signature !== lastDiffSignature) {
    lastDiffSignature = signature;
    expandedDiffBlocks.clear();
  }

  const { blocks, stats } = computeDiffBlocks(base, updated);
  const hasUnchanged = blocks.some((b) => b.kind === 'unchanged');
  const resolvedMode =
    diffViewMode === 'auto' ? (stats.unchangedLines > 3 ? 'changes' : 'full') : diffViewMode;

  const toolbar = document.createElement('div');
  toolbar.className = 'diff-toolbar';

  const summary = document.createElement('div');
  summary.className = 'diff-summary';
  summary.appendChild(
    document.createTextNode(
      stats.changedBlocks + (stats.changedBlocks === 1 ? ' change' : ' changes') + ' (',
    ),
  );
  const delStat = document.createElement('span');
  delStat.className = 'diff-stat-del';
  delStat.textContent = '-' + stats.deletedWords;
  summary.appendChild(delStat);
  summary.appendChild(document.createTextNode(', '));
  const addStat = document.createElement('span');
  addStat.className = 'diff-stat-add';
  addStat.textContent = '+' + stats.addedWords;
  summary.appendChild(addStat);
  summary.appendChild(document.createTextNode(' words)'));
  toolbar.appendChild(summary);

  if (hasUnchanged) {
    const toggle = document.createElement('div');
    toggle.className = 'diff-mode-toggle';

    const changesBtn = document.createElement('button');
    changesBtn.type = 'button';
    changesBtn.className = 'diff-mode-btn' + (resolvedMode === 'changes' ? ' active' : '');
    changesBtn.setAttribute('aria-pressed', String(resolvedMode === 'changes'));
    changesBtn.textContent = 'Changes only';
    changesBtn.addEventListener('click', () => {
      diffViewMode = 'changes';
      expandedDiffBlocks.clear();
      renderDiffView();
      diffOutputWrap.querySelector('.diff-mode-btn')?.focus();
    });

    const fullBtn = document.createElement('button');
    fullBtn.type = 'button';
    fullBtn.className = 'diff-mode-btn' + (resolvedMode === 'full' ? ' active' : '');
    fullBtn.setAttribute('aria-pressed', String(resolvedMode === 'full'));
    fullBtn.textContent = 'Full text';
    fullBtn.addEventListener('click', () => {
      diffViewMode = 'full';
      renderDiffView();
      const buttons = diffOutputWrap.querySelectorAll('.diff-mode-btn');
      if (buttons[1]) buttons[1].focus();
    });

    toggle.appendChild(changesBtn);
    toggle.appendChild(fullBtn);
    toolbar.appendChild(toggle);
  }

  diffOutputWrap.appendChild(toolbar);

  const body = document.createElement('div');
  body.className = 'diff-body';

  blocks.forEach((block, idx) => {
    if (block.kind === 'changed') {
      const hunk = document.createElement('div');
      hunk.className = 'diff-hunk';
      for (const part of block.parts) {
        if (part.type === 'same') {
          hunk.appendChild(document.createTextNode(part.text));
        } else {
          const el = document.createElement(part.type === 'del' ? 'del' : 'ins');
          el.className = part.type === 'del' ? 'diff-del' : 'diff-add';
          const cue = document.createElement('span');
          cue.className = 'sr-only';
          cue.textContent = part.type === 'del' ? 'removed: ' : 'added: ';
          el.appendChild(cue);
          el.appendChild(document.createTextNode(part.text));
          hunk.appendChild(el);
        }
      }
      body.appendChild(hunk);
      return;
    }

    if (resolvedMode === 'full' || expandedDiffBlocks.has(idx)) {
      const unchanged = document.createElement('div');
      unchanged.className = 'diff-unchanged';
      unchanged.setAttribute('data-diff-block', String(idx));
      unchanged.tabIndex = -1;
      unchanged.textContent = block.text;
      body.appendChild(unchanged);
    } else {
      const expandBtn = document.createElement('button');
      expandBtn.type = 'button';
      expandBtn.className = 'diff-collapsed-btn';
      expandBtn.textContent =
        'Show ' + block.lineCount + (block.lineCount === 1 ? ' unchanged line' : ' unchanged lines');
      expandBtn.addEventListener('click', () => {
        expandedDiffBlocks.add(idx);
        renderDiffView();
        diffOutputWrap.querySelector('[data-diff-block="' + idx + '"]')?.focus();
      });
      body.appendChild(expandBtn);
    }
  });

  diffOutputWrap.appendChild(body);
}

function scheduleUpdateReviewDiffButton() {
  clearTimeout(diffStatsTimer);
  diffStatsTimer = setTimeout(updateReviewDiffButton, 150);
}

function updateFinalStats(debounceDiff = false) {
  const origWords = countWords(originalSnapshot || draftInput.value);
  const finalWords = countWords(finalOutput.value);
  if (!origWords) {
    finalStats.textContent = '';
    if (diffModalStats) diffModalStats.textContent = '';
    updateReviewDiffButton();
    return;
  }
  const delta = finalWords - origWords;
  const pct = Math.round((Math.abs(delta) / origWords) * 100);
  const suffix = delta < 0 ? ' (' + pct + '% shorter)' : (delta > 0 ? ' (+' + pct + '%)' : '');
  const origSec = Math.max(5, Math.round((origWords / 220) * 60));
  const finalSec = finalWords > 0 ? Math.max(5, Math.round((finalWords / 220) * 60)) : 0;
  const readNote = origSec !== finalSec ? ' | ' + formatReadingTime(origSec) + ' -> ' + formatReadingTime(finalSec) + ' read' : '';
  finalStats.textContent = origWords + ' -> ' + finalWords + ' words' + suffix + readNote;
  if (diffModalStats) diffModalStats.textContent = finalStats.textContent;
  if (debounceDiff) scheduleUpdateReviewDiffButton();
  else updateReviewDiffButton();
}

function setActiveHighlight(text, scrollToActive = false, claimId = '', offset = undefined, length = undefined) {
  activeHighlightText = text || '';
  activeClaimId = claimId || '';
  if (typeof offset === 'number' && typeof length === 'number' && length > 0) {
    activeHighlightRange = { start: offset, end: offset + length };
  } else {
    activeHighlightRange = null;
  }
  renderBackdrop(scrollToActive);
  renderFinalBackdrop(scrollToActive);
}

function updateWordCount() {
  wordStats.textContent = countWords(draftInput.value) + ' words';
  renderBackdrop(false);
}

draftInput.addEventListener('input', () => {
  if (clearUndoNotice && draftInput.value.trim()) {
    clearUndoNotice.hidden = true;
    lastClearedState = null;
  }
  updateWordCount();
  updateStaleNotice();
  scheduleSaveDraft();
});
profileSelect.addEventListener('change', () => {
  updateStaleNotice();
  scheduleSaveDraft();
});
modeSelect.addEventListener('change', () => {
  updateStaleNotice();
  scheduleSaveDraft();
});
if (groundTruthInput) {
  groundTruthInput.addEventListener('input', () => {
    updateGroundTruthStatus();
    updateStaleNotice();
    scheduleSaveDraft();
  });
}
if (loadGroundTruthFileBtn && groundTruthFile) {
  loadGroundTruthFileBtn.addEventListener('click', () => {
    groundTruthFile.click();
  });
  groundTruthFile.addEventListener('change', async () => {
    const files = groundTruthFile.files ? Array.from(groundTruthFile.files) : [];
    if (files.length === 0) return;
    const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
    if (totalBytes > MAX_GROUND_TRUTH_FILE_BYTES) {
      showError('Selected evidence file(s) exceed 4.5 MB combined limit. Export only the relevant requests/items.');
      groundTruthFile.value = '';
      return;
    }
    try {
      const contents = [];
      for (const file of files) {
        const text = await file.text();
        if (text.trim()) contents.push(text);
      }
      if (groundTruthInput) groundTruthInput.value = contents.join('\n\n');
      if (groundTruthBox) groundTruthBox.open = true;
      if (groundTruthFileName) {
        if (files.length === 1) {
          groundTruthFileName.textContent = files[0].name;
        } else {
          const shown = files.slice(0, 3).map((f) => f.name).join(', ');
          const extra = files.length > 3 ? ', +' + (files.length - 3) + ' more' : '';
          groundTruthFileName.textContent = files.length + ' files (' + shown + extra + ')';
        }
      }
      showError('');
      updateGroundTruthStatus();
      updateStaleNotice();
    } catch {
      showError('Could not read the selected evidence file(s).');
    } finally {
      groundTruthFile.value = '';
    }
  });
}
for (const el of [scopeDomains, scopeCidrs, scopeForbidden]) {
  if (el) {
    el.addEventListener('input', () => {
      updateScopeStatus();
      updateStaleNotice();
    });
  }
}
if (policySelect) {
  policySelect.addEventListener('change', () => {
    if (policySelect.value !== 'custom' && policyFileName) {
      policyFileName.textContent = '';
    }
    updateScopeStatus();
    updateStaleNotice();
  });
}
if (loadPolicyFileBtn && policyFile) {
  loadPolicyFileBtn.addEventListener('click', () => {
    policyFile.click();
  });
  policyFile.addEventListener('change', async () => {
    const file = policyFile.files && policyFile.files[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      showError('Policy JSON file exceeds 512 KB limit.');
      policyFile.value = '';
      return;
    }
    try {
      const parsed = JSON.parse(await file.text());
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        showError('Firm policy JSON must be a JSON object.');
        return;
      }
      customPolicy = parsed;
      if (policySelect) {
        let customOpt = policySelect.querySelector('option[value="custom"]');
        if (!customOpt) {
          customOpt = document.createElement('option');
          customOpt.value = 'custom';
          policySelect.appendChild(customOpt);
        }
        customOpt.textContent = 'Custom: ' + (typeof parsed.name === 'string' && parsed.name.trim() ? parsed.name.trim() : file.name);
        policySelect.value = 'custom';
      }
      if (scopeBox) scopeBox.open = true;
      if (policyFileName) policyFileName.textContent = file.name;
      showError('');
      updateScopeStatus();
      updateStaleNotice();
    } catch {
      showError('Could not parse the selected firm policy JSON file.');
    } finally {
      policyFile.value = '';
    }
  });
}
draftInput.addEventListener('scroll', syncScroll);
finalOutput.addEventListener('input', () => {
  hasManualFinalEdit = true;
  manualEditNotice.hidden = false;
  updateFinalStats(true);
  renderFinalBackdrop(false);
  if (diffBackdrop && !diffBackdrop.hidden) renderDiffView();
  scheduleEvaluateGate();
});
finalOutput.addEventListener('scroll', syncFinalScroll);
if (typeof ResizeObserver !== 'undefined') {
  new ResizeObserver(() => { syncScroll(); syncFinalScroll(); }).observe(draftInput);
  new ResizeObserver(() => syncFinalScroll()).observe(finalOutput);
}

draftInput.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
    e.preventDefault();
    runAnalyze(false);
  }
});

clearBtn.addEventListener('click', () => {
  const prevDraft = draftInput.value;
  const prevGt = groundTruthInput ? groundTruthInput.value : '';
  if (prevDraft.trim() || prevGt.trim()) {
    lastClearedState = {
      draft: prevDraft,
      groundTruth: prevGt,
      profile: profileSelect.value,
      mode: modeSelect.value
    };
    if (clearUndoNotice) clearUndoNotice.hidden = false;
  }
  draftInput.value = '';
  if (groundTruthInput) groundTruthInput.value = '';
  if (groundTruthFileName) groundTruthFileName.textContent = '';
  updateGroundTruthStatus();
  originalSnapshot = '';
  clearSavedDraft();
  updateWordCount();
  resetDraftState();
});

if (undoClearBtn) {
  undoClearBtn.addEventListener('click', () => {
    if (!lastClearedState) return;
    draftInput.value = lastClearedState.draft;
    if (groundTruthInput) {
      groundTruthInput.value = lastClearedState.groundTruth;
      if (groundTruthBox && lastClearedState.groundTruth.trim()) groundTruthBox.open = true;
    }
    profileSelect.value = lastClearedState.profile;
    modeSelect.value = lastClearedState.mode;
    originalSnapshot = lastClearedState.draft;
    lastClearedState = null;
    if (clearUndoNotice) clearUndoNotice.hidden = true;
    updateGroundTruthStatus();
    updateWordCount();
    saveDraftToStorage();
  });
}

if (rescanBtn) {
  rescanBtn.addEventListener('click', () => runAnalyze(false));
}

sampleSelect.addEventListener('change', () => {
  const choice = sampleSelect.value;
  if (!choice) return;
  loadSampleByKey(choice, true);
  sampleSelect.value = '';
});

if (showAllClaimsBtn) {
  showAllClaimsBtn.addEventListener('click', () => {
    modeSelect.value = 'strict';
    runAnalyze(false);
  });
}

if (stageAUndoBtn) {
  stageAUndoBtn.addEventListener('click', async () => {
    if (stageAUndoStack.length === 0) return;
    draftInput.value = stageAUndoStack.pop();
    hasManualFinalEdit = false;
    manualEditNotice.hidden = true;
    updateWordCount();
    saveDraftToStorage();
    await runAnalyze(true);
  });
}

if (shortcutsBtn && shortcutsBar) {
  shortcutsBtn.addEventListener('click', () => {
    const nextHidden = !shortcutsBar.hidden;
    shortcutsBar.hidden = nextHidden;
    shortcutsBtn.setAttribute('aria-expanded', String(!nextHidden));
  });
}

if (compactTabs && mainEl) {
  for (const btn of compactTabs.querySelectorAll('.compact-tab-btn')) {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.compactTab || 'draft';
      mainEl.dataset.compactTab = tab;
      for (const other of compactTabs.querySelectorAll('.compact-tab-btn')) {
        const active = other === btn;
        other.classList.toggle('active', active);
        other.setAttribute('aria-pressed', String(active));
      }
    });
  }
}

resetFinalBtn.addEventListener('click', () => {
  hasManualFinalEdit = false;
  manualEditNotice.hidden = true;
  evaluateGate(false);
});

function openDiffModal() {
  lastFocusedBeforeModal = document.activeElement;
  if (diffErrorMsg) { diffErrorMsg.hidden = true; diffErrorMsg.textContent = ''; }
  renderDiffView();
  diffBackdrop.hidden = false;
  setBackgroundInert(true);
  closeDiffBtn.focus();
}

function closeDiffModal() {
  diffBackdrop.hidden = true;
  setBackgroundInert(false);
  const target = lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function'
    ? lastFocusedBeforeModal
    : reviewDiffBtn;
  lastFocusedBeforeModal = null;
  target.focus();
}

reviewDiffBtn.addEventListener('click', openDiffModal);
closeDiffBtn.addEventListener('click', closeDiffModal);
diffBackdrop.addEventListener('click', (e) => {
  if (e.target === diffBackdrop) closeDiffModal();
});

async function runAnalyze(preserveInitial = false) {
  const text = draftInput.value;
  if (!text.trim()) {
    showError('Paste a draft first before scanning.');
    return;
  }
  const prevAnswers = { ...answers };
  const prevModes = { ...cardModes };
  const prevEditText = { ...cardEditText };
  const prevKeepReason = { ...cardKeepReason };
  const prevCollapsed = new Set(collapsedClaimIds);
  const hadSnapshot = Boolean(originalSnapshot);
  if (!preserveInitial) {
    if (!hadSnapshot) {
      originalSnapshot = text;
    }
    hasManualFinalEdit = false;
    manualEditNotice.hidden = true;
  }
  showError('');
  analyzeBtn.disabled = true;
  analyzeBtn.textContent = 'Scanning...';

  try {
    const data = await apiAnalyze({
      text,
      profile: profileSelect.value,
      mode: modeSelect.value,
      groundTruth: groundTruthInput ? groundTruthInput.value : '',
      scope: getScopePayload(),
      policy: getPolicyPayload(),
      dismissedStageA
    });
    currentAnalysis = data;
    updateGroundTruthStatus(data.evidenceSummary || '');
    lastScannedKey = currentScanKey();
    if (staleScanNotice) staleScanNotice.hidden = true;
    // Migrate previously defended claim answers when claim IDs or exact text still match.
    const nextAnswers = {};
    const nextModes = {};
    const nextEditText = {};
    const nextKeepReason = {};
    const nextCollapsed = new Set();
    for (const c of (data.claims || [])) {
      if (prevAnswers[c.id]) nextAnswers[c.id] = prevAnswers[c.id];
      if (prevModes[c.id]) nextModes[c.id] = prevModes[c.id];
      if (c.id in prevEditText) nextEditText[c.id] = prevEditText[c.id];
      if (c.id in prevKeepReason) nextKeepReason[c.id] = prevKeepReason[c.id];
      if (prevCollapsed.has(c.id)) nextCollapsed.add(c.id);
    }
    answers = nextAnswers;
    cardModes = nextModes;
    cardEditText = nextEditText;
    cardKeepReason = nextKeepReason;
    collapsedClaimIds = nextCollapsed;

    if (truncatedNotice && truncatedNoticeText) {
      const hiddenCount = data.truncatedClaims || 0;
      if (hiddenCount > 0) {
        const shown = (data.claims || []).length;
        truncatedNoticeText.textContent = 'Showing ' + shown + ' of ' + (shown + hiddenCount) + ' claims (' + hiddenCount + ' hidden by current mode).';
        truncatedNotice.hidden = false;
      } else {
        truncatedNotice.hidden = true;
      }
    }
    renderClarityBar(data.clarity?.metrics || null);
    if (data.engineInfo) updateEnginePill(data.engineInfo);
    showWarning(data.llmWarning || '');
    if (!preserveInitial) {
      initialCounts = { tells: currentAnalysis.tells.length, bloat: currentAnalysis.bloat.length };
    }
    const firstClaim = currentAnalysis.claims[0];
    activeHighlightText = firstClaim?.text || '';
    activeHighlightRange = firstClaim && typeof firstClaim.offset === 'number'
      ? { start: firstClaim.offset, end: firstClaim.offset + firstClaim.text.length }
      : null;
    activeClaimId = firstClaim?.id || '';
    await evaluateGate(false);
    renderResults();
    renderBackdrop(false);
    renderFinalBackdrop(false);
    if (diffBackdrop && !diffBackdrop.hidden) renderDiffView();
  } catch (err) {
    showError(err instanceof Error ? err.message : 'Scan failed.');
  } finally {
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = 'Scan Tells, Bloat & Claims';
  }
}

analyzeBtn.addEventListener('click', () => runAnalyze(false));

function renderResults() {
  resultsArea.textContent = '';
  if (!currentAnalysis) return;

  // Scope, Cross-Client NDA Leak & Secret Redaction Card (blocks export until cleared)
  const scopeFindings = currentAnalysis.scopeFindings || [];
  if (scopeFindings.length > 0) {
    const sCard = document.createElement('div');
    sCard.className = 'card danger';

    const sHeader = document.createElement('div');
    sHeader.className = 'panel-header';
    const sTitle = document.createElement('strong');
    sTitle.textContent = 'Scope & Secret Guard: ' + scopeFindings.length + ' critical/high issue' + (scopeFindings.length === 1 ? '' : 's') + ' (blocks export)';
    sHeader.appendChild(sTitle);

    const hasRedactable = scopeFindings.some((f) => f.canRedact);
    if (hasRedactable) {
      const redactAllBtn = document.createElement('button');
      redactAllBtn.type = 'button';
      redactAllBtn.className = 'mini-btn';
      redactAllBtn.textContent = 'Redact All Secrets';
      redactAllBtn.addEventListener('click', async () => {
        try {
          const prevDraft = draftInput.value;
          const res = await apiRedactSecrets({
            text: prevDraft,
            profile: profileSelect.value,
            scope: getScopePayload(),
          });
          if (res.text !== prevDraft) stageAUndoStack.push(prevDraft);
          draftInput.value = res.text;
          hasManualFinalEdit = false;
          manualEditNotice.hidden = true;
          updateWordCount();
          saveDraftToStorage();
          await runAnalyze(true);
        } catch (err) {
          showError(err instanceof Error ? err.message : 'Failed to redact secrets.');
        }
      });
      sHeader.appendChild(redactAllBtn);
    }
    sCard.appendChild(sHeader);

    const sList = document.createElement('ul');
    sList.className = 'flag-list';
    for (const f of scopeFindings) {
      const li = document.createElement('li');
      li.className = 'flag-row';
      li.addEventListener('mouseenter', () => setActiveHighlight(f.match, false, '', f.offset, f.length));
      li.addEventListener('click', () => setActiveHighlight(f.match, true, '', f.offset, f.length));

      const span = document.createElement('span');
      const tag = f.category === 'cross_client_leak'
        ? 'NDA Leak'
        : (f.category === 'unredacted_secret' ? 'Secret' : 'Out of Scope');
      span.textContent = '[' + tag + ' L' + f.line + '] ' + f.redactedPreview + ' : ' + f.message;
      li.appendChild(span);

      if (f.canRedact) {
        const actions = document.createElement('div');
        actions.className = 'flag-row-actions';
        const rBtn = document.createElement('button');
        rBtn.type = 'button';
        rBtn.className = 'mini-btn';
        rBtn.textContent = 'Redact';
        rBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          try {
            const prevDraft = draftInput.value;
            const res = await apiRedactSecrets({
              text: prevDraft,
              profile: profileSelect.value,
              scope: getScopePayload(),
              onlyId: f.id,
            });
            if (res.text !== prevDraft) stageAUndoStack.push(prevDraft);
            draftInput.value = res.text;
            hasManualFinalEdit = false;
            manualEditNotice.hidden = true;
            updateWordCount();
            saveDraftToStorage();
            await runAnalyze(true);
          } catch (err) {
            showError(err instanceof Error ? err.message : 'Failed to redact secret.');
          }
        });
        actions.appendChild(rBtn);
        li.appendChild(actions);
      }
      sList.appendChild(li);
    }
    sCard.appendChild(sList);
    resultsArea.appendChild(sCard);
  }

  const policyViolations = currentAnalysis.policyViolations || [];
  if (policyViolations.length > 0) {
    const pCard = document.createElement('div');
    pCard.className = 'card danger';

    const pHeader = document.createElement('div');
    pHeader.className = 'panel-header';
    const pTitle = document.createElement('strong');
    const policyLabel = (getPolicyPayload() && getPolicyPayload().name) ? getPolicyPayload().name : 'Firm Policy';
    pTitle.textContent = policyLabel + ': ' + policyViolations.length + ' violation' + (policyViolations.length === 1 ? '' : 's') + ' (blocks export)';
    pHeader.appendChild(pTitle);
    pCard.appendChild(pHeader);

    const pList = document.createElement('ul');
    pList.className = 'flag-list';
    for (const pv of policyViolations) {
      const li = document.createElement('li');
      li.className = 'flag-row';
      if (typeof pv.offset === 'number' && pv.match) {
        li.addEventListener('mouseenter', () => setActiveHighlight(pv.match, false, '', pv.offset, pv.match.length));
        li.addEventListener('click', () => setActiveHighlight(pv.match, true, '', pv.offset, pv.match.length));
      }
      const span = document.createElement('span');
      const lineTag = typeof pv.line === 'number' ? ' L' + pv.line : '';
      span.textContent = '[' + pv.ruleId + lineTag + '] ' + pv.message;
      li.appendChild(span);
      pList.appendChild(li);
    }
    pCard.appendChild(pList);
    resultsArea.appendChild(pCard);
  }

  // AI Tells & Bloat Card (per-item Fix/Cut + Dismiss + Fix All)
  if (stageAUndoBar) {
    stageAUndoBar.hidden = !(currentAnalysis.tells.length === 0 && currentAnalysis.bloat.length === 0 && stageAUndoStack.length > 0);
  }
  if (currentAnalysis.tells.length > 0 || currentAnalysis.bloat.length > 0) {
    const card = document.createElement('div');
    card.className = 'card amber';

    const headerRow = document.createElement('div');
    headerRow.className = 'panel-header';
    const title = document.createElement('strong');
    title.textContent = 'AI Tells & Bloat: ' + currentAnalysis.tells.length + ' tells & ' + currentAnalysis.bloat.length + ' bloat blocks (' + currentAnalysis.bloatPercent + '% padding)';
    headerRow.appendChild(title);

    const headerBtns = document.createElement('div');
    headerBtns.className = 'btn-group';
    if (stageAUndoStack.length > 0) {
      const undoBtn = document.createElement('button');
      undoBtn.type = 'button';
      undoBtn.className = 'mini-btn';
      undoBtn.textContent = 'Undo';
      undoBtn.addEventListener('click', async () => {
        draftInput.value = stageAUndoStack.pop();
        hasManualFinalEdit = false;
        manualEditNotice.hidden = true;
        updateWordCount();
        saveDraftToStorage();
        await runAnalyze(true);
      });
      headerBtns.appendChild(undoBtn);
    }
    if (currentAnalysis.tells.length > 0 || currentAnalysis.bloat.length > 0) {
      const fixAllBtn = document.createElement('button');
      fixAllBtn.type = 'button';
      fixAllBtn.className = 'mini-btn';
      fixAllBtn.textContent = 'Fix All';
      fixAllBtn.addEventListener('click', async () => {
        try {
          const prevDraft = draftInput.value;
          const data = await apiApplyStageA({
            text: draftInput.value,
            profile: profileSelect.value,
            dismissedStageA
          });
          if (data.text !== prevDraft) stageAUndoStack.push(prevDraft);
          draftInput.value = data.text;
          hasManualFinalEdit = false;
          manualEditNotice.hidden = true;
          updateWordCount();
          saveDraftToStorage();
          await runAnalyze(true);
        } catch (err) {
          showError(err instanceof Error ? err.message : 'Failed to apply fixes.');
        }
      });
      headerBtns.appendChild(fixAllBtn);
    }
    headerRow.appendChild(headerBtns);
    card.appendChild(headerRow);

    if (currentAnalysis.tells.length > 0 || currentAnalysis.bloat.length > 0) {
      const ul = document.createElement('ul');
      ul.className = 'flag-list';

      const appendFlagRow = (labelText, highlightText, key, onlyMatch) => {
        const li = document.createElement('li');
        li.className = 'flag-row';
        const hlLen = onlyMatch.kind === 'bloat' && onlyMatch.sentence ? onlyMatch.sentence.length : (onlyMatch.match ? onlyMatch.match.length : undefined);
        const hlOff = onlyMatch.kind === 'bloat' ? undefined : onlyMatch.offset;
        li.addEventListener('mouseenter', () => setActiveHighlight(highlightText, false, '', hlOff, hlLen));
        li.addEventListener('click', () => setActiveHighlight(highlightText, true, '', hlOff, hlLen));

        const textSpan = document.createElement('span');
        textSpan.textContent = labelText;
        li.appendChild(textSpan);

        const actions = document.createElement('div');
        actions.className = 'flag-row-actions';

        const fixOne = document.createElement('button');
        fixOne.type = 'button';
        fixOne.className = 'mini-btn';
        fixOne.textContent = onlyMatch.suggestion ? 'Use "' + onlyMatch.suggestion + '"' : 'Cut';
        fixOne.addEventListener('click', async (e) => {
          e.stopPropagation();
          try {
            const prevDraft = draftInput.value;
            const data = await apiApplyStageA({
              text: draftInput.value,
              profile: profileSelect.value,
              onlyMatch
            });
            if (data.text !== prevDraft) stageAUndoStack.push(prevDraft);
            draftInput.value = data.text;
            hasManualFinalEdit = false;
            manualEditNotice.hidden = true;
            updateWordCount();
            saveDraftToStorage();
            await runAnalyze(true);
          } catch (err) {
            showError(err instanceof Error ? err.message : 'Failed to fix item.');
          }
        });
        actions.appendChild(fixOne);

        const dismissBtn = document.createElement('button');
        dismissBtn.type = 'button';
        dismissBtn.className = 'mini-btn';
        dismissBtn.textContent = 'Dismiss';
        dismissBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          dismissedStageA.push(key);
          await runAnalyze(true);
        });
        actions.appendChild(dismissBtn);

        li.appendChild(actions);
        ul.appendChild(li);
      };

      for (const b of currentAnalysis.bloat) {
        appendFlagRow(
          '[Bloat] "' + b.match + '" : ' + b.message,
          b.sentence,
          stageAKeyForBloat(b),
          { kind: 'bloat', match: b.match, sentence: b.sentence, offset: b.offset },
        );
      }
      for (const t of currentAnalysis.tells.slice(0, 10)) {
        appendFlagRow(
          '[' + t.category + '] "' + t.match + '" : ' + t.message,
          t.match,
          stageAKeyForTell(t),
          { kind: 'tell', match: t.match, suggestion: t.suggestion, offset: t.offset },
        );
      }
      card.appendChild(ul);
      if (currentAnalysis.tells.length > 10) {
        const moreNote = document.createElement('div');
        moreNote.className = 'meta';
        moreNote.textContent = 'Showing 10 of ' + currentAnalysis.tells.length + ' AI tells. Use Fix All or resolve items above to view the rest.';
        card.appendChild(moreNote);
      }
    }

    resultsArea.appendChild(card);
  }

  // Advisory Clarity & Conciseness Card (Run-ons, Dense Paragraphs, Abstract Fog, Redundant Echo)
  const clarityIssues = currentAnalysis.clarity?.issues || [];
  if (clarityIssues.length > 0) {
    const cCard = document.createElement('div');
    cCard.className = 'card advisory';
    const cHeader = document.createElement('div');
    cHeader.className = 'panel-header';
    const cTitle = document.createElement('strong');
    cTitle.textContent = 'Clarity & Conciseness: ' + clarityIssues.length + ' structural note' + (clarityIssues.length === 1 ? '' : 's') + ' (advisory)';
    cHeader.appendChild(cTitle);
    cCard.appendChild(cHeader);

    const cList = document.createElement('ul');
    cList.className = 'flag-list';
    const labelMap = {
      'clarity.RunOnSentence': 'Run-on',
      'clarity.DenseParagraph': 'Dense paragraph',
      'clarity.AbstractFog': 'Abstract fog',
      'clarity.RedundantEcho': 'Redundant echo'
    };

    for (const issue of clarityIssues) {
      const li = document.createElement('li');
      li.className = 'flag-row';
      li.addEventListener('mouseenter', () => setActiveHighlight(issue.sentence, false));
      li.addEventListener('click', () => setActiveHighlight(issue.sentence, true));

      const span = document.createElement('span');
      const tag = labelMap[issue.rule] || 'Clarity';
      span.textContent = '[' + tag + '] "' + issue.match + '" : ' + issue.message;
      li.appendChild(span);

      const actions = document.createElement('div');
      actions.className = 'flag-row-actions';

      if (issue.canCut) {
        const cutBtn = document.createElement('button');
        cutBtn.type = 'button';
        cutBtn.className = 'mini-btn';
        cutBtn.textContent = 'Cut';
        cutBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          try {
            stageAUndoStack.push(draftInput.value);
            const data = await apiApplyStageA({
              text: draftInput.value,
              profile: profileSelect.value,
              onlyMatch: { kind: 'clarity', match: issue.match, sentence: issue.sentence, offset: issue.offset }
            });
            draftInput.value = data.text;
            hasManualFinalEdit = false;
            manualEditNotice.hidden = true;
            updateWordCount();
            saveDraftToStorage();
            await runAnalyze(true);
          } catch (err) {
            showError(err instanceof Error ? err.message : 'Failed to cut sentence.');
          }
        });
        actions.appendChild(cutBtn);
      }

      const dismissBtn = document.createElement('button');
      dismissBtn.type = 'button';
      dismissBtn.className = 'mini-btn';
      dismissBtn.textContent = 'Dismiss';
      dismissBtn.addEventListener('click', async (e) => {
        e.stopPropagation();
        dismissedStageA.push(clarityKeyForIssue(issue));
        await runAnalyze(true);
      });
      actions.appendChild(dismissBtn);

      li.appendChild(actions);
      cList.appendChild(li);
    }

    cCard.appendChild(cList);
    resultsArea.appendChild(cCard);
  }

  // Claim Defense Cards (3-mode: Edit sentence | Keep as-is | Cut sentence)
  const totalClaims = currentAnalysis.claims.length;
  for (let idx = 0; idx < totalClaims; idx += 1) {
    const claim = currentAnalysis.claims[idx];
    if (!cardModes[claim.id]) cardModes[claim.id] = 'none';
    if (!(claim.id in cardEditText)) cardEditText[claim.id] = claim.text;
    if (!(claim.id in cardKeepReason)) cardKeepReason[claim.id] = '';

    const st = lastReport?.claimStatuses?.[claim.id];
    const ans = answers[claim.id];
    const isResolved = Boolean(st?.valid);
    const isUnverifiedWaiver = isResolved && ans && ans.resolution === 'waived' && (ans.answer || '').trim().length < 4;
    const isCollapsed = isResolved && collapsedClaimIds.has(claim.id);

    const card = document.createElement('div');
    card.setAttribute('data-claim-card', claim.id);
    card.tabIndex = -1;
    card.className =
      'card ' +
      (isResolved ? 'resolved' : 'cobalt') +
      (isCollapsed ? ' collapsed' : '') +
      (activeClaimId === claim.id ? ' active-card' : '');
    const highlightThis = (scroll) => {
      for (const el of resultsArea.querySelectorAll('.card.active-card')) {
        el.classList.remove('active-card');
      }
      card.classList.add('active-card');
      setActiveHighlight(claim.text, scroll, claim.id, claim.offset, claim.text.length);
    };
    card.addEventListener('mouseenter', () => highlightThis(false));
    card.addEventListener('focusin', () => highlightThis(true));
    card.addEventListener('click', () => highlightThis(true));

    const metaRow = document.createElement('div');
    metaRow.className = 'card-meta';
    const label = document.createElement('span');
    label.textContent = 'Claim ' + (idx + 1) + ' of ' + totalClaims;
    const badges = document.createElement('div');
    badges.className = 'card-meta-badges';
    if (claim.groundTruthMismatch || claim.diffMismatch) {
      const mm = document.createElement('span');
      mm.className = 'pill mismatch';
      if (Array.isArray(claim.missingEntities) && claim.missingEntities.length > 0) {
        const preview = claim.missingEntities.slice(0, 2).join(', ');
        mm.textContent = 'Mismatch: ' + (preview.length > 42 ? preview.slice(0, 40) + '...' : preview);
        mm.title = claim.missingEntities.join('\n');
      } else {
        mm.textContent = 'Not in ground truth';
      }
      badges.appendChild(mm);
    }
    const status = document.createElement('span');
    status.setAttribute('data-status-for', claim.id);
    if (isUnverifiedWaiver) {
      status.className = 'pill amber';
      status.textContent = 'Waived (unverified)';
    } else {
      status.className = 'pill ' + (isResolved ? 'pass' : 'amber');
      status.textContent = isResolved ? 'Answered' : 'Needs answer';
    }
    badges.appendChild(status);
    if (isResolved) {
      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = 'mini-btn';
      toggleBtn.textContent = isCollapsed ? 'Expand' : 'Collapse';
      toggleBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (collapsedClaimIds.has(claim.id)) collapsedClaimIds.delete(claim.id);
        else collapsedClaimIds.add(claim.id);
        renderResults();
      });
      badges.appendChild(toggleBtn);
    }
    metaRow.appendChild(label);
    metaRow.appendChild(badges);
    card.appendChild(metaRow);

    if (isCollapsed) {
      const summary = document.createElement('div');
      summary.className = 'meta';
      const actionLabel = ans?.resolution === 'softened' ? 'Cut' : (ans?.resolution === 'waived' ? 'Kept' : 'Edited');
      summary.textContent = actionLabel + ': "' + claim.text.slice(0, 85) + (claim.text.length > 85 ? '...' : '') + '"';
      card.appendChild(summary);
      resultsArea.appendChild(card);
      continue;
    }

    const q = document.createElement('strong');
    q.textContent = claim.question;
    card.appendChild(q);

    const excerpt = document.createElement('div');
    excerpt.className = 'excerpt-box';
    excerpt.textContent = '"' + claim.text + '"';
    card.appendChild(excerpt);

    const modeRow = document.createElement('div');
    modeRow.className = 'suggestions';
    const modeDefs = [
      { key: 'edit', label: 'Edit sentence' },
      { key: 'keep', label: 'Keep as-is' },
      { key: 'cut', label: 'Cut sentence' }
    ];
    const mode = cardModes[claim.id];
    for (const m of modeDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip' + (mode === m.key ? ' active' : '');
      btn.setAttribute('aria-pressed', String(mode === m.key));
      btn.textContent = m.label;
      btn.addEventListener('click', () => {
        cardModes[claim.id] = m.key;
        collapsedClaimIds.delete(claim.id);
        activeClaimId = claim.id;
        activeHighlightText = claim.text;
        activeHighlightRange = typeof claim.offset === 'number'
          ? { start: claim.offset, end: claim.offset + claim.text.length }
          : null;
        if (m.key === 'edit') {
          const val = (cardEditText[claim.id] || claim.text).trim();
          answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: val, updatedText: val };
        } else if (m.key === 'keep') {
          const reason = (cardKeepReason[claim.id] || '').trim();
          answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'waived', answer: reason, updatedText: '' };
        } else if (m.key === 'cut') {
          answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'softened', answer: 'cut', updatedText: '' };
          collapsedClaimIds.add(claim.id);
        }
        renderResults();
        if (m.key === 'edit') {
          const el = document.getElementById('claim-edit-' + claim.id);
          if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
        } else if (m.key === 'keep') {
          const el = document.getElementById('claim-keep-' + claim.id);
          if (el) el.focus();
        } else {
          const cardEl = resultsArea.querySelector('[data-claim-card="' + claim.id + '"]');
          if (cardEl) cardEl.focus();
        }
        evaluateGate(true);
      });
      modeRow.appendChild(btn);
    }
    card.appendChild(modeRow);

    if (mode === 'edit') {
      if (Array.isArray(claim.quickRewrites) && claim.quickRewrites.length > 0) {
        const rwRow = document.createElement('div');
        rwRow.className = 'suggestions';
        for (const rw of claim.quickRewrites) {
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = 'chip';
          chip.textContent = rw.label;
          chip.addEventListener('click', () => {
            cardEditText[claim.id] = rw.text;
            answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: rw.text, updatedText: rw.text };
            renderResults();
            evaluateGate(true);
          });
          rwRow.appendChild(chip);
        }
        card.appendChild(rwRow);
      }

      const hintLabel = document.createElement('label');
      hintLabel.className = 'meta';
      hintLabel.htmlFor = 'claim-edit-' + claim.id;
      hintLabel.textContent = 'Replaces sentence in final output:';
      card.appendChild(hintLabel);

      const input = document.createElement('textarea');
      input.id = 'claim-edit-' + claim.id;
      input.className = 'claim-edit-textarea';
      input.rows = 3;
      input.setAttribute('aria-describedby', 'claim-err-' + claim.id);
      input.value = cardEditText[claim.id];
      input.addEventListener('input', () => {
        const val = input.value;
        cardEditText[claim.id] = val;
        answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'woven', answer: val.trim(), updatedText: val.trim() };
        scheduleEvaluateGate();
      });
      card.appendChild(input);
    } else if (mode === 'keep') {
      const attRow = document.createElement('div');
      attRow.className = 'suggestions';
      const profile = currentAnalysis.profile;
      const attOptions = profile === 'finding'
        ? ['Ran PoC myself', 'Verified in Burp / curl', 'Confirmed in target source']
        : (profile === 'pr' || profile === 'commit' || profile === 'adr')
          ? ['Verified in git diff', 'Ran local test / bench', 'Reviewed with team']
          : ['Verified from primary source', 'Confirmed with owner', 'Observed in production'];
      for (const att of attOptions) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'chip' + (cardKeepReason[claim.id] === att ? ' active' : '');
        chip.setAttribute('aria-pressed', String(cardKeepReason[claim.id] === att));
        chip.textContent = att;
        chip.addEventListener('click', () => {
          cardKeepReason[claim.id] = att;
          answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'waived', answer: att, updatedText: '' };
          renderResults();
          evaluateGate(false);
        });
        attRow.appendChild(chip);
      }
      card.appendChild(attRow);

      const hintLabel = document.createElement('label');
      hintLabel.className = 'meta';
      hintLabel.htmlFor = 'claim-keep-' + claim.id;
      hintLabel.textContent = 'Optional note or source (audit check only, will not edit final output):';
      card.appendChild(hintLabel);

      const input = document.createElement('input');
      input.id = 'claim-keep-' + claim.id;
      input.type = 'text';
      input.setAttribute('aria-describedby', 'claim-err-' + claim.id);
      input.placeholder = 'Optional: e.g., Timed 3 runs on local Docker (~15 s)';
      input.value = cardKeepReason[claim.id];
      input.addEventListener('input', () => {
        const val = input.value;
        cardKeepReason[claim.id] = val;
        answers[claim.id] = { claimId: claim.id, claimText: claim.text, resolution: 'waived', answer: val.trim(), updatedText: '' };
        scheduleEvaluateGate();
      });
      card.appendChild(input);
    } else if (mode === 'cut') {
      const cutNote = document.createElement('div');
      cutNote.className = 'meta';
      cutNote.textContent = 'Sentence removed from final output. Pick Edit sentence or Keep as-is above to undo.';
      card.appendChild(cutNote);
    }

    const errNote = document.createElement('div');
    errNote.id = 'claim-err-' + claim.id;
    errNote.className = 'meta';
    errNote.setAttribute('role', 'alert');
    errNote.setAttribute('data-reason-for', claim.id);
    errNote.textContent = (mode !== 'none' && st && !st.valid && st.reason) ? st.reason : '';
    card.appendChild(errNote);

    resultsArea.appendChild(card);
  }

  if (lastReport && !lastReport.groundedSpecifics.passed) {
    const card = document.createElement('div');
    card.className = 'card amber';
    const title = document.createElement('strong');
    title.textContent = 'Grounded Specifics Required (' + currentAnalysis.profile + ' profile)';
    card.appendChild(title);
    const detail = document.createElement('div');
    detail.className = 'meta';
    detail.textContent = lastReport.groundedSpecifics.detail;
    card.appendChild(detail);

    const specInput = document.createElement('input');
    specInput.type = 'text';
    specInput.placeholder = 'Add a concrete PoC, endpoint, or example to include in your draft...';
    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.textContent = 'Append Detail & Re-check';
    addBtn.addEventListener('click', async () => {
      const val = specInput.value.trim();
      if (!val) return;
      draftInput.value = draftInput.value.trim() + '\n\n' + val;
      hasManualFinalEdit = false;
      manualEditNotice.hidden = true;
      updateWordCount();
      saveDraftToStorage();
      await runAnalyze(true);
    });
    card.appendChild(specInput);
    card.appendChild(addBtn);
    resultsArea.appendChild(card);
  }

  if (lastReport && lastReport.passed) {
    const ok = document.createElement('div');
    ok.className = 'meta';
    ok.textContent = 'All checks passed. Ready to copy for Word.';
    resultsArea.appendChild(ok);
  }
}

function scheduleEvaluateGate() {
  clearTimeout(gateDebounceTimer);
  gateDebounceTimer = setTimeout(() => {
    evaluateGate(false);
  }, 180);
}

async function evaluateGate(scrollToActive = false) {
  if (!currentAnalysis) return;
  const seq = ++gateSeq;
  try {
    const report = await apiGate({
      text: draftInput.value,
      analysis: currentAnalysis,
      resolutions: Object.values(answers),
      initialTellsCount: initialCounts.tells,
      initialBloatCount: initialCounts.bloat,
      dismissedStageA,
      groundTruth: groundTruthInput ? groundTruthInput.value : '',
      scope: getScopePayload(),
      policy: getPolicyPayload(),
      ...(hasManualFinalEdit ? { manualText: finalOutput.value } : {})
    });
    if (seq !== gateSeq) return; // Discard stale out-of-order response
    lastReport = report;
    lastReplacementRanges = report.replacementRanges || {};
    if (!hasManualFinalEdit && typeof report.patchedText === 'string') {
      finalOutput.value = report.patchedText;
      updateFinalStats();
      renderFinalBackdrop(scrollToActive);
      if (diffBackdrop && !diffBackdrop.hidden) renderDiffView();
    }
    if (report.gateStatus === 'pass_defended') {
      gateBadge.className = 'pill pass';
      gateBadge.textContent = 'Ship Gate: PASS (Defended)';
    } else if (report.gateStatus === 'pass_waived') {
      const w = report.unverifiedWaivers || 0;
      gateBadge.className = 'pill amber';
      gateBadge.textContent = 'Ship Gate: PASS (' + w + ' unverified waiver' + (w === 1 ? '' : 's') + ')';
    } else if (report.passed) {
      gateBadge.className = 'pill pass';
      gateBadge.textContent = 'Ship Gate: PASS';
    } else {
      gateBadge.className = 'pill fail';
      gateBadge.textContent = 'Ship Gate: FAIL';
    }
    const scopeNote = (report.scopeFindingsRemaining || 0) > 0 ? ' | Leaks/Secrets: ' + report.scopeFindingsRemaining : '';
    const policyNote = (report.policyViolationsRemaining || 0) > 0 ? ' | Policy: ' + report.policyViolationsRemaining : '';
    const activePol = getPolicyPayload();
    const waiverBlockedNote = (activePol && activePol.allowUnverifiedWaivers === false && (report.unverifiedWaivers || 0) > 0)
      ? ' | Unverified waivers blocked by policy'
      : '';
    const waiverNote = (report.unverifiedWaivers || 0) > 0 ? ' | Unverified waivers: ' + report.unverifiedWaivers : '';
    const clarityNote = (report.clarityRemaining || 0) > 0 ? ' | Clarity: ' + report.clarityRemaining : '';
    gateDetail.textContent = 'Tells: ' + report.tellsRemaining + ' | Bloat: ' + report.bloatRemaining + ' | Unsupported: ' + report.counts.unsupported + scopeNote + policyNote + waiverBlockedNote + waiverNote + clarityNote + ' | Specifics: ' + (report.groundedSpecifics.passed ? 'PASS' : report.groundedSpecifics.detail);
    if (claimProgress) {
      const totalClaims = currentAnalysis.claims.length;
      const resolvedCount = Math.max(0, totalClaims - report.counts.unsupported);
      claimProgress.textContent = totalClaims > 0 ? resolvedCount + ' of ' + totalClaims + ' claims resolved' : '';
    }
    copyMdBtn.disabled = !report.passed;
    copyWordBtn.disabled = !report.passed;
    const lockTitle = report.passed ? '' : 'Resolve remaining tells, bloat, or claims to unlock export';
    copyMdBtn.title = lockTitle;
    copyWordBtn.title = lockTitle;
    if (diffCopyMdBtn) {
      diffCopyMdBtn.disabled = !report.passed;
      diffCopyMdBtn.title = lockTitle;
    }
    if (diffCopyWordBtn) {
      diffCopyWordBtn.disabled = !report.passed;
      diffCopyWordBtn.title = lockTitle;
    }
    if (diffGateStatus) {
      diffGateStatus.className = gateBadge.className;
      diffGateStatus.textContent = gateBadge.textContent;
    }

    if (report.claimStatuses) {
      for (const [cid, st] of Object.entries(report.claimStatuses)) {
        const pill = resultsArea.querySelector('[data-status-for="' + cid + '"]');
        if (pill) {
          const ans = answers[cid];
          const isUnverifiedWaiver = st.valid && ans && ans.resolution === 'waived' && (ans.answer || '').trim().length < 4;
          if (isUnverifiedWaiver) {
            pill.className = 'pill amber';
            pill.textContent = 'Waived (unverified)';
          } else {
            pill.className = 'pill ' + (st.valid ? 'pass' : 'amber');
            pill.textContent = st.valid ? 'Answered' : 'Needs answer';
          }
        }
        const reasonEl = resultsArea.querySelector('[data-reason-for="' + cid + '"]');
        if (reasonEl) {
          reasonEl.textContent = (cardModes[cid] !== 'none' && !st.valid && st.reason) ? st.reason : '';
        }
      }
    }
  } catch (err) {
    showError(err instanceof Error ? err.message : 'Failed to evaluate ship gate.');
  }
}

function showCopyError(msg) {
  showError(msg);
  if (diffBackdrop && !diffBackdrop.hidden && diffErrorMsg) {
    diffErrorMsg.hidden = false;
    diffErrorMsg.textContent = msg;
  }
}

function legacyCopyPlainText(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'sr-only';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(ta);
  if (!ok) throw new Error('Copy command rejected');
}

async function copyMarkdownWithFeedback(btn) {
  if (diffErrorMsg) { diffErrorMsg.hidden = true; diffErrorMsg.textContent = ''; }
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(finalOutput.value);
    } else {
      legacyCopyPlainText(finalOutput.value);
    }
    btn.textContent = 'Copied Markdown!';
    setTimeout(() => { btn.textContent = 'Copy Markdown'; }, 1500);
  } catch {
    try {
      legacyCopyPlainText(finalOutput.value);
      btn.textContent = 'Copied Markdown!';
      setTimeout(() => { btn.textContent = 'Copy Markdown'; }, 1500);
    } catch {
      showCopyError('Clipboard access denied. Select and copy manually from Final Output.');
    }
  }
}

async function copyWordWithFeedback(btn) {
  if (diffErrorMsg) { diffErrorMsg.hidden = true; diffErrorMsg.textContent = ''; }
  const outputText = finalOutput.value;
  const plain = markdownToPlainText(outputText);
  const html = markdownToWordHtml(outputText);
  try {
    if (typeof ClipboardItem !== 'undefined' && navigator.clipboard?.write) {
      await navigator.clipboard.write([
        new ClipboardItem({
          'text/html': new Blob([html], { type: 'text/html' }),
          'text/plain': new Blob([plain], { type: 'text/plain' })
        })
      ]);
    } else if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(plain);
    } else {
      legacyCopyPlainText(plain);
    }
    btn.textContent = 'Copied for Word!';
    setTimeout(() => { btn.textContent = 'Copy for Word'; }, 1500);
  } catch {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(plain);
      } else {
        legacyCopyPlainText(plain);
      }
      btn.textContent = 'Copied plain text';
      setTimeout(() => { btn.textContent = 'Copy for Word'; }, 1500);
    } catch {
      showCopyError('Clipboard access denied. Select and copy manually from Final Output.');
    }
  }
}

copyMdBtn.addEventListener('click', () => copyMarkdownWithFeedback(copyMdBtn));
copyWordBtn.addEventListener('click', () => copyWordWithFeedback(copyWordBtn));
if (diffCopyMdBtn) diffCopyMdBtn.addEventListener('click', () => copyMarkdownWithFeedback(diffCopyMdBtn));
if (diffCopyWordBtn) diffCopyWordBtn.addEventListener('click', () => copyWordWithFeedback(diffCopyWordBtn));

// Settings drawer logic
function syncSettingsVisibility() {
  const p = settingProvider.value;
  ollamaFields.hidden = p !== 'ollama';
  modelFields.hidden = p === 'none';
  apiKeyFields.hidden = p === 'none' || p === 'ollama';
  if (p === 'none') {
    privacyCallout.className = 'privacy-callout';
    privacyCallout.textContent = '100% Local: Deterministic rules and heuristics run entirely on your machine.';
  } else if (p === 'ollama') {
    privacyCallout.className = 'privacy-callout';
    privacyCallout.textContent = '100% Local: Drafts are sent only to your local Ollama server.';
  } else {
    privacyCallout.className = 'privacy-callout cloud';
    privacyCallout.textContent = 'Cloud LLM: Draft text will be sent to the selected external provider. Avoid for confidential findings.';
  }
}

function getModalFocusable(modalEl) {
  if (!modalEl) return [];
  return [...modalEl.querySelectorAll('button, select, input, textarea, a[href], [tabindex="0"]')].filter((el) => {
    if (el.disabled) return false;
    return el.offsetParent !== null;
  });
}

function trapModalFocus(e) {
  if (e.key !== 'Tab') return;
  const activeModal = diffBackdrop && !diffBackdrop.hidden
    ? diffModal
    : (!settingsBackdrop.hidden ? document.getElementById('settingsModal') : null);
  if (!activeModal) return;
  const focusable = getModalFocusable(activeModal);
  if (focusable.length === 0) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (!activeModal.contains(document.activeElement)) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
    return;
  }
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

async function openSettings() {
  lastFocusedBeforeModal = document.activeElement;
  if (IS_STATIC_MODE) {
    if (localSettingsForm) localSettingsForm.hidden = true;
    if (staticSettingsNotice) staticSettingsNotice.hidden = false;
    settingsBackdrop.hidden = false;
    setBackgroundInert(true);
    closeSettingsBtn.focus();
    return;
  }
  if (localSettingsForm) localSettingsForm.hidden = false;
  if (staticSettingsNotice) staticSettingsNotice.hidden = true;
  settingsMsg.textContent = '';
  ollamaStatus.textContent = '';
  settingApiKey.value = '';
  try {
    const info = await apiGetSettings();
    const cloudDisabled = Boolean(info.cloudDisabled);
    for (const opt of settingProvider.options) {
      if (opt.value === 'openai' || opt.value === 'anthropic' || opt.value === 'gemini') {
        opt.disabled = cloudDisabled;
      }
    }
    if (cloudDisabled) {
      settingsMsg.textContent = 'Cloud LLM providers are disabled by policy (ANSWERABLE_DISABLE_CLOUD_LLM).';
    }
    settingProvider.value = info.provider || 'none';
    settingBaseUrl.value = info.baseUrl || 'http://127.0.0.1:11434';
    settingModel.value = info.model || '';
    apiKeyStatus.textContent = info.hasApiKey ? 'An API key is currently saved locally.' : 'No API key saved yet.';
    updateEnginePill(info);
    syncSettingsVisibility();
  } catch (err) {
    settingsMsg.textContent = err instanceof Error ? err.message : 'Failed to load settings.';
  }
  settingsBackdrop.hidden = false;
  setBackgroundInert(true);
  closeSettingsBtn.focus();
}

function closeSettings() {
  settingsBackdrop.hidden = true;
  setBackgroundInert(false);
  const target = lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function'
    ? lastFocusedBeforeModal
    : engineBtn;
  lastFocusedBeforeModal = null;
  target.focus();
}

engineBtn.addEventListener('click', openSettings);
closeSettingsBtn.addEventListener('click', closeSettings);
settingsBackdrop.addEventListener('click', (e) => {
  if (e.target === settingsBackdrop) closeSettings();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (diffBackdrop && !diffBackdrop.hidden) closeDiffModal();
    else if (!settingsBackdrop.hidden) closeSettings();
    return;
  }
  trapModalFocus(e);
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
    if (settingsBackdrop.hidden && (!diffBackdrop || diffBackdrop.hidden)) {
      e.preventDefault();
      runAnalyze(false);
    }
    return;
  }
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
    if (!copyWordBtn.disabled && settingsBackdrop.hidden) {
      e.preventDefault();
      copyWordBtn.click();
    }
    return;
  }
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
  if (!settingsBackdrop.hidden || (diffBackdrop && !diffBackdrop.hidden)) return;
  if (e.key === '?' && shortcutsBtn) {
    e.preventDefault();
    shortcutsBtn.click();
    return;
  }
  const claims = currentAnalysis?.claims || [];
  if (claims.length === 0) return;
  const currentIdx = Math.max(0, claims.findIndex((c) => c.id === activeClaimId));
  if (e.key === 'j' || e.key === 'k') {
    e.preventDefault();
    const nextIdx = e.key === 'j'
      ? Math.min(claims.length - 1, currentIdx + 1)
      : Math.max(0, currentIdx - 1);
    const target = claims[nextIdx];
    activeClaimId = target.id;
    setActiveHighlight(target.text, true, target.id, target.offset, target.text.length);
    const cardEl = resultsArea.querySelector('[data-claim-card="' + target.id + '"]');
    if (cardEl) {
      for (const el of resultsArea.querySelectorAll('.card.active-card')) el.classList.remove('active-card');
      cardEl.classList.add('active-card');
      cardEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      cardEl.focus();
    }
  } else if (e.key === 'e' || e.key === 'v' || e.key === 'x') {
    const target = claims[currentIdx];
    const cardEl = resultsArea.querySelector('[data-claim-card="' + target.id + '"]');
    const wantLabel = e.key === 'e' ? 'Edit sentence' : (e.key === 'v' ? 'Keep as-is' : 'Cut sentence');
    const btn = cardEl && [...cardEl.querySelectorAll('button.chip')].find((b) => b.textContent === wantLabel);
    if (btn) { e.preventDefault(); btn.click(); }
  }
});
settingProvider.addEventListener('change', syncSettingsVisibility);

detectOllamaBtn.addEventListener('click', async () => {
  ollamaStatus.textContent = 'Checking local Ollama...';
  try {
    const base = encodeURIComponent(settingBaseUrl.value.trim() || 'http://127.0.0.1:11434');
    const data = await fetchJson('/api/ollama/models?baseUrl=' + base);
    if (!data.reachable) {
      ollamaStatus.textContent = 'Ollama not reachable (' + (data.error || 'offline') + ').';
      return;
    }
    if (data.models.length === 0) {
      ollamaStatus.textContent = 'Ollama connected, but no models installed yet.';
      return;
    }
    if (!settingModel.value) settingModel.value = data.models[0];
    ollamaStatus.textContent = 'Click a model to select:';
    const pills = document.createElement('div');
    pills.className = 'model-pills';
    for (const modelName of data.models) {
      const mBtn = document.createElement('button');
      mBtn.type = 'button';
      mBtn.className = 'mini-btn';
      mBtn.textContent = modelName;
      mBtn.addEventListener('click', () => {
        settingModel.value = modelName;
        ollamaStatus.textContent = 'Selected model: ' + modelName;
      });
      pills.appendChild(mBtn);
    }
    ollamaStatus.appendChild(pills);
  } catch (err) {
    ollamaStatus.textContent = err instanceof Error ? err.message : 'Detection failed.';
  }
});

if (clearApiKeyBtn) {
  clearApiKeyBtn.addEventListener('click', async () => {
    settingsMsg.textContent = 'Clearing key...';
    try {
      const saved = await fetchJson('/api/settings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ apiKey: '' })
      });
      settingApiKey.value = '';
      apiKeyStatus.textContent = saved.hasApiKey ? 'An API key is currently saved locally.' : 'No API key saved yet.';
      updateEnginePill(saved);
      settingsMsg.textContent = 'Saved key cleared.';
    } catch (err) {
      settingsMsg.textContent = err instanceof Error ? err.message : 'Failed to clear key.';
    }
  });
}

saveSettingsBtn.addEventListener('click', async () => {
  settingsMsg.textContent = 'Saving...';
  const payload = {
    provider: settingProvider.value,
    baseUrl: settingBaseUrl.value.trim(),
    model: settingModel.value.trim()
  };
  if (settingApiKey.value.trim()) {
    payload.apiKey = settingApiKey.value.trim();
  }
  try {
    const saved = await fetchJson('/api/settings', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload)
    });
    updateEnginePill(saved);
    settingApiKey.value = '';
    apiKeyStatus.textContent = saved.hasApiKey ? 'An API key is currently saved locally.' : 'No API key saved yet.';
    settingsMsg.textContent = 'Saved.';
  } catch (err) {
    settingsMsg.textContent = err instanceof Error ? err.message : 'Save failed.';
  }
});

// Boot
initTheme();
renderEmptyState();
restoreSavedDraft();
if (IS_STATIC_MODE) {
  updateEnginePill({ isLocal: true, privacyLabel: '100% Local (In-Browser)' });
} else {
  apiGetSettings().then(updateEnginePill).catch(() => {});
}
