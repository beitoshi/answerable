export function renderWorkbenchHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Answerable | Local Workbench</title>
  <link rel="icon" type="image/svg+xml" href="/assets/icon.svg?v=2">
  <style>
    :root {
      --bg: #F8F9FA;
      --surface: #FFFFFF;
      --surface-alt: #F1F3F4;
      --border: #DADCE0;
      --text: #202124;
      --muted: #5F6368;
      --amber: #F59E0B;
      --amber-bg: #FEF7E0;
      --cobalt: #2563EB;
      --cobalt-bg: #E8F0FE;
      --emerald: #10B981;
      --emerald-bg: #E6F4EA;
      --danger: #D93025;
      --danger-bg: #FCE8E6;
      --shadow: 0 1px 3px rgba(60, 64, 67, 0.12), 0 4px 12px rgba(60, 64, 67, 0.06);
    }
    [data-theme="dark"] {
      --bg: #1F1F1F;
      --surface: #28292A;
      --surface-alt: #303134;
      --border: #3C4043;
      --text: #E8EAED;
      --muted: #9AA0A6;
      --amber: #FBBF24;
      --amber-bg: rgba(245, 158, 11, 0.16);
      --cobalt: #60A5FA;
      --cobalt-bg: rgba(37, 99, 235, 0.18);
      --emerald: #34D399;
      --emerald-bg: rgba(16, 185, 129, 0.16);
      --danger: #F28B82;
      --danger-bg: rgba(217, 48, 37, 0.18);
      --shadow: 0 2px 8px rgba(0, 0, 0, 0.35);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background-color: var(--bg);
      background-image: radial-gradient(var(--border) 1px, transparent 1px);
      background-size: 20px 20px;
      color: var(--text);
      min-height: 100vh;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 24px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand img { width: 36px; height: 36px; display: block; }
    .brand h1 { margin: 0; font-size: 18px; font-weight: 700; letter-spacing: -0.02em; }
    .brand span { font-size: 12px; color: var(--muted); }
    .toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    select, button {
      font-family: inherit;
      font-size: 13px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 7px 14px;
      cursor: pointer;
    }
    button.primary {
      background: var(--cobalt);
      color: #FFFFFF;
      border-color: var(--cobalt);
      font-weight: 600;
    }
    button.emerald {
      background: var(--emerald);
      color: #062E1F;
      border-color: var(--emerald);
      font-weight: 600;
    }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    main {
      max-width: 1320px;
      margin: 20px auto;
      padding: 0 20px 40px;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
    }
    @media (max-width: 900px) {
      main { grid-template-columns: 1fr; }
    }
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 20px;
      box-shadow: var(--shadow);
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .panel-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .panel-title { font-size: 15px; font-weight: 600; margin: 0; }
    .meta { font-size: 12px; color: var(--muted); }
    textarea {
      width: 100%;
      min-height: 360px;
      resize: vertical;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      padding: 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      line-height: 1.55;
    }
    .editor-wrap {
      position: relative;
      width: 100%;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      overflow: hidden;
    }
    .editor-backdrop {
      position: absolute;
      inset: 0;
      padding: 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      line-height: 1.55;
      white-space: pre-wrap;
      overflow-wrap: break-word;
      word-break: break-word;
      color: transparent;
      pointer-events: none;
      overflow: auto;
    }
    .editor-wrap textarea {
      position: relative;
      z-index: 1;
      border: none;
      border-radius: 0;
      background: transparent;
      display: block;
      margin: 0;
      outline: none;
    }
    .editor-backdrop mark {
      color: transparent;
      border-radius: 4px;
      padding: 1px 0;
    }
    .editor-backdrop mark.hl-passive {
      background: rgba(37, 99, 235, 0.14);
    }
    .editor-backdrop mark.hl-active {
      background: rgba(245, 158, 11, 0.42);
      border-bottom: 2px solid var(--amber);
    }
    .editor-backdrop mark.hl-changed-passive {
      background: rgba(16, 185, 129, 0.16);
    }
    .editor-backdrop mark.hl-changed-active {
      background: rgba(16, 185, 129, 0.36);
      border-bottom: 2px solid var(--emerald);
    }
    [data-theme="dark"] .editor-backdrop mark.hl-passive {
      background: rgba(96, 165, 250, 0.18);
    }
    [data-theme="dark"] .editor-backdrop mark.hl-active {
      background: rgba(251, 191, 36, 0.34);
      border-bottom: 2px solid var(--amber);
    }
    [data-theme="dark"] .editor-backdrop mark.hl-changed-passive {
      background: rgba(52, 211, 153, 0.18);
    }
    [data-theme="dark"] .editor-backdrop mark.hl-changed-active {
      background: rgba(52, 211, 153, 0.34);
      border-bottom: 2px solid var(--emerald);
    }
    .results-list {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .card {
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 18px;
      background: var(--surface-alt);
      display: flex;
      flex-direction: column;
      gap: 12px;
      box-shadow: 0 1px 3px rgba(60, 64, 67, 0.1);
      transition: box-shadow 0.15s ease, border-color 0.15s ease;
    }
    .card strong {
      font-size: 14px;
      line-height: 1.45;
      color: var(--text);
    }
    .card-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }
    .excerpt-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      font-size: 12px;
      line-height: 1.45;
      color: var(--text);
    }
    .final-section {
      display: flex;
      flex-direction: column;
      gap: 8px;
      border-top: 1px solid var(--border);
      padding-top: 16px;
      margin-top: 4px;
    }
    .card.amber { border-left: 4px solid var(--amber); background: var(--amber-bg); }
    .card.cobalt { border-left: 4px solid var(--cobalt); background: var(--cobalt-bg); }
    .card.active-card {
      border-color: var(--amber);
      box-shadow: 0 0 0 2px rgba(245, 158, 11, 0.25);
    }
    .flag-item { cursor: pointer; border-radius: 4px; padding: 1px 4px; }
    .flag-item:hover { background: rgba(245, 158, 11, 0.18); }
    .pill {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }
    .pill.pass { background: var(--emerald-bg); color: var(--emerald); }
    .pill.fail { background: var(--danger-bg); color: var(--danger); }
    .pill.amber { background: var(--amber-bg); color: var(--amber); }
    .flag-list { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.5; }
    .suggestions { display: flex; flex-wrap: wrap; gap: 6px; }
    .chip {
      font-size: 12px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      cursor: pointer;
    }
    .chip.active { border-color: var(--cobalt); background: var(--cobalt); color: #FFF; }
    input[type="text"] {
      width: 100%;
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
    }
    .gate-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding-top: 8px;
      border-top: 1px solid var(--border);
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <img src="/assets/icon.svg?v=2" alt="Answerable">
      <div>
        <h1>Answerable</h1>
        <span>100% local Paste-to-Word workbench</span>
      </div>
    </div>
    <div class="toolbar">
      <select id="profile">
        <option value="finding">Profile: Pentest Finding</option>
        <option value="pr">Profile: PR Description</option>
        <option value="adr">Profile: ADR / RFC</option>
        <option value="doc">Profile: Docs / README</option>
        <option value="memo">Profile: Memo</option>
        <option value="email">Profile: Email</option>
      </select>
      <button id="loadFinding" type="button">Sample Pentest Finding</button>
      <button id="loadPr" type="button">Sample PR</button>
      <button id="themeBtn" type="button">Dark Mode</button>
    </div>
  </header>

  <main>
    <section class="panel">
      <div class="panel-header">
        <h2 class="panel-title">1. Paste Raw AI Output</h2>
        <span class="meta" id="wordStats">0 words</span>
      </div>
      <div class="editor-wrap">
        <div id="editorBackdrop" class="editor-backdrop" aria-hidden="true"></div>
        <textarea id="draftInput" placeholder="Paste AI-generated text here (runs strictly on localhost, nothing leaves your machine)..."></textarea>
      </div>
      <div style="display:flex; gap:10px; justify-content:flex-end;">
        <button id="analyzeBtn" class="primary" type="button">Scan Tells, Bloat &amp; Claims</button>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <h2 class="panel-title">2. Flag &amp; Defend</h2>
        <span class="pill fail" id="gateBadge">Not scanned</span>
      </div>
      <div id="resultsArea" class="results-list meta">Paste a draft on the left and click "Scan Tells, Bloat &amp; Claims".</div>
      <div class="final-section">
        <div class="panel-header">
          <h3 class="panel-title" style="font-size:14px;">3. Final Output (Ready for Word)</h3>
          <span class="meta" id="finalStats"></span>
        </div>
        <div class="editor-wrap">
          <div id="finalBackdrop" class="editor-backdrop" aria-hidden="true"></div>
          <textarea id="finalOutput" style="min-height:180px;" placeholder="Your cleaned and defended text will appear here..."></textarea>
        </div>
      </div>
      <div class="gate-bar">
        <span class="meta" id="gateDetail"></span>
        <div style="display:flex; gap:8px;">
          <button id="copyMdBtn" type="button" disabled>Copy Markdown</button>
          <button id="copyWordBtn" class="emerald" type="button" disabled>Copy for Word</button>
        </div>
      </div>
    </section>
  </main>

  <script>
    const SAMPLE_FINDING = \`**High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**

In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. This allows malicious actors to bypass authorization and access resources directly, potentially leading to catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage.

During testing, it was observed that the /api/v2/invoices/{id} endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter. Furthermore, an attacker could leverage this flaw to modify or delete financial records at scale.

**Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture. Implement strict role-based access control (RBAC), migrate all identifiers to UUIDv4, deploy a Web Application Firewall (WAF) with custom anomaly detection rules, conduct regular security awareness training, and perform quarterly penetration tests.\`;

    const SAMPLE_PR = \`Let's delve into our upgraded authentication security layer. It's not just a rate limiter, it's a paradigm shift in how we safeguard user accounts. This change introduces a robust distributed Redis rate limiter across all API endpoints, cutting brute-force login attempts by 95% with zero latency impact.\`;

    const draftInput = document.getElementById('draftInput');
    const editorBackdrop = document.getElementById('editorBackdrop');
    const finalOutput = document.getElementById('finalOutput');
    const finalBackdrop = document.getElementById('finalBackdrop');
    const finalStats = document.getElementById('finalStats');
    const profileSelect = document.getElementById('profile');
    const wordStats = document.getElementById('wordStats');
    const resultsArea = document.getElementById('resultsArea');
    const gateBadge = document.getElementById('gateBadge');
    const gateDetail = document.getElementById('gateDetail');
    const copyMdBtn = document.getElementById('copyMdBtn');
    const copyWordBtn = document.getElementById('copyWordBtn');

    let currentAnalysis = null;
    let lastReport = null;
    let lastReplacements = {};
    let lastReplacementRanges = {};
    let initialCounts = { tells: 0, bloat: 0 };
    let activeHighlightText = '';
    let activeClaimId = '';
    const answers = {};
    const cardModes = {};
    const cardEditText = {};
    const cardKeepReason = {};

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
      if (text.endsWith('\\n')) {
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
      const passiveItems = (currentAnalysis?.claims || []).map((c) => ({ text: c.text, cls: 'hl-passive' }));
      const activeItem = activeHighlightText ? { text: activeHighlightText, cls: 'hl-active' } : null;
      applyHighlightRanges(draftInput, editorBackdrop, draftInput.value, passiveItems, activeItem, scrollToActive, syncScroll);
    }

    function renderFinalBackdrop(scrollToActive = false) {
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

    function setActiveHighlight(text, scrollToActive = false, claimId = '') {
      activeHighlightText = text || '';
      activeClaimId = claimId || '';
      renderBackdrop(scrollToActive);
      renderFinalBackdrop(scrollToActive);
    }

    function updateWordCount() {
      const words = draftInput.value.trim() ? draftInput.value.trim().split(/\\s+/).length : 0;
      wordStats.textContent = words + ' words';
      renderBackdrop(false);
    }
    draftInput.addEventListener('input', updateWordCount);
    draftInput.addEventListener('scroll', syncScroll);
    finalOutput.addEventListener('input', () => renderFinalBackdrop(false));
    finalOutput.addEventListener('scroll', syncFinalScroll);
    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(() => { syncScroll(); syncFinalScroll(); }).observe(draftInput);
      new ResizeObserver(() => syncFinalScroll()).observe(finalOutput);
    }

    document.getElementById('loadFinding').addEventListener('click', () => {
      profileSelect.value = 'finding';
      draftInput.value = SAMPLE_FINDING;
      activeHighlightText = '';
      updateWordCount();
    });

    document.getElementById('loadPr').addEventListener('click', () => {
      profileSelect.value = 'pr';
      draftInput.value = SAMPLE_PR;
      activeHighlightText = '';
      updateWordCount();
    });

    document.getElementById('themeBtn').addEventListener('click', (e) => {
      const dark = document.documentElement.getAttribute('data-theme') === 'dark';
      document.documentElement.setAttribute('data-theme', dark ? 'light' : 'dark');
      e.target.textContent = dark ? 'Dark Mode' : 'Light Mode';
    });

    async function runAnalyze(preserveInitial = false) {
      const text = draftInput.value;
      if (!text.trim()) return;
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text, profile: profileSelect.value })
      });
      currentAnalysis = await res.json();
      if (!preserveInitial) {
        initialCounts = { tells: currentAnalysis.tells.length, bloat: currentAnalysis.bloat.length };
      }
      activeHighlightText = currentAnalysis.claims[0]?.text || '';
      activeClaimId = currentAnalysis.claims[0]?.id || '';
      await evaluateGate();
      renderResults();
      renderBackdrop(false);
      renderFinalBackdrop(false);
    }

    document.getElementById('analyzeBtn').addEventListener('click', () => runAnalyze(false));

    function renderResults() {
      resultsArea.textContent = '';
      if (!currentAnalysis) return;

      // Stage A Card
      if (currentAnalysis.tells.length > 0 || currentAnalysis.bloat.length > 0) {
        const card = document.createElement('div');
        card.className = 'card amber';
        const title = document.createElement('strong');
        title.textContent = 'Stage A: ' + currentAnalysis.tells.length + ' AI tells & ' + currentAnalysis.bloat.length + ' bloat blocks (' + currentAnalysis.bloatPercent + '% padding)';
        card.appendChild(title);

        const ul = document.createElement('ul');
        ul.className = 'flag-list';
        for (const b of currentAnalysis.bloat) {
          const li = document.createElement('li');
          li.className = 'flag-item';
          li.textContent = '[Bloat] ' + b.match + ' — ' + b.message;
          li.addEventListener('mouseenter', () => setActiveHighlight(b.sentence, false));
          li.addEventListener('click', () => setActiveHighlight(b.sentence, true));
          ul.appendChild(li);
        }
        for (const t of currentAnalysis.tells.slice(0, 10)) {
          const li = document.createElement('li');
          li.className = 'flag-item';
          li.textContent = '[' + t.category + '] "' + t.match + '" — ' + t.message;
          li.addEventListener('mouseenter', () => setActiveHighlight(t.match, false));
          li.addEventListener('click', () => setActiveHighlight(t.match, true));
          ul.appendChild(li);
        }
        card.appendChild(ul);

        const fixBtn = document.createElement('button');
        fixBtn.type = 'button';
        fixBtn.textContent = 'Cut Bloat & Fix Tells';
        fixBtn.addEventListener('click', async () => {
          const res = await fetch('/api/apply-stage-a', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ text: draftInput.value })
          });
          const data = await res.json();
          draftInput.value = data.text;
          updateWordCount();
          await runAnalyze(true);
        });
        card.appendChild(fixBtn);
        resultsArea.appendChild(card);
      }

      // Stage B Claim Cards
      const totalClaims = currentAnalysis.claims.length;
      for (let idx = 0; idx < totalClaims; idx += 1) {
        const claim = currentAnalysis.claims[idx];
        if (!cardModes[claim.id]) cardModes[claim.id] = 'none';
        if (!(claim.id in cardEditText)) cardEditText[claim.id] = claim.text;
        if (!(claim.id in cardKeepReason)) cardKeepReason[claim.id] = '';

        const card = document.createElement('div');
        card.className = 'card cobalt' + (activeHighlightText === claim.text ? ' active-card' : '');
        const highlightThis = (scroll) => {
          for (const el of resultsArea.querySelectorAll('.card.active-card')) {
            el.classList.remove('active-card');
          }
          card.classList.add('active-card');
          setActiveHighlight(claim.text, scroll, claim.id);
        };
        card.addEventListener('mouseenter', () => highlightThis(false));
        card.addEventListener('focusin', () => highlightThis(true));
        card.addEventListener('click', () => highlightThis(true));

        const metaRow = document.createElement('div');
        metaRow.className = 'card-meta';
        const label = document.createElement('span');
        label.textContent = 'Claim ' + (idx + 1) + ' of ' + totalClaims;
        const status = document.createElement('span');
        status.setAttribute('data-status-for', claim.id);
        const st = lastReport?.claimStatuses?.[claim.id];
        status.className = 'pill ' + (st?.valid ? 'pass' : 'amber');
        status.textContent = st?.valid ? 'Answered' : 'Needs answer';
        metaRow.appendChild(label);
        metaRow.appendChild(status);
        card.appendChild(metaRow);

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
          btn.textContent = m.label;
          btn.addEventListener('click', () => {
            cardModes[claim.id] = m.key;
            if (m.key === 'edit') {
              const val = (cardEditText[claim.id] || claim.text).trim();
              answers[claim.id] = {
                claimId: claim.id,
                claimText: claim.text,
                resolution: 'woven',
                answer: val,
                updatedText: val
              };
            } else if (m.key === 'keep') {
              const reason = (cardKeepReason[claim.id] || '').trim();
              answers[claim.id] = {
                claimId: claim.id,
                claimText: claim.text,
                resolution: 'waived',
                answer: reason,
                updatedText: ''
              };
            } else if (m.key === 'cut') {
              answers[claim.id] = {
                claimId: claim.id,
                claimText: claim.text,
                resolution: 'softened',
                answer: 'cut',
                updatedText: ''
              };
            }
            renderResults();
            evaluateGate();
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
                answers[claim.id] = {
                  claimId: claim.id,
                  claimText: claim.text,
                  resolution: 'woven',
                  answer: rw.text,
                  updatedText: rw.text
                };
                renderResults();
                evaluateGate();
              });
              rwRow.appendChild(chip);
            }
            card.appendChild(rwRow);
          }

          const hintLabel = document.createElement('div');
          hintLabel.className = 'meta';
          hintLabel.textContent = 'Replaces sentence in final output:';
          card.appendChild(hintLabel);

          const input = document.createElement('input');
          input.type = 'text';
          input.value = cardEditText[claim.id];
          input.addEventListener('input', () => {
            const val = input.value;
            cardEditText[claim.id] = val;
            answers[claim.id] = {
              claimId: claim.id,
              claimText: claim.text,
              resolution: 'woven',
              answer: val.trim(),
              updatedText: val.trim()
            };
            evaluateGate();
          });
          card.appendChild(input);
        } else if (mode === 'keep') {
          const hintLabel = document.createElement('div');
          hintLabel.className = 'meta';
          hintLabel.textContent = 'Optional note or source (audit check only, will not edit final output):';
          card.appendChild(hintLabel);

          const input = document.createElement('input');
          input.type = 'text';
          input.placeholder = 'Optional: e.g., Timed 3 runs on local Docker (~15 s)';
          input.value = cardKeepReason[claim.id];
          input.addEventListener('input', () => {
            const val = input.value;
            cardKeepReason[claim.id] = val;
            answers[claim.id] = {
              claimId: claim.id,
              claimText: claim.text,
              resolution: 'waived',
              answer: val.trim(),
              updatedText: ''
            };
            evaluateGate();
          });
          card.appendChild(input);
        } else if (mode === 'cut') {
          const cutNote = document.createElement('div');
          cutNote.className = 'meta';
          cutNote.textContent = 'Sentence removed from final output. Pick Edit sentence or Keep as-is above to undo.';
          card.appendChild(cutNote);
        }

        const errNote = document.createElement('div');
        errNote.className = 'meta';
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
          draftInput.value = draftInput.value.trim() + '\\n\\n' + val;
          updateWordCount();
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

    async function evaluateGate() {
      if (!currentAnalysis) return;
      const resolutions = Object.values(answers);
      const res = await fetch('/api/gate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          text: draftInput.value,
          analysis: currentAnalysis,
          resolutions,
          initialTellsCount: initialCounts.tells,
          initialBloatCount: initialCounts.bloat
        })
      });
      const report = await res.json();
      lastReport = report;
      lastReplacements = report.replacements || {};
      lastReplacementRanges = report.replacementRanges || {};
      if (typeof report.patchedText === 'string') {
        finalOutput.value = report.patchedText;
        const origWords = draftInput.value.trim() ? draftInput.value.trim().split(/\\s+/).length : 0;
        const finalWords = report.patchedText.trim() ? report.patchedText.trim().split(/\\s+/).length : 0;
        finalStats.textContent = origWords + ' -> ' + finalWords + ' words';
        renderFinalBackdrop(true);
      }
      gateBadge.className = 'pill ' + (report.passed ? 'pass' : 'fail');
      gateBadge.textContent = report.passed ? 'Ship Gate: PASS' : 'Ship Gate: FAIL';
      gateDetail.textContent = 'Tells: ' + report.tellsRemaining + ' | Bloat: ' + report.bloatRemaining + ' | Unsupported: ' + report.counts.unsupported + ' | Specifics: ' + (report.groundedSpecifics.passed ? 'PASS' : report.groundedSpecifics.detail);
      copyMdBtn.disabled = !report.passed;
      copyWordBtn.disabled = !report.passed;

      if (report.claimStatuses) {
        for (const [cid, st] of Object.entries(report.claimStatuses)) {
          const pill = resultsArea.querySelector('[data-status-for="' + cid + '"]');
          if (pill) {
            pill.className = 'pill ' + (st.valid ? 'pass' : 'amber');
            pill.textContent = st.valid ? 'Answered' : 'Needs answer';
          }
          const reasonEl = resultsArea.querySelector('[data-reason-for="' + cid + '"]');
          if (reasonEl) {
            reasonEl.textContent = (cardModes[cid] !== 'none' && !st.valid && st.reason) ? st.reason : '';
          }
        }
      }
    }

    copyMdBtn.addEventListener('click', async () => {
      await navigator.clipboard.writeText(finalOutput.value);
      copyMdBtn.textContent = 'Copied Markdown!';
      setTimeout(() => { copyMdBtn.textContent = 'Copy Markdown'; }, 1500);
    });

    copyWordBtn.addEventListener('click', async () => {
      const outputText = finalOutput.value;
      const plain = outputText.replace(/\\*\\*(.*?)\\*\\*/g, '$1').replace(/\`([^\`]+)\`/g, '$1');
      const htmlLines = outputText.split(/\\n\\n+/).map((p) => {
        const escaped = p.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
          .replace(/\\*\\*(.*?)\\*\\*/g, '<strong>$1</strong>')
          .replace(/\`([^\`]+)\`/g, '<code>$1</code>');
        return '<p style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.4;">' + escaped + '</p>';
      }).join('');
      if (typeof ClipboardItem !== 'undefined' && navigator.clipboard.write) {
        await navigator.clipboard.write([
          new ClipboardItem({
            'text/html': new Blob([htmlLines], { type: 'text/html' }),
            'text/plain': new Blob([plain], { type: 'text/plain' })
          })
        ]);
      } else {
        await navigator.clipboard.writeText(plain);
      }
      copyWordBtn.textContent = 'Copied for Word!';
      setTimeout(() => { copyWordBtn.textContent = 'Copy for Word'; }, 1500);
    });
  </script>
</body>
</html>`;
}
