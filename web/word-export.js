function escapeHtml(raw) {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isSafeLinkUrl(url) {
  return /^(?:https?:\/\/|mailto:)/i.test(url.trim());
}

function protectInlineCodeSpans(input, renderSpan) {
  let out = '';
  let i = 0;
  while (i < input.length) {
    if (input[i] !== '`') {
      out += input[i];
      i += 1;
      continue;
    }
    let run = 0;
    while (i + run < input.length && input[i + run] === '`') run += 1;
    let search = i + run;
    let close = -1;
    while (search < input.length) {
      if (input[search] === '`') {
        let closeRun = 0;
        while (search + closeRun < input.length && input[search + closeRun] === '`') closeRun += 1;
        if (closeRun === run) {
          close = search;
          break;
        }
        search += closeRun;
        continue;
      }
      search += 1;
    }
    if (close !== -1) {
      let code = input.slice(i + run, close);
      if (code.length >= 2 && code.startsWith(' ') && code.endsWith(' ') && code.trim().length > 0) {
        code = code.slice(1, -1);
      }
      out += renderSpan(code);
      i = close + run;
    } else {
      out += input.slice(i, i + run);
      i += run;
    }
  }
  return out;
}

function stripHtmlCommentsOutsideCode(markdown) {
  const lines = String(markdown || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let inCode = false;
  let fenceChar = '';
  let fenceLen = 0;
  let inComment = false;
  const out = [];

  for (const line of lines) {
    const trimmedLeft = line.replace(/^[ \t]+/, '');
    if (inCode) {
      out.push(line);
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmedLeft.slice(run).trim() === '') {
        inCode = false;
        fenceChar = '';
        fenceLen = 0;
      }
      continue;
    }
    if (!inComment && (trimmedLeft[0] === '`' || trimmedLeft[0] === '~')) {
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === trimmedLeft[0]) run += 1;
      if (run >= 3 && !(trimmedLeft[0] === '`' && trimmedLeft.slice(run).includes('`'))) {
        inCode = true;
        fenceChar = trimmedLeft[0];
        fenceLen = run;
        out.push(line);
        continue;
      }
    }

    let cleaned = '';
    let pos = 0;
    while (pos < line.length) {
      if (inComment) {
        const close = line.indexOf('-->', pos);
        if (close === -1) {
          pos = line.length;
          break;
        }
        inComment = false;
        pos = close + 3;
      } else {
        const open = line.indexOf('<!--', pos);
        if (open === -1) {
          cleaned += line.slice(pos);
          break;
        }
        cleaned += line.slice(pos, open);
        inComment = true;
        pos = open + 4;
      }
    }
    if (cleaned.trim() !== '' || (line.trim() === '' && !inComment)) {
      out.push(cleaned);
    }
  }
  return out.join('\n');
}

function formatInlineHtml(text) {
  const protectedTokens = [];
  const stash = (html) => {
    const token = `\uE000TOK${protectedTokens.length}\uE000`;
    protectedTokens.push(html);
    return token;
  };
  let out = escapeHtml(text);

  // 1. Protect multi-backtick inline code spans BEFORE bold/italic/link regexes so wildcards like '*' stay intact.
  out = protectInlineCodeSpans(out, (code) =>
    stash(
      `<code style="font-family:Consolas,Menlo,monospace;font-size:10pt;background:#F1F3F4;padding:1px 4px;border-radius:3px;">${code}</code>`,
    ),
  );

  // 2. Markdown links [label](url) (allow only safe protocols; stash so href wildcards are untouched by emphasis regexes)
  out = out.replace(/\[([^\]\n]+)\]\(([^)\n]+)\)/g, (full, label, rawUrl) => {
    const unescapedUrl = rawUrl.replace(/&amp;/g, '&').replace(/&quot;/g, '"');
    if (!isSafeLinkUrl(unescapedUrl)) return label;
    return stash(
      `<a href="${rawUrl.trim()}" style="color:#1D4ED8;text-decoration:underline;">${label}</a>`,
    );
  });

  // 3. Bold & Italic (require alphanumeric-adjacent boundaries so wildcards like *.acme.com and s3:* stay untouched)
  out = out.replace(/\*\*([^\s*](?:[^*\n]*[^\s*])?)\*\*/g, '<strong>$1</strong>');
  out = out.replace(
    /(^|[\s([{"'])\*([A-Za-z0-9](?:[^*\n]*[A-Za-z0-9.!?])?)\*(?=$|[\s.,;:!?)\]}"'])/g,
    '$1<em>$2</em>',
  );

  // 4. Restore protected inline code and link tokens
  return out.replace(/\uE000TOK(\d+)\uE000/g, (_, idx) => protectedTokens[Number(idx)] ?? '');
}

function splitTableCells(line) {
  const trimmed = line.trim();
  const start = trimmed.startsWith('|') ? 1 : 0;
  let end = trimmed.length;
  if (trimmed.endsWith('|') && !(end >= 2 && trimmed[end - 2] === '\\')) {
    end -= 1;
  }
  const inner = trimmed.slice(start, end);
  const cells = [];
  let current = '';
  let inCodeTicks = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === '\\' && i + 1 < inner.length && inner[i + 1] === '|') {
      current += '|';
      i += 1;
      continue;
    }
    if (ch === '`') {
      let run = 0;
      while (i + run < inner.length && inner[i + run] === '`') run += 1;
      current += inner.slice(i, i + run);
      if (inCodeTicks === 0) inCodeTicks = run;
      else if (inCodeTicks === run) inCodeTicks = 0;
      i += run - 1;
      continue;
    }
    if (ch === '|' && inCodeTicks === 0) {
      cells.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  cells.push(current.trim());
  return cells;
}

function isTableSeparatorRow(line) {
  if (!line.includes('|')) return false;
  const cells = splitTableCells(line);
  return cells.length >= 2 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function isTableRow(line) {
  return /^\s*\|?.+\|.+\|?\s*$/.test(line);
}

/**
 * Converts Markdown into clean, XSS-safe, Word-friendly HTML with inline styles.
 * Supports headings (#-######), GFM tables, blockquotes, horizontal rules, nested bullet lists,
 * numbered lists that keep numbering across fenced code blocks, fenced code blocks, links,
 * bold, italic, and protected inline code spans.
 */
export function markdownToWordHtml(markdown) {
  const lines = stripHtmlCommentsOutsideCode(markdown).split('\n');
  const html = [];
  let inCode = false;
  let fenceChar = '';
  let fenceLen = 0;
  let codeLines = [];
  let paragraphLines = [];
  let quoteLines = [];
  let ulDepth = 0;
  let inOl = false;
  let olCounter = 0;

  function flushParagraph() {
    if (paragraphLines.length === 0) return;
    const content = paragraphLines.map((l) => formatInlineHtml(l)).join('<br>');
    html.push(
      `<p style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:0 0 10pt 0;">${content}</p>`,
    );
    paragraphLines = [];
  }

  function flushBlockquote() {
    if (quoteLines.length === 0) return;
    const content = quoteLines.map((l) => formatInlineHtml(l)).join('<br>');
    html.push(
      `<blockquote style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;color:#3C4043;border-left:3pt solid #DADCE0;padding:4pt 0 4pt 10pt;margin:0 0 10pt 0;">${content}</blockquote>`,
    );
    quoteLines = [];
  }

  function closeUlTo(targetDepth) {
    while (ulDepth > targetDepth) {
      html.push('</ul>');
      ulDepth -= 1;
    }
  }

  function closeOl() {
    if (inOl) {
      html.push('</ol>');
      inOl = false;
    }
  }

  function flushLists(resetOlCounter = true) {
    closeUlTo(0);
    closeOl();
    if (resetOlCounter) olCounter = 0;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmedLeft = line.replace(/^[ \t]+/, '');

    // Fenced code blocks (supports indented fences inside numbered steps)
    if (inCode) {
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmedLeft.slice(run).trim() === '') {
        html.push(
          `<pre style="font-family:Consolas,Menlo,monospace;font-size:9.5pt;background:#F1F3F4;border:1px solid #DADCE0;padding:8pt;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;margin:0 0 10pt 0;">${escapeHtml(codeLines.join('\n'))}</pre>`,
        );
        codeLines = [];
        inCode = false;
        fenceChar = '';
        fenceLen = 0;
      } else {
        codeLines.push(line);
      }
      continue;
    }

    if (trimmedLeft[0] === '`' || trimmedLeft[0] === '~') {
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === trimmedLeft[0]) run += 1;
      if (run >= 3 && !(trimmedLeft[0] === '`' && trimmedLeft.slice(run).includes('`'))) {
        flushParagraph();
        flushBlockquote();
        // Close open <ol> tag for the block, but preserve olCounter so step 3 resumes after the code block.
        closeUlTo(0);
        closeOl();
        inCode = true;
        fenceChar = trimmedLeft[0];
        fenceLen = run;
        continue;
      }
    }

    if (!line.trim()) {
      flushParagraph();
      flushBlockquote();
      closeUlTo(0);
      closeOl();
      continue;
    }

    // Horizontal rule
    if (/^\s*(?:[-*_]\s*){3,}$/.test(line)) {
      flushParagraph();
      flushBlockquote();
      flushLists(true);
      html.push('<hr style="border:none;border-top:1px solid #DADCE0;margin:12pt 0;">');
      continue;
    }

    // GFM Table
    if (isTableRow(line) && i + 1 < lines.length && isTableSeparatorRow(lines[i + 1])) {
      flushParagraph();
      flushBlockquote();
      flushLists(true);
      const headers = splitTableCells(line);
      const tableRows = [];
      i += 2;
      while (
        i < lines.length &&
        lines[i].trim() &&
        lines[i].includes('|') &&
        (lines[i].trim().startsWith('|') || splitTableCells(lines[i]).length >= 2)
      ) {
        tableRows.push(splitTableCells(lines[i]));
        i += 1;
      }
      i -= 1;

      const thead =
        '<thead><tr>' +
        headers
          .map(
            (h) =>
              `<th style="border:1px solid #DADCE0;background:#F1F3F4;padding:5pt 8pt;text-align:left;font-weight:700;">${formatInlineHtml(h)}</th>`,
          )
          .join('') +
        '</tr></thead>';
      const tbody =
        '<tbody>' +
        tableRows
          .map(
            (row) =>
              '<tr>' +
              headers
                .map(
                  (_, colIdx) =>
                    `<td style="border:1px solid #DADCE0;padding:5pt 8pt;vertical-align:top;overflow-wrap:anywhere;word-break:break-word;">${formatInlineHtml(row[colIdx] ?? '')}</td>`,
                )
                .join('') +
              '</tr>',
          )
          .join('') +
        '</tbody>';
      html.push(
        `<table style="border-collapse:collapse;width:100%;font-family:Calibri,Arial,sans-serif;font-size:10.5pt;margin:0 0 10pt 0;">${thead}${tbody}</table>`,
      );
      continue;
    }

    // Headings H1-H6
    const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      flushParagraph();
      flushBlockquote();
      flushLists(true);
      const level = headingMatch[1].length;
      const sizeMap = ['16pt', '13.5pt', '12pt', '11pt', '10.5pt', '10pt'];
      const size = sizeMap[level - 1] ?? '10pt';
      html.push(
        `<h${level} style="font-family:Calibri,Arial,sans-serif;font-size:${size};font-weight:700;margin:12pt 0 6pt 0;">${formatInlineHtml(headingMatch[2])}</h${level}>`,
      );
      continue;
    }

    // Blockquote
    const quoteMatch = line.match(/^\s*>\s?(.*)$/);
    if (quoteMatch) {
      flushParagraph();
      flushLists(true);
      quoteLines.push(quoteMatch[1]);
      continue;
    }
    flushBlockquote();

    // Bullet lists (with nesting)
    const bulletMatch = line.match(/^([ \t]*)[-*+]\s+(.*)$/);
    if (bulletMatch) {
      flushParagraph();
      closeOl();
      const rawIndent = bulletMatch[1].replace(/\t/g, '  ').length;
      const depth = Math.min(4, Math.floor(rawIndent / 2) + 1);
      if (depth > ulDepth) {
        while (ulDepth < depth) {
          const margin = ulDepth === 0 ? '0 0 10pt 18pt' : '2pt 0 4pt 18pt';
          html.push(`<ul style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:${margin};">`);
          ulDepth += 1;
        }
      } else if (depth < ulDepth) {
        closeUlTo(depth);
      }
      html.push(`<li style="margin:0 0 4pt 0;">${formatInlineHtml(bulletMatch[2])}</li>`);
      continue;
    }

    // Numbered lists (preserve numbering across fenced code blocks)
    const numMatch = line.match(/^\s*(\d+)\.\s+(.*)$/);
    if (numMatch) {
      flushParagraph();
      closeUlTo(0);
      const explicitNum = Number(numMatch[1]);
      if (!inOl) {
        if (explicitNum === 1 || olCounter === 0) {
          olCounter = explicitNum;
        }
        const startAttr = olCounter > 1 ? ` start="${olCounter}"` : '';
        html.push(
          `<ol${startAttr} style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:0 0 10pt 18pt;">`,
        );
        inOl = true;
      }
      html.push(`<li style="margin:0 0 4pt 0;">${formatInlineHtml(numMatch[2])}</li>`);
      olCounter += 1;
      continue;
    }

    flushLists(true);
    paragraphLines.push(line);
  }

  if (inCode && codeLines.length > 0) {
    html.push(
      `<pre style="font-family:Consolas,Menlo,monospace;font-size:9.5pt;background:#F1F3F4;border:1px solid #DADCE0;padding:8pt;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;margin:0 0 10pt 0;">${escapeHtml(codeLines.join('\n'))}</pre>`,
    );
  }
  flushParagraph();
  flushBlockquote();
  flushLists(true);

  return html.join('\n');
}

export function markdownToPlainText(markdown) {
  const lines = stripHtmlCommentsOutsideCode(markdown).split('\n');
  const out = [];
  let inCode = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (const line of lines) {
    const trimmedLeft = line.replace(/^[ \t]+/, '');
    if (inCode) {
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === fenceChar) run += 1;
      if (run >= fenceLen && trimmedLeft.slice(run).trim() === '') {
        inCode = false;
        fenceChar = '';
        fenceLen = 0;
      } else {
        out.push(line);
      }
      continue;
    }

    if (trimmedLeft[0] === '`' || trimmedLeft[0] === '~') {
      let run = 0;
      while (run < trimmedLeft.length && trimmedLeft[run] === trimmedLeft[0]) run += 1;
      if (run >= 3 && !(trimmedLeft[0] === '`' && trimmedLeft.slice(run).includes('`'))) {
        inCode = true;
        fenceChar = trimmedLeft[0];
        fenceLen = run;
        continue;
      }
    }

    const codeSpans = [];
    let cleaned = line
      .replace(/^#{1,6}\s+/, '')
      .replace(/^\s*>\s?/, '');

    // Protect multi-backtick inline code spans before stripping emphasis markers
    cleaned = protectInlineCodeSpans(cleaned, (code) => {
      const token = `\uE000CODE${codeSpans.length}\uE000`;
      codeSpans.push(code);
      return token;
    });

    cleaned = cleaned
      .replace(/\[([^\]\n]+)\]\(([^)\n]+)\)/g, '$1 ($2)')
      .replace(/\*\*([^\s*](?:[^*\n]*[^\s*])?)\*\*/g, '$1')
      .replace(
        /(^|[\s([{"'])\*([A-Za-z0-9](?:[^*\n]*[A-Za-z0-9.!?])?)\*(?=$|[\s.,;:!?)\]}"'])/g,
        '$1$2',
      )
      .replace(/\uE000CODE(\d+)\uE000/g, (_, idx) => codeSpans[Number(idx)] ?? '');

    out.push(cleaned);
  }

  return out.join('\n').trim();
}
