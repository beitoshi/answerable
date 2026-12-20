function escapeHtml(raw) {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatInlineHtml(text) {
  let out = escapeHtml(text);
  // Inline code first
  out = out.replace(
    /`([^`]+)`/g,
    '<code style="font-family:Consolas,Menlo,monospace;font-size:10pt;background:#F1F3F4;padding:1px 4px;border-radius:3px;">$1</code>',
  );
  // Bold
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  // Italic
  out = out.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  return out;
}

/**
 * Converts Markdown into clean, XSS-safe, Word-friendly HTML with inline styles.
 * Supports headings (#/##/###), bullet/numbered lists, fenced code blocks, bold, italic, and inline code.
 */
export function markdownToWordHtml(markdown) {
  const lines = String(markdown || '').replace(/\r\n/g, '\n').split('\n');
  const html = [];
  let inCode = false;
  let codeLines = [];
  let listType = null; // 'ul' | 'ol' | null
  let paragraphLines = [];

  function flushParagraph() {
    if (paragraphLines.length === 0) return;
    const content = paragraphLines.map((l) => formatInlineHtml(l)).join('<br>');
    html.push(
      `<p style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:0 0 10pt 0;">${content}</p>`,
    );
    paragraphLines = [];
  }

  function flushList() {
    if (!listType) return;
    html.push(`</${listType}>`);
    listType = null;
  }

  for (const line of lines) {
    if (/^(```|~~~)/.test(line.trim())) {
      if (inCode) {
        html.push(
          `<pre style="font-family:Consolas,Menlo,monospace;font-size:9.5pt;background:#F1F3F4;border:1px solid #DADCE0;padding:8pt;border-radius:4px;white-space:pre-wrap;margin:0 0 10pt 0;">${escapeHtml(codeLines.join('\n'))}</pre>`,
        );
        codeLines = [];
        inCode = false;
      } else {
        flushParagraph();
        flushList();
        inCode = true;
      }
      continue;
    }

    if (inCode) {
      codeLines.push(line);
      continue;
    }

    if (!line.trim()) {
      flushParagraph();
      flushList();
      continue;
    }

    const headingMatch = line.match(/^(#{1,3})\s+(.*)$/);
    if (headingMatch) {
      flushParagraph();
      flushList();
      const level = headingMatch[1].length;
      const size = level === 1 ? '16pt' : level === 2 ? '13.5pt' : '12pt';
      html.push(
        `<h${level} style="font-family:Calibri,Arial,sans-serif;font-size:${size};font-weight:700;margin:12pt 0 6pt 0;">${formatInlineHtml(headingMatch[2])}</h${level}>`,
      );
      continue;
    }

    const bulletMatch = line.match(/^\s*[-*]\s+(.*)$/);
    if (bulletMatch) {
      flushParagraph();
      if (listType !== 'ul') {
        flushList();
        html.push('<ul style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:0 0 10pt 18pt;">');
        listType = 'ul';
      }
      html.push(`<li style="margin:0 0 4pt 0;">${formatInlineHtml(bulletMatch[1])}</li>`);
      continue;
    }

    const numMatch = line.match(/^\s*\d+\.\s+(.*)$/);
    if (numMatch) {
      flushParagraph();
      if (listType !== 'ol') {
        flushList();
        html.push('<ol style="font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.45;margin:0 0 10pt 18pt;">');
        listType = 'ol';
      }
      html.push(`<li style="margin:0 0 4pt 0;">${formatInlineHtml(numMatch[1])}</li>`);
      continue;
    }

    flushList();
    paragraphLines.push(line);
  }

  if (inCode && codeLines.length > 0) {
    html.push(
      `<pre style="font-family:Consolas,Menlo,monospace;font-size:9.5pt;background:#F1F3F4;border:1px solid #DADCE0;padding:8pt;border-radius:4px;white-space:pre-wrap;margin:0 0 10pt 0;">${escapeHtml(codeLines.join('\n'))}</pre>`,
    );
  }
  flushParagraph();
  flushList();

  return html.join('\n');
}

export function markdownToPlainText(markdown) {
  return String(markdown || '')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1$2')
    .replace(/`([^`]+)`/g, '$1')
    .trim();
}
