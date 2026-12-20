function tokenize(text) {
  return String(text || '').match(/\s+|\S+/g) || [];
}

function coalesceTokens(tokens) {
  const merged = [];
  for (const t of tokens) {
    if (merged.length > 0 && merged[merged.length - 1].type === t.type) {
      merged[merged.length - 1].text += t.text;
    } else {
      merged.push({ type: t.type, text: t.text });
    }
  }
  return merged;
}

/**
 * Word-level diff returning [{ type: 'same' | 'del' | 'add', text }].
 * Uses LCS for typical drafts and falls back to common-prefix/suffix on very large inputs.
 */
export function computeWordDiff(original, updated) {
  if (original === updated) {
    return original ? [{ type: 'same', text: original }] : [];
  }
  const a = tokenize(original);
  const b = tokenize(updated);

  if (a.length * b.length > 120_000) {
    let prefix = 0;
    while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
      prefix += 1;
    }
    let suffix = 0;
    while (
      suffix < a.length - prefix &&
      suffix < b.length - prefix &&
      a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
    ) {
      suffix += 1;
    }
    const out = [];
    if (prefix > 0) out.push({ type: 'same', text: a.slice(0, prefix).join('') });
    const delSlice = a.slice(prefix, a.length - suffix).join('');
    if (delSlice) out.push({ type: 'del', text: delSlice });
    const addSlice = b.slice(prefix, b.length - suffix).join('');
    if (addSlice) out.push({ type: 'add', text: addSlice });
    if (suffix > 0) out.push({ type: 'same', text: a.slice(a.length - suffix).join('') });
    return out;
  }

  const m = a.length;
  const n = b.length;
  const dp = new Uint32Array((m + 1) * (n + 1));
  const width = n + 1;

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i * width + j] = dp[(i + 1) * width + (j + 1)] + 1;
      } else {
        const down = dp[(i + 1) * width + j];
        const right = dp[i * width + (j + 1)];
        dp[i * width + j] = down >= right ? down : right;
      }
    }
  }

  const tokens = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      tokens.push({ type: 'same', text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
      tokens.push({ type: 'del', text: a[i] });
      i += 1;
    } else {
      tokens.push({ type: 'add', text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    tokens.push({ type: 'del', text: a[i] });
    i += 1;
  }
  while (j < n) {
    tokens.push({ type: 'add', text: b[j] });
    j += 1;
  }

  return coalesceTokens(tokens);
}
