function tokenizeWords(text) {
  return String(text || '').match(/\s+|[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g) || [];
}

function tokenizeLines(text) {
  return String(text || '').match(/[^\n]*\n|[^\n]+/g) || [];
}

function countNonWsWords(text) {
  const matches = String(text || '').match(/\S+/g);
  return matches ? matches.length : 0;
}

function coalesceOps(ops) {
  const merged = [];
  for (const op of ops) {
    if (!op.text) continue;
    if (merged.length > 0 && merged[merged.length - 1].type === op.type) {
      merged[merged.length - 1].text += op.text;
    } else {
      merged.push({ type: op.type, text: op.text });
    }
  }
  return merged;
}

/**
 * Reorder adjacent non-'same' ops so deletions always precede additions
 * while preserving exact text inside each type.
 */
function normalizeOpOrder(ops) {
  const out = [];
  let dels = '';
  let adds = '';
  const flush = () => {
    if (dels) out.push({ type: 'del', text: dels });
    if (adds) out.push({ type: 'add', text: adds });
    dels = '';
    adds = '';
  };
  for (const op of ops) {
    if (op.type === 'same') {
      flush();
      out.push(op);
    } else if (op.type === 'del') {
      dels += op.text;
    } else {
      adds += op.text;
    }
  }
  flush();
  return coalesceOps(out);
}

/**
 * Bounded Myers shortest-edit-script diff over token arrays.
 * Returns [{ type: 'same' | 'del' | 'add', text }].
 */
function myersDiff(aTokens, bTokens, maxD = 2500) {
  let prefix = 0;
  const minLen = Math.min(aTokens.length, bTokens.length);
  while (prefix < minLen && aTokens[prefix] === bTokens[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < aTokens.length - prefix &&
    suffix < bTokens.length - prefix &&
    aTokens[aTokens.length - 1 - suffix] === bTokens[bTokens.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const out = [];
  if (prefix > 0) {
    out.push({ type: 'same', text: aTokens.slice(0, prefix).join('') });
  }

  const a = aTokens.slice(prefix, aTokens.length - suffix);
  const b = bTokens.slice(prefix, bTokens.length - suffix);
  const n = a.length;
  const m = b.length;

  if (n === 0 && m > 0) {
    out.push({ type: 'add', text: b.join('') });
  } else if (m === 0 && n > 0) {
    out.push({ type: 'del', text: a.join('') });
  } else if (n > 0 && m > 0) {
    const limit = Math.min(maxD, n + m);
    const offset = limit;
    const v = new Int32Array(2 * limit + 1);
    const trace = [];
    let foundD = -1;

    for (let d = 0; d <= limit; d += 1) {
      trace.push(v.slice(offset - d, offset + d + 1));
      for (let k = -d; k <= d; k += 2) {
        let x;
        if (k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1])) {
          x = v[offset + k + 1];
        } else {
          x = v[offset + k - 1] + 1;
        }
        let y = x - k;
        while (x < n && y < m && a[x] === b[y]) {
          x += 1;
          y += 1;
        }
        v[offset + k] = x;
        if (x >= n && y >= m) {
          foundD = d;
          break;
        }
      }
      if (foundD !== -1) break;
    }

    if (foundD === -1) {
      // Fallback only when two slices have more than maxD edits between them.
      out.push({ type: 'del', text: a.join('') });
      out.push({ type: 'add', text: b.join('') });
    } else {
      const rev = [];
      let x = n;
      let y = m;

      for (let d = foundD; d > 0; d -= 1) {
        const prev = trace[d]; // snapshot of v[offset - d .. offset + d] before step d
        const k = x - y;
        let prevK;
        if (k === -d || (k !== d && prev[k - 1 + d] < prev[k + 1 + d])) {
          prevK = k + 1;
        } else {
          prevK = k - 1;
        }
        const prevX = prev[prevK + d];
        const prevY = prevX - prevK;

        while (x > prevX && y > prevY) {
          rev.push({ type: 'same', text: a[x - 1] });
          x -= 1;
          y -= 1;
        }
        if (x === prevX) {
          rev.push({ type: 'add', text: b[y - 1] });
          y -= 1;
        } else {
          rev.push({ type: 'del', text: a[x - 1] });
          x -= 1;
        }
      }

      while (x > 0 && y > 0) {
        rev.push({ type: 'same', text: a[x - 1] });
        x -= 1;
        y -= 1;
      }

      rev.reverse();
      out.push(...rev);
    }
  }

  if (suffix > 0) {
    out.push({ type: 'same', text: aTokens.slice(aTokens.length - suffix).join('') });
  }

  return normalizeOpOrder(out);
}

/**
 * Two-tier hierarchical diff:
 * 1) Line-level Myers diff isolates untouched lines/paragraphs in O(N*D).
 * 2) Word-level Myers diff refines each changed hunk inline.
 */
export function computeDiffBlocks(original, updated) {
  const orig = String(original ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const upd = String(updated ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  if (orig === upd) {
    const lineCount = orig ? tokenizeLines(orig).length : 0;
    return {
      blocks: orig ? [{ kind: 'unchanged', text: orig, lineCount }] : [],
      stats: { changedBlocks: 0, deletedWords: 0, addedWords: 0, unchangedLines: lineCount },
    };
  }

  const lineOps = myersDiff(tokenizeLines(orig), tokenizeLines(upd));
  const blocks = [];
  let changedBlocks = 0;
  let deletedWords = 0;
  let addedWords = 0;
  let unchangedLines = 0;

  let i = 0;
  while (i < lineOps.length) {
    const op = lineOps[i];
    if (op.type === 'same') {
      const lineCount = tokenizeLines(op.text).length;
      unchangedLines += lineCount;
      blocks.push({ kind: 'unchanged', text: op.text, lineCount });
      i += 1;
      continue;
    }

    let delText = '';
    let addText = '';
    while (i < lineOps.length && lineOps[i].type !== 'same') {
      if (lineOps[i].type === 'del') delText += lineOps[i].text;
      else addText += lineOps[i].text;
      i += 1;
    }

    // Split multi-paragraph pure deletions/additions into separate hunks on blank-line boundaries
    // so deleting two distinct paragraphs reports 2 changes instead of collapsing into 1.
    const subChunks = [];
    if ((!addText || !delText) && (delText || addText).includes('\n\n')) {
      const target = delText || addText;
      const type = delText ? 'del' : 'add';
      const pieces = target.split(/(\n{2,})/);
      for (const piece of pieces) {
        if (!piece) continue;
        if (/^\n{2,}$/.test(piece)) {
          if (subChunks.length > 0) subChunks[subChunks.length - 1].raw += piece;
          else subChunks.push({ raw: piece, type });
        } else {
          subChunks.push({ raw: piece, type });
        }
      }
    }

    if (subChunks.length > 1) {
      for (const sc of subChunks) {
        const wCount = countNonWsWords(sc.raw);
        if (wCount === 0) {
          blocks.push({ kind: 'unchanged', text: sc.raw, lineCount: tokenizeLines(sc.raw).length });
          continue;
        }
        changedBlocks += 1;
        if (sc.type === 'del') deletedWords += wCount;
        else addedWords += wCount;
        blocks.push({
          kind: 'changed',
          parts: [{ type: sc.type, text: sc.raw }],
          deletedWords: sc.type === 'del' ? wCount : 0,
          addedWords: sc.type === 'add' ? wCount : 0,
        });
      }
      continue;
    }

    const parts = myersDiff(tokenizeWords(delText), tokenizeWords(addText));
    let blockDelWords = 0;
    let blockAddWords = 0;
    for (const part of parts) {
      if (part.type === 'del') blockDelWords += countNonWsWords(part.text);
      else if (part.type === 'add') blockAddWords += countNonWsWords(part.text);
    }

    changedBlocks += 1;
    deletedWords += blockDelWords;
    addedWords += blockAddWords;
    blocks.push({
      kind: 'changed',
      parts,
      deletedWords: blockDelWords,
      addedWords: blockAddWords,
    });
  }

  return {
    blocks,
    stats: { changedBlocks, deletedWords, addedWords, unchangedLines },
  };
}

/**
 * Word-level diff returning [{ type: 'same' | 'del' | 'add', text }].
 * Uses two-tier Myers diff so large documents stay surgical and fast.
 */
export function computeWordDiff(original, updated) {
  const { blocks } = computeDiffBlocks(original, updated);
  const ops = [];
  for (const block of blocks) {
    if (block.kind === 'unchanged') {
      ops.push({ type: 'same', text: block.text });
    } else {
      ops.push(...block.parts);
    }
  }
  return coalesceOps(ops);
}
