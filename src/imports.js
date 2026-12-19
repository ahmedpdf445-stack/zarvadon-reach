// A tolerant JS/TS tokenizer and module-specifier extractor.
//
// Why not a real parser: this runs on source trees we do not control, including
// files that do not compile (partial checkouts, JSX, decorators). A tokenizer
// that only has to find import/require/export specifiers survives that, and it
// keeps the tool at zero runtime dependencies.

const ID_START = /[A-Za-z_$\u0080-\uffff]/;
const ID_PART = /[A-Za-z0-9_$\u0080-\uffff]/;
const REGEX_PREV = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%',
  '<', '>', '~', '^', '=>', 'return', 'typeof', 'case', 'in', 'of', 'new', 'delete',
]);

export function tokenize(src) {
  const toks = [];
  let i = 0, line = 1, col = 1;
  const n = src.length;
  const push = (t, v, extra) => {
    toks.push({ t, v, line, col, ...(extra || {}) });
  };
  const bump = (s) => {
    for (let k = 0; k < s.length; k++) {
      if (s[k] === '\n') { line++; col = 1; } else col++;
    }
    i += s.length;
  };

  while (i < n) {
    const c = src[i];
    // whitespace
    if (c === '\n' || c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v' || c === '\u00a0' || c === '\ufeff') {
      bump(c);
      continue;
    }
    // comments
    if (c === '/' && src[i + 1] === '/') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      bump(src.slice(i, j));
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let j = i + 2;
      while (j < n && !(src[j] === '*' && src[j + 1] === '/')) j++;
      bump(src.slice(i, Math.min(j + 2, n)));
      continue;
    }
    // strings
    if (c === '"' || c === "'") {
      const startLine = line, startCol = col;
      let j = i + 1, out = '';
      while (j < n) {
        const d = src[j];
        if (d === '\\') { out += src[j + 1] ?? ''; j += 2; continue; }
        if (d === c) break;
        if (d === '\n') break; // unterminated; recover
        out += d;
        j++;
      }
      const raw = src.slice(i, Math.min(j + 1, n));
      toks.push({ t: 'str', v: out, line: startLine, col: startCol, quote: c });
      bump(raw);
      continue;
    }
    // template literal (kept as one token; expressions inside are not re-scanned)
    if (c === '`') {
      const startLine = line, startCol = col;
      let j = i + 1, out = '';
      let depth = 0;
      while (j < n) {
        const d = src[j];
        if (d === '\\') { out += src[j + 1] ?? ''; j += 2; continue; }
        if (depth === 0 && d === '`') break;
        if (d === '$' && src[j + 1] === '{') { depth++; out += '${'; j += 2; continue; }
        if (depth > 0 && d === '}') { depth--; out += '}'; j++; continue; }
        out += d;
        j++;
      }
      const raw = src.slice(i, Math.min(j + 1, n));
      toks.push({ t: 'tmpl', v: out, line: startLine, col: startCol });
      bump(raw);
      continue;
    }
    // numbers
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
      let j = i;
      while (j < n && /[0-9a-fA-FxXoObBeE._n]/.test(src[j])) j++;
      toks.push({ t: 'num', v: src.slice(i, j), line, col });
      bump(src.slice(i, j));
      continue;
    }
    // identifiers / keywords
    if (ID_START.test(c)) {
      let j = i;
      while (j < n && ID_PART.test(src[j])) j++;
      toks.push({ t: 'id', v: src.slice(i, j), line, col });
      bump(src.slice(i, j));
      continue;
    }
    // regex or division
    if (c === '/') {
      const prev = toks[toks.length - 1];
      const prevOk = !prev || (prev.t === 'punct' && REGEX_PREV.has(prev.v)) ||
        (prev.t === 'id' && REGEX_PREV.has(prev.v));
      if (prevOk) {
        let j = i + 1, inClass = false, ok = false;
        while (j < n) {
          const d = src[j];
          if (d === '\\') { j += 2; continue; }
          if (d === '[') inClass = true;
          else if (d === ']') inClass = false;
          else if (d === '/' && !inClass) { ok = true; break; }
          else if (d === '\n') break;
          j++;
        }
        if (ok) {
          let k = j + 1;
          while (k < n && /[a-z]/.test(src[k])) k++;
          toks.push({ t: 're', v: src.slice(i, k), line, col });
          bump(src.slice(i, k));
          continue;
        }
      }
      toks.push({ t: 'punct', v: '/', line, col });
      bump('/');
      continue;
    }
    // multi-char punctuation we care about
    const three = src.slice(i, i + 3);
    const two = src.slice(i, i + 2);
    if (two === '=>' || two === '?.' || two === '++' || two === '--') {
      toks.push({ t: 'punct', v: two, line, col });
      bump(two);
      continue;
    }
    toks.push({ t: 'punct', v: c, line, col });
    bump(c);
  }
  return toks;
}

const STOP = new Set([';', 'const', 'let', 'var', 'function', 'class', 'if', 'for', 'while', 'return']);

// Extract module specifiers with their kind and source position.
// kinds: static | side-effect | dynamic | require | export-from | type-only
export function extractSpecifiers(src, { file = '' } = {}) {
  const toks = tokenize(src);
  const out = [];
  const at = (t) => `${file}:${t.line}:${t.col}`;

  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.t !== 'id') continue;

    if (t.v === 'import') {
      const n1 = toks[i + 1];
      if (!n1) continue;
      if (n1.t === 'punct' && n1.v === '.') continue;       // import.meta
      if (n1.t === 'punct' && n1.v === '(') {                // dynamic import
        const arg = toks[i + 2];
        const after = toks[i + 3];
        const literal = arg && (arg.t === 'str' || (arg.t === 'tmpl' && !arg.v.includes('${')));
        const concatenated = after && after.t === 'punct' && after.v === '+';
        if (literal && !concatenated) {
          out.push({ specifier: arg.v, kind: 'dynamic', loc: at(t), line: t.line, col: t.col });
        } else {
          out.push({ specifier: null, kind: 'dynamic-unknown', loc: at(t), line: t.line, col: t.col });
        }
        continue;
      }
      if (n1.t === 'str') {                                  // import 'x'
        out.push({ specifier: n1.v, kind: 'side-effect', loc: at(t), line: t.line, col: t.col });
        continue;
      }
      // import ... from 'x'   (optionally `import type`)
      let typeOnly = n1.t === 'id' && n1.v === 'type' && !(toks[i + 2] && toks[i + 2].t === 'id' && toks[i + 2].v === 'from');
      let sawFrom = false;
      let allInlineType = false, inlineCount = 0, inlineTypeCount = 0;
      let j = i + 1;
      for (; j < Math.min(i + 40, toks.length); j++) {
        const k = toks[j];
        if (k.t === 'punct' && k.v === '{') {
          // count inline `type` modifiers
          let depth = 0;
          for (let m = j; m < Math.min(j + 40, toks.length); m++) {
            const q = toks[m];
            if (q.t === 'punct' && q.v === '{') depth++;
            if (q.t === 'punct' && q.v === '}') { depth--; if (depth === 0) { j = m; break; } }
            if (q.t === 'id' && q.v === 'type' && toks[m + 1] && toks[m + 1].t === 'id') inlineTypeCount++;
            if (q.t === 'id' && toks[m + 1] && (toks[m + 1].v === ',' || toks[m + 1].v === '}') && q.v !== 'type') inlineCount++;
          }
          continue;
        }
        if (k.t === 'id' && k.v === 'from') { sawFrom = true; continue; }
        if (sawFrom && k.t === 'str') {
          allInlineType = inlineCount > 0 && inlineTypeCount >= inlineCount;
          out.push({
            specifier: k.v,
            kind: typeOnly || allInlineType ? 'type-only' : 'static',
            loc: at(t), line: t.line, col: t.col,
          });
          i = j;
          break;
        }
        if ((k.t === 'punct' && k.v === ';') || (k.t === 'id' && STOP.has(k.v))) break;
      }
      continue;
    }

    if (t.v === 'export') {
      let j = i + 1;
      for (; j < Math.min(i + 40, toks.length); j++) {
        const k = toks[j];
        if (k.t === 'id' && k.v === 'from') {
          const s = toks[j + 1];
          if (s && s.t === 'str') {
            out.push({ specifier: s.v, kind: 'export-from', loc: at(t), line: t.line, col: t.col });
            i = j + 1;
          }
          break;
        }
        if ((k.t === 'punct' && k.v === ';') || (k.t === 'id' && (k.v === 'const' || k.v === 'function' || k.v === 'class'))) break;
      }
      continue;
    }

    if (t.v === 'require') {
      const n1 = toks[i + 1];
      if (n1 && n1.t === 'punct' && n1.v === '(') {
        const arg = toks[i + 2];
        const after = toks[i + 3];
        const concatenated = after && after.t === 'punct' && after.v === '+';
        if (arg && arg.t === 'str' && !concatenated) {
          out.push({ specifier: arg.v, kind: 'require', loc: at(t), line: t.line, col: t.col });
        } else {
          out.push({ specifier: null, kind: 'require-unknown', loc: at(t), line: t.line, col: t.col });
        }
      }
    }
  }
  return out;
}

// Package name from a bare specifier: "@scope/pkg/sub" -> "@scope/pkg"
export function packageName(spec) {
  if (!spec) return null;
  if (spec.startsWith('node:') || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('#')) return null;
  const parts = spec.split('/');
  if (spec.startsWith('@')) return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null;
  return parts[0] || null;
}
