// Minimal semver implementation: parse, compare, satisfies, maxSatisfying.
// Supports: exact, =, <, <=, >, >=, ^, ~, x-ranges (1.2.x, 1.x, *), hyphen ranges,
// and || unions. Prerelease handling follows the npm rule: a version with a
// prerelease tag only satisfies a range if some comparator in the same group
// shares its major.minor.patch and also carries a prerelease tag.

const VRE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/;

export function parse(v) {
  if (typeof v !== 'string') return null;
  const m = VRE.exec(v.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split('.') : [],
    build: m[5] || '',
    raw: v.trim(),
  };
}

export function valid(v) { return parse(v) ? v.trim().replace(/^v/, '') : null; }

function cmpPre(a, b) {
  if (!a.length && !b.length) return 0;
  if (!a.length) return 1;   // no prerelease > prerelease
  if (!b.length) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) { const d = Number(x) - Number(y); if (d) return d < 0 ? -1 : 1; }
    else if (nx) return -1;
    else if (ny) return 1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function compare(a, b) {
  const A = typeof a === 'string' ? parse(a) : a;
  const B = typeof b === 'string' ? parse(b) : b;
  if (!A || !B) throw new Error('invalid semver in compare: ' + a + ' / ' + b);
  for (const k of ['major', 'minor', 'patch']) {
    if (A[k] !== B[k]) return A[k] < B[k] ? -1 : 1;
  }
  return cmpPre(A.prerelease, B.prerelease);
}

const isX = (s) => s === undefined || s === '' || s === 'x' || s === 'X' || s === '*';

// Turn a partial version like "1.2" or "1" into {major,minor,patch,x:{...}}
function partial(s) {
  const parts = String(s).replace(/^v/, '').split('-')[0].split('+')[0].split('.');
  const pre = /-([0-9A-Za-z.-]+)/.exec(String(s));
  return {
    major: parts[0], minor: parts[1], patch: parts[2],
    prerelease: pre ? pre[1].split('.') : [],
  };
}

function comp(op, ver) { return { op, v: ver }; }

// Ranges that are not semver at all (npm aliases, git URLs, workspace:*,
// file: paths) get one comparator that nothing satisfies, instead of throwing
// in the middle of a scan.
const INVALID = { op: 'invalid', v: '0.0.0' };
export function isPlainRange(range) {
  return typeof range === 'string' && /^[\s\d.^~<>=|xX*v\-+A-Za-z0-9]*$/.test(range) && !/^[A-Za-z]/.test(range.trim());
}

function expandComparator(raw) {
  const t = raw.trim();
  if (/^(npm|file|git|https?|workspace|link|portal):/i.test(t) || /[\/\\]/.test(t)) return [INVALID];
  if (!t || t === '*' || t === 'x' || t === 'X') return [comp('>=', '0.0.0')];
  const m = /^(<=|>=|<|>|=|\^|~)?\s*(.+)$/.exec(t);
  if (!m) return [];
  const op = m[1] || '';
  const body = m[2];
  const p = partial(body);
  const anyMinor = isX(p.minor), anyPatch = isX(p.patch);

  if (op === '^') {
    const lo = `${p.major}.${anyMinor ? 0 : p.minor}.${anyPatch ? 0 : p.patch}${p.prerelease.length ? '-' + p.prerelease.join('.') : ''}`;
    const out = [comp('>=', lo)];
    if (Number(p.major) > 0) out.push(comp('<', `${Number(p.major) + 1}.0.0-0`));
    else if (!anyMinor && Number(p.minor) > 0) out.push(comp('<', `0.${Number(p.minor) + 1}.0-0`));
    else if (!anyMinor && !anyPatch) out.push(comp('<', `0.0.${Number(p.patch) + 1}-0`));
    else out.push(comp('<', `1.0.0-0`));
    return out;
  }
  if (op === '~') {
    const lo = `${p.major}.${anyMinor ? 0 : p.minor}.${anyPatch ? 0 : p.patch}`;
    const out = [comp('>=', lo)];
    if (anyMinor) out.push(comp('<', `${Number(p.major) + 1}.0.0-0`));
    else out.push(comp('<', `${p.major}.${Number(p.minor) + 1}.0-0`));
    return out;
  }
  if (op === '' || op === '=') {
    if (anyMinor) return [comp('>=', `${p.major}.0.0`), comp('<', `${Number(p.major) + 1}.0.0-0`)];
    if (anyPatch) return [comp('>=', `${p.major}.${p.minor}.0`), comp('<', `${p.major}.${Number(p.minor) + 1}.0-0`)];
    return [comp('=', `${p.major}.${p.minor}.${p.patch}${p.prerelease.length ? '-' + p.prerelease.join('.') : ''}`)];
  }
  // <, <=, >, >=
  let v;
  if (anyMinor) v = `${p.major}.0.0`;
  else if (anyPatch) v = `${p.major}.${p.minor}.0`;
  else v = `${p.major}.${p.minor}.${p.patch}${p.prerelease.length ? '-' + p.prerelease.join('.') : ''}`;
  if (anyMinor || anyPatch) {
    // ">=1.2" means >=1.2.0; ">1.2" means >=1.3.0; "<1.2" means <1.2.0
    if (op === '>') return [comp('>=', anyMinor ? `${Number(p.major) + 1}.0.0` : `${p.major}.${Number(p.minor) + 1}.0`)];
    return [comp(op, v)];
  }
  return [comp(op, v)];
}

export function parseRange(range) {
  const raw = String(range == null ? '*' : range).trim();
  return raw.split('||').map((groupRaw) => {
    let group = groupRaw.trim().replace(/(\S)\s+-\s+(\S)/g, '$1\t-\t$2');
    const set = [];
    if (group.includes('\t-\t')) {
      const [lo, hi] = group.split('\t-\t');
      set.push(...expandComparator('>=' + lo.trim()));
      const hp = partial(hi.trim());
      set.push(...expandComparator('<' + (isX(hp.patch) ? `${hp.major}.${Number(hp.minor) + 1}.0-0` : `${hp.major}.${hp.minor}.${hp.patch}`)));
      return { set, any: false };
    }
    const parts = group.replace(/\s+/g, ' ').trim().split(' ').filter(Boolean);
    if (!parts.length) return { set: [comp('>=', '0.0.0')], any: true };
    for (const p of parts) set.push(...expandComparator(p));
    return { set, any: false };
  });
}

function testComp(c, v) {
  if (c.op === 'invalid') return false;
  const V = parse(v);
  const target = parse(c.v);
  if (!V || !target) return false;
  const d = compare(V, target);
  switch (c.op) {
    case '=': return d === 0;
    case '>': return d > 0;
    case '>=': return d >= 0;
    case '<': return d < 0;
    case '<=': return d <= 0;
    default: return false;
  }
}

export function satisfies(version, range) {
  const V = parse(version);
  if (!V) return false;
  if (!isPlainRange(range)) return false;
  for (const group of parseRange(range)) {
    if (group.any) return true;
    if (group.set.some((c) => c.op === 'invalid')) continue;
    if (!group.set.every((c) => testComp(c, version))) continue;
    if (V.prerelease.length) {
      // npm rule: prerelease only allowed if a comparator with same [maj,min,patch]
      // and a prerelease tag also satisfies.
      const allowed = group.set.some((c) => {
        const t = parse(c.v);
        return t && t.prerelease.length &&
          t.major === V.major && t.minor === V.minor && t.patch === V.patch;
      });
      if (!allowed) continue;
    }
    return true;
  }
  return false;
}

export function maxSatisfying(versions, range) {
  let best = null;
  for (const v of versions) {
    if (!satisfies(v, range)) continue;
    if (best === null || compare(v, best) > 0) best = v;
  }
  return best;
}

export function sortVersions(versions) {
  return [...versions].filter((v) => parse(v)).sort(compare);
}

// Versions strictly greater than `version`, ascending.
export function versionsAfter(versions, version) {
  return sortVersions(versions).filter((v) => compare(v, version) > 0);
}

export function bumpType(from, to) {
  const a = parse(from), b = parse(to);
  if (!a || !b) return 'unknown';
  if (b.major !== a.major) return 'major';
  if (b.minor !== a.minor) return 'minor';
  if (b.patch !== a.patch) return 'patch';
  return a.prerelease.join('.') === b.prerelease.join('.') ? 'none' : 'prerelease';
}
