// Turns "package X is installed and affected" into "package X can be loaded
// when this app runs, and here is the file and line that loads it" - or into
// one of the explicit reasons it cannot.
//
// Every status is a claim with evidence attached. There is no "safe" status:
// the tool never says a package is unexploitable, only that the app does not
// load it, and it says which of those two things it checked.

export const STATUS = {
  REACHABLE: 'REACHABLE',
  REACHABLE_TRANSITIVE: 'REACHABLE_TRANSITIVE',
  TEST_ONLY: 'TEST_ONLY',
  SCRIPT_ONLY: 'SCRIPT_ONLY',
  DEV_ONLY: 'DEV_ONLY',
  NOT_IMPORTED: 'NOT_IMPORTED',
  UNKNOWN: 'UNKNOWN',
};

export const STATUS_RANK = {
  REACHABLE: 5,
  REACHABLE_TRANSITIVE: 4,
  UNKNOWN: 3,
  TEST_ONLY: 2,
  SCRIPT_ONLY: 1,
  DEV_ONLY: 1,
  NOT_IMPORTED: 0,
};

const RUNTIME_KINDS = new Set(['static', 'side-effect', 'require', 'dynamic']);

// Installed records for a package name that the app's own code would resolve:
// root-level first, because that is what `import 'x'` from the app resolves to.
function resolvedInstall(lock, name) {
  const all = lock.byName.get(name) || [];
  const root = all.find((p) => p.path === `node_modules/${name}`);
  return root || all[0] || null;
}

// Walk from a package up through its dependents until we reach a package the
// app imports directly at runtime. This is the "who drags this in" path.
function transitiveChain(lock, pkg, runtimeNames, limit = 12) {
  const seen = new Set([pkg.path]);
  const queue = [[pkg]];
  while (queue.length) {
    const path = queue.shift();
    const head = path[path.length - 1];
    if (runtimeNames.has(head.name) && path.length > 1) return path;
    if (path.length > limit) continue;
    for (const dep of head.dependents || []) {
      if (seen.has(dep.path)) continue;
      const next = lock.packages.get(dep.path);
      if (!next) continue;
      seen.add(dep.path);
      queue.push([...path, next]);
    }
  }
  return null;
}

const SYMBOL_RE = /`([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)`/g;
const NOT_SYMBOLS = new Set([
  'npm', 'github', 'require', 'import', 'package.json', 'node_modules', 'http', 'https',
  'true', 'false', 'null', 'undefined', 'string', 'number', 'object', 'function', 'module',
  'exports', 'default', 'async', 'await', 'prototype', 'constructor', 'version', 'readme',
]);

export function symbolsIn(advisory, packageName = '') {
  const text = `${advisory.summary || ''}\n${advisory.details || ''}`;
  const found = new Set();
  let m;
  while ((m = SYMBOL_RE.exec(text))) {
    const raw = m[1];
    const last = raw.split('.').pop();
    if (last.length < 3) continue;
    if (NOT_SYMBOLS.has(raw.toLowerCase())) continue;
    if (packageName && last.toLowerCase() === packageName.toLowerCase()) continue;
    if (/^\d/.test(last)) continue;
    found.add(last);
  }
  return [...found].slice(0, 12);
}

// Does any file that imports this package mention one of the advisory's
// symbols? Weak signal, and reported as such: absence is not proof, because
// property access can be dynamic.
export function symbolEvidence(symbols, files, readFile) {
  if (!symbols.length) return { verdict: 'not-listed', hits: [] };
  const hits = [];
  for (const f of files) {
    let src = '';
    try { src = readFile(f); } catch { continue; }
    for (const sym of symbols) {
      const re = new RegExp(`(^|[^A-Za-z0-9_$])${sym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^A-Za-z0-9_$]|$)`);
      if (re.test(src)) hits.push({ file: f, symbol: sym });
    }
  }
  return { verdict: hits.length ? 'referenced' : 'not-referenced', hits: hits.slice(0, 8) };
}

export function classify(lock, graph, name, { readFile = () => '' } = {}) {
  const pkg = resolvedInstall(lock, name);
  const runtimeSites = graph.runtimeSites.get(name);
  const testSites = graph.testOnlySites.get(name);
  const allSites = graph.pkgSites.get(name) || [];

  if (!graph.files.length) {
    return { status: STATUS.UNKNOWN, reason: 'no JavaScript or TypeScript source files were found to analyse', evidence: [], confidence: 'none' };
  }

  if (runtimeSites && runtimeSites.length) {
    const kinds = new Set(runtimeSites.map((s) => s.kind));
    const dynamicOnly = [...kinds].every((k) => k === 'dynamic');
    return {
      status: STATUS.REACHABLE,
      reason: dynamicOnly
        ? 'loaded at runtime through a literal dynamic import()'
        : 'loaded at runtime from an entry point of the app',
      evidence: runtimeSites.slice(0, 5).map((s) => ({
        file: s.file, line: s.line, kind: s.kind, specifier: s.specifier, chain: s.chain,
      })),
      confidence: dynamicOnly ? 'medium' : 'high',
    };
  }

  const runtimeNames = new Set([...graph.runtimeSites.keys()]);
  if (pkg) {
    const chain = transitiveChain(lock, pkg, runtimeNames);
    if (chain) {
      return {
        status: STATUS.REACHABLE_TRANSITIVE,
        reason: 'not imported by the app, but it is in the install closure of a package the app does load at runtime',
        evidence: [{
          chain: chain.map((p) => `${p.name}@${p.version}`),
          note: 'Node loads it only if one of these packages requires it; most do at import time, some lazily',
        }],
        confidence: 'medium',
      };
    }
  }

  if (testSites && testSites.length) {
    return {
      status: STATUS.TEST_ONLY,
      reason: 'imported only from test files, which are not part of the running app',
      evidence: testSites.slice(0, 5).map((s) => ({ file: s.file, line: s.line, chain: s.chain })),
      confidence: 'high',
    };
  }

  if (allSites.length) {
    return {
      status: STATUS.SCRIPT_ONLY,
      reason: 'imported, but only by files that no entry point reaches (scripts, tools, one-off jobs)',
      evidence: allSites.slice(0, 5).map((s) => ({ file: s.file, line: s.line })),
      confidence: 'medium',
    };
  }

  if (pkg && pkg.dev) {
    return { status: STATUS.DEV_ONLY, reason: 'installed as a dev-only dependency and never imported by the app or its tests', evidence: [], confidence: 'high' };
  }

  const caveats = [];
  if (graph.dynamicUnknown.length) {
    caveats.push(`${graph.dynamicUnknown.length} computed require()/import() call(s) in the source could not be resolved statically`);
  }
  return {
    status: STATUS.NOT_IMPORTED,
    reason: 'installed but never imported by any analysed file',
    evidence: [],
    confidence: caveats.length ? 'medium' : 'high',
    caveats,
  };
}

export function severityWeight(status) {
  return STATUS_RANK[status] ?? 0;
}
