// Builds the project's own module graph and answers one question: which
// installed packages can actually be loaded at runtime from the app's entry
// points, and through which file/line does the app reach them.

import fs from 'node:fs';
import path from 'node:path';
import { extractSpecifiers, packageName } from './imports.js';

const SOURCE_EXT = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts'];
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt', '.svelte-kit', 'vendor', '.cache', 'tmp', '.turbo', 'target', '__pycache__', '.venv', 'venv']);
const TEST_RE = /(^|[\\/])(__tests__|__mocks__|test|tests|spec|e2e|cypress|playwright)([\\/]|$)|\.(test|spec)\.[cm]?[jt]sx?$/;

export function isTestFile(rel) {
  return TEST_RE.test(rel);
}

export function walkSource(root, { maxFiles = 20000 } = {}) {
  const files = [];
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    const dir = path.join(root, rel);
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        stack.push(childRel);
      } else if (e.isFile()) {
        if (SOURCE_EXT.includes(path.extname(e.name))) {
          files.push(childRel);
          if (files.length >= maxFiles) return files;
        }
      }
    }
  }
  return files;
}

function tryResolveFile(root, absBase) {
  const candidates = [];
  candidates.push(absBase);
  for (const ext of SOURCE_EXT) candidates.push(absBase + ext);
  for (const ext of SOURCE_EXT) candidates.push(path.join(absBase, 'index' + ext));
  for (const c of candidates) {
    try {
      if (fs.statSync(c).isFile()) return c;
    } catch { /* keep looking */ }
  }
  return null;
}

function collectExportTargets(node, acc) {
  if (!node) return acc;
  if (typeof node === 'string') { acc.push(node); return acc; }
  if (Array.isArray(node)) { for (const n of node) collectExportTargets(n, acc); return acc; }
  if (typeof node === 'object') {
    for (const v of Object.values(node)) collectExportTargets(v, acc);
  }
  return acc;
}

export function detectEntries(root, manifest) {
  const entries = [];
  const add = (p) => {
    if (!p) return;
    const abs = path.resolve(root, p.replace(/^\.\//, ''));
    const resolved = tryResolveFile(root, abs);
    if (resolved) {
      const rel = path.relative(root, resolved).split(path.sep).join('/');
      if (!entries.includes(rel)) entries.push(rel);
    }
  };
  if (manifest) {
    add(manifest.main);
    add(manifest.module);
    if (typeof manifest.browser === 'string') add(manifest.browser);
    if (typeof manifest.bin === 'string') add(manifest.bin);
    else if (manifest.bin && typeof manifest.bin === 'object') Object.values(manifest.bin).forEach(add);
    collectExportTargets(manifest.exports, []).forEach(add);
  }
  for (const guess of ['src/index', 'index', 'lib/index', 'src/main', 'src/app', 'src/server', 'app', 'server', 'src/cli', 'bin/cli']) {
    if (entries.length && guess !== 'src/index' && guess !== 'index') continue;
    add(guess);
  }
  return entries;
}

export function buildGraph(root, manifest, { entryOverride = [] } = {}) {
  const files = walkSource(root);
  const fileSet = new Set(files);
  const imports = new Map();   // rel -> [{specifier, kind, loc, line}]
  const dynamicUnknown = [];
  for (const rel of files) {
    let src;
    try { src = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { continue; }
    const specs = extractSpecifiers(src, { file: rel });
    imports.set(rel, specs);
    for (const s of specs) if (s.kind === 'dynamic-unknown' || s.kind === 'require-unknown') dynamicUnknown.push(s);
  }

  // Resolve relative specifiers to files, bare ones to packages.
  const edges = new Map();      // rel -> [rel]
  const pkgSites = new Map();   // pkgName -> [{file, line, loc, kind, specifier}]
  let unresolved = 0;
  for (const [rel, specs] of imports) {
    const out = [];
    for (const s of specs) {
      if (!s.specifier) continue;
      if (s.specifier.startsWith('.')) {
        const abs = path.resolve(path.dirname(path.join(root, rel)), s.specifier);
        const resolved = tryResolveFile(root, abs);
        if (resolved) {
          const target = path.relative(root, resolved).split(path.sep).join('/');
          if (fileSet.has(target)) out.push(target);
        } else {
          unresolved++;
        }
      } else if (!s.specifier.startsWith('/') && !s.specifier.startsWith('#')) {
        const name = packageName(s.specifier);
        if (!name || s.specifier.startsWith('node:')) continue;
        if (!pkgSites.has(name)) pkgSites.set(name, []);
        pkgSites.get(name).push({ file: rel, line: s.line, loc: s.loc, kind: s.kind, specifier: s.specifier });
      }
    }
    edges.set(rel, out);
  }

  let detected = detectEntries(root, manifest);
  let entrySource = 'manifest';
  if (!detected.length) {
    // A library whose manifest points at build output that is not in the tree.
    // Falling back to every non-test source file keeps the analysis from
    // silently reporting "nothing is reachable", which would be a false
    // negative in the dangerous direction.
    detected = files.filter((f) => !isTestFile(f));
    entrySource = 'all-source-files';
  }
  const entries = entryOverride.length ? entryOverride.map((e) => e.replace(/^\.\//, '')) : detected;
  if (entryOverride.length) entrySource = 'override';
  const runtimeEntries = entries.filter((e) => !isTestFile(e));

  const reach = (starts) => {
    const seen = new Set();
    const parent = new Map();
    const queue = [...starts];
    for (const s of starts) seen.add(s);
    while (queue.length) {
      const cur = queue.shift();
      for (const next of edges.get(cur) || []) {
        if (seen.has(next)) continue;
        seen.add(next);
        parent.set(next, cur);
        queue.push(next);
      }
    }
    return { seen, parent };
  };

  // The "all" graph also roots at test files: a package imported only by a test
  // is a different risk than one imported only by a build script.
  const allRoots = [...new Set([...entries, ...files.filter(isTestFile)])];
  const runtime = reach(runtimeEntries);
  const all = reach(allRoots);

  const chainTo = (parent, file, startSet) => {
    const chain = [];
    let cur = file;
    let guard = 0;
    while (cur && guard++ < 40) {
      chain.unshift(cur);
      if (startSet.has(cur)) break;
      cur = parent.get(cur);
    }
    return chain;
  };

  const runtimeSites = new Map();
  for (const [name, sites] of pkgSites) {
    const inRuntime = sites.filter((s) => runtime.seen.has(s.file));
    if (inRuntime.length) {
      runtimeSites.set(name, inRuntime.map((s) => ({ ...s, chain: chainTo(runtime.parent, s.file, new Set(runtimeEntries)) })));
    }
  }
  const testOnlySites = new Map();
  for (const [name, sites] of pkgSites) {
    if (runtimeSites.has(name)) continue;
    const reachable = sites.filter((s) => all.seen.has(s.file));
    if (reachable.length) {
      testOnlySites.set(name, reachable.map((s) => ({ ...s, chain: chainTo(all.parent, s.file, new Set(allRoots)) })));
    }
  }

  return {
    files,
    entries,
    entrySource,
    allRoots,
    runtimeEntries,
    runtimeReachable: runtime.seen,
    allReachable: all.seen,
    edges,
    imports,
    pkgSites,
    runtimeSites,
    testOnlySites,
    dynamicUnknown,
    unresolved,
  };
}
