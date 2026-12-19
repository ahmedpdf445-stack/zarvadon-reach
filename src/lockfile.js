// Reads npm lockfiles (v1, v2, v3) and the project manifest into one graph of
// installed packages with parent edges, so we can tell what is a dev-only
// subtree, what a package's dependents are, and where an upgrade lands.

import fs from 'node:fs';
import path from 'node:path';

function readJson(p) {
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

export function findProject(root) {
  const lock = path.join(root, 'package-lock.json');
  const manifest = path.join(root, 'package.json');
  if (!fs.existsSync(lock)) {
    if (fs.existsSync(path.join(root, 'yarn.lock'))) return { error: 'yarn.lock found; only npm lockfiles are supported' };
    if (fs.existsSync(path.join(root, 'pnpm-lock.yaml'))) return { error: 'pnpm-lock.yaml found; only npm lockfiles are supported' };
    return { error: 'no package-lock.json in ' + root };
  }
  return {
    lockPath: lock,
    manifestPath: fs.existsSync(manifest) ? manifest : null,
  };
}

function nameFromPath(p) {
  const marker = 'node_modules/';
  const idx = p.lastIndexOf(marker);
  if (idx === -1) return null;
  const tail = p.slice(idx + marker.length);
  const parts = tail.split('/');
  if (tail.startsWith('@')) return parts.slice(0, 2).join('/');
  return parts[0];
}

export function parseLockfile(lockJson, manifest) {
  const packages = new Map(); // install path -> package record
  const lv = lockJson.lockfileVersion || 1;

  if (lv >= 2 && lockJson.packages) {
    for (const [p, entry] of Object.entries(lockJson.packages)) {
      if (p === '') continue;
      const name = entry.name || nameFromPath(p);
      if (!name || !entry.version) continue;
      packages.set(p, {
        name,
        version: entry.version,
        path: p,
        dev: entry.dev === true,
        optional: entry.optional === true,
        license: entry.license || '',
        deps: { ...(entry.dependencies || {}), ...(entry.optionalDependencies || {}), ...(entry.peerDependencies || {}) },
        dependents: [],
      });
    }
  } else if (lockJson.dependencies) {
    // v1: nested tree
    const walk = (deps, prefix, inheritedDev) => {
      for (const [name, entry] of Object.entries(deps || {})) {
        if (!entry.version) continue;
        const p = `${prefix}node_modules/${name}`;
        const dev = entry.dev === true || inheritedDev;
        packages.set(p, {
          name,
          version: entry.version,
          path: p,
          dev,
          optional: entry.optional === true,
          license: entry.license || '',
          deps: { ...(entry.requires || {}) },
          dependents: [],
        });
        if (entry.dependencies) walk(entry.dependencies, p + '/', dev);
      }
    };
    walk(lockJson.dependencies, '', false);
  }

  // Resolve parent edges using node resolution semantics.
  for (const [p, pkg] of packages) {
    for (const depName of Object.keys(pkg.deps)) {
      const target = resolveDepPath(packages, p, depName);
      if (target) {
        packages.get(target).dependents.push({ path: p, name: pkg.name, version: pkg.version, range: pkg.deps[depName] });
      }
    }
  }

  // Root edges come from the manifest so we know which are direct.
  const direct = new Map(); // name -> {range, dev}
  const rootPkg = manifest || lockJson.packages?.[''] || {};
  for (const [name, range] of Object.entries(rootPkg.dependencies || {})) direct.set(name, { range, dev: false });
  for (const [name, range] of Object.entries(rootPkg.devDependencies || {})) {
    if (!direct.has(name)) direct.set(name, { range, dev: true });
  }
  for (const [name, range] of Object.entries(rootPkg.optionalDependencies || {})) {
    if (!direct.has(name)) direct.set(name, { range, dev: false, optional: true });
  }

  const byName = new Map();
  for (const pkg of packages.values()) {
    if (!byName.has(pkg.name)) byName.set(pkg.name, []);
    byName.get(pkg.name).push(pkg);
  }

  return {
    lockfileVersion: lv,
    rootName: rootPkg.name || '(root)',
    rootVersion: rootPkg.version || '',
    packages,
    byName,
    direct,
  };
}

// Node module resolution: from a package's install path, look for
// <path>/node_modules/<name>, then walk up toward the root.
export function resolveDepPath(packages, fromPath, depName) {
  let base = fromPath;
  while (true) {
    const candidate = base ? `${base}/node_modules/${depName}` : `node_modules/${depName}`;
    if (packages.has(candidate)) return candidate;
    const idx = base.lastIndexOf('/node_modules/');
    if (idx === -1) {
      if (base === '') return packages.has(`node_modules/${depName}`) ? `node_modules/${depName}` : null;
      base = '';
      continue;
    }
    base = base.slice(0, idx);
  }
}

export function loadProject(root) {
  const found = findProject(root);
  if (found.error) return { error: found.error };
  const lockJson = readJson(found.lockPath);
  const manifest = found.manifestPath ? readJson(found.manifestPath) : null;
  const parsed = parseLockfile(lockJson, manifest);
  return { ...parsed, root, lockPath: found.lockPath, manifest, manifestPath: found.manifestPath };
}
