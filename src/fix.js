// Remediation, computed rather than guessed: the smallest published version
// that leaves the affected range, whether existing dependents' ranges already
// allow it, and what that means for the install tree.

import { satisfies, bumpType, compare, sortVersions, parse, isPlainRange } from './semver.js';
import { affectedRangeFor } from './osv.js';

// The smallest published version at or above what is installed that the
// advisory does not cover. Stricter than "the first fixed event", because one
// advisory can carry several affected ranges.
export function firstUnaffected(advisory, name, versions, installed) {
  const installedPre = (parse(installed) || { prerelease: [] }).prerelease.length > 0;
  const candidates = sortVersions(versions).filter((v) => {
    if (compare(v, installed) <= 0) return false;
    const pre = (parse(v) || { prerelease: [] }).prerelease.length > 0;
    return installedPre || !pre;
  });
  for (const v of candidates) {
    if (!affectedRangeFor(advisory, name, v)) return v;
  }
  return null;
}

export function directAncestors(lock, pkg) {
  // Packages the app itself declares that lead down to this one.
  const out = new Map();
  const walk = (node, path, seen) => {
    if (lock.direct.has(node.name)) {
      out.set(node.name, path);
      return;
    }
    for (const dep of node.dependents || []) {
      if (seen.has(dep.path)) continue;
      seen.add(dep.path);
      const parent = lock.packages.get(dep.path);
      if (parent) walk(parent, [...path, parent.name], seen);
    }
  };
  walk(pkg, [], new Set([pkg.path]));
  return [...out.entries()].map(([name, path]) => ({ name, path: [...path].reverse().concat(pkg.name) }));
}

export async function remediation({ advisory, name, version, lock, pkg, registry }) {
  const packument = await registry.packument(name);
  const allVersions = packument ? Object.keys(packument.versions) : [];
  const latest = packument && packument['dist-tags'] ? packument['dist-tags'].latest : null;
  const latestAffected = latest ? Boolean(affectedRangeFor(advisory, name, latest)) : null;

  let target = allVersions.length ? firstUnaffected(advisory, name, allVersions, version) : null;
  let basis = target ? 'smallest published version the advisory does not cover' : null;

  if (!target && latest && latestAffected === false) {
    target = latest;
    basis = 'latest published version, which the advisory does not list as affected';
  }

  if (!target) {
    return {
      target: null,
      latest,
      latest_affected: latestAffected,
      status: latestAffected === true ? 'no-fix-published' : 'unknown',
      note: latestAffected === true
        ? 'the advisory lists the latest published version as affected; there is nothing to upgrade to yet'
        : 'no fixed version could be determined from the advisory or the registry',
      blocking: [], allowing: [], unverifiable: [],
    };
  }

  const bump = bumpType(version, target);
  const blocking = [];
  const allowing = [];
  const unverifiable = [];
  for (const dep of (pkg && pkg.dependents) || []) {
    const rec = { name: dep.name, version: dep.version, range: dep.range };
    if (!isPlainRange(dep.range || '*')) {
      unverifiable.push(rec);
      continue;
    }
    (satisfies(target, dep.range || '*') ? allowing : blocking).push(rec);
  }

  const isDirect = lock.direct.has(name);
  const commands = [];
  if (isDirect) {
    commands.push(`npm install ${name}@${target}`);
  } else if (!blocking.length) {
    commands.push(`npm update ${name}`);
    commands.push(`npm ls ${name}   # confirm the resolved version is ${target} or newer`);
  } else {
    commands.push(`# add to package.json: "overrides": { "${name}": "${target}" }, then npm install`);
    for (const anc of directAncestors(lock, pkg).slice(0, 3)) {
      commands.push(`# or upgrade the package that pulls it in: ${anc.path.join(' > ')}`);
    }
  }

  return {
    target,
    basis,
    bump,
    latest,
    latest_affected: latestAffected,
    is_direct: isDirect,
    allowing,
    blocking,
    unverifiable,
    commands,
    note: blocking.length
      ? `${blocking.length} dependent(s) pin a range that excludes ${target}; a plain install creates a second copy rather than replacing it`
      : 'every dependent range allows the target, so the upgrade lands in place',
  };
}
