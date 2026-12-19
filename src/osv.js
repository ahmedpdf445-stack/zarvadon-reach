// OSV.dev client with an on-disk cache.
//
// OSV is the authoritative source here because it answers the exact question
// we need: "is this specific installed version affected?" A range in an
// advisory is not the same thing as an installed version being affected, and
// npm audit's tree model cannot answer it per-version the way OSV does.

import fs from 'node:fs';
import path from 'node:path';
import { satisfies, parse } from './semver.js';

const API = 'https://api.osv.dev/v1';
const BATCH = 250;

function mkdirp(p) { fs.mkdirSync(p, { recursive: true }); }

function cachePaths(cacheDir) {
  return {
    versions: path.join(cacheDir, 'versions'),
    advisories: path.join(cacheDir, 'advisories'),
  };
}

function readJsonSafe(p) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; }
}

function writeJson(p, v) {
  mkdirp(path.dirname(p));
  fs.writeFileSync(p, JSON.stringify(v, null, 0));
}

async function postJson(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`OSV ${url} -> HTTP ${res.status}`);
  return res.json();
}

async function getJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`OSV ${url} -> HTTP ${res.status}`);
  return res.json();
}

// packages: [{name, version}]. Returns Map("name@version" -> [advisoryId]).
export async function queryVersions(packages, { cacheDir, offline = false, log = () => {} } = {}) {
  const out = new Map();
  const c = cachePaths(cacheDir);
  const missing = [];
  const seen = new Set();
  for (const p of packages) {
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const cached = readJsonSafe(path.join(c.versions, `${encodeURIComponent(key)}.json`));
    if (cached && Array.isArray(cached.ids)) out.set(key, cached.ids);
    else missing.push(p);
  }
  if (missing.length && offline) {
    throw new Error(`offline mode: ${missing.length} package versions are not in the cache`);
  }
  for (let i = 0; i < missing.length; i += BATCH) {
    const slice = missing.slice(i, i + BATCH);
    log(`querying OSV for ${slice.length} package versions`);
    const body = { queries: slice.map((p) => ({ package: { ecosystem: 'npm', name: p.name }, version: p.version })) };
    const res = await postJson(`${API}/querybatch`, body);
    (res.results || []).forEach((r, idx) => {
      const p = slice[idx];
      const ids = (r.vulns || []).map((v) => v.id);
      const key = `${p.name}@${p.version}`;
      out.set(key, ids);
      writeJson(path.join(c.versions, `${encodeURIComponent(key)}.json`), {
        name: p.name, version: p.version, ids, fetched_at: new Date().toISOString(),
      });
    });
  }
  return out;
}

export async function loadAdvisories(ids, { cacheDir, offline = false, log = () => {} } = {}) {
  const c = cachePaths(cacheDir);
  const out = new Map();
  const missing = [];
  for (const id of new Set(ids)) {
    const cached = readJsonSafe(path.join(c.advisories, `${encodeURIComponent(id)}.json`));
    if (cached) out.set(id, cached);
    else missing.push(id);
  }
  if (missing.length && offline) {
    throw new Error(`offline mode: ${missing.length} advisories are not in the cache`);
  }
  for (const id of missing) {
    log(`fetching advisory ${id}`);
    const rec = await getJson(`${API}/vulns/${encodeURIComponent(id)}`);
    writeJson(path.join(c.advisories, `${encodeURIComponent(id)}.json`), rec);
    out.set(id, rec);
  }
  return out;
}

export function writeSnapshot(file, versionIndex, advisories) {
  const payload = {
    kind: 'zarvadon-reach-snapshot',
    schema: 1,
    created_at: new Date().toISOString(),
    versions: Object.fromEntries(versionIndex),
    advisories: Object.fromEntries(advisories),
  };
  mkdirp(path.dirname(file));
  fs.writeFileSync(file, JSON.stringify(payload, null, 1));
}

export function readSnapshot(file) {
  const raw = readJsonSafe(file);
  if (!raw || raw.kind !== 'zarvadon-reach-snapshot') throw new Error(`not a zarvadon snapshot: ${file}`);
  return {
    versions: new Map(Object.entries(raw.versions)),
    advisories: new Map(Object.entries(raw.advisories)),
    created_at: raw.created_at,
  };
}

// Which affected range covers this version, and what fixes it.
export function affectedRangeFor(advisory, name, version) {
  const affected = (advisory.affected || []).filter(
    (a) => a.package && a.package.ecosystem === 'npm' && a.package.name === name,
  );
  for (const a of affected) {
    for (const range of a.ranges || []) {
      if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
      const events = range.events || [];
      let introduced = null;
      for (const ev of events) {
        if (ev.introduced !== undefined) introduced = ev.introduced;
        if (ev.fixed && introduced !== null) {
          const covers = satisfies(version, `>=${introduced} <${ev.fixed}`);
          if (covers) return { introduced, fixed: ev.fixed, range: `${introduced} - <${ev.fixed}`, affectedRecord: a };
          introduced = null;
        }
        if (ev.last_affected && introduced !== null) {
          const covers = satisfies(version, `>=${introduced} <=${ev.last_affected}`);
          if (covers) return { introduced, lastAffected: ev.last_affected, range: `${introduced} - <=${ev.last_affected}`, affectedRecord: a };
          introduced = null;
        }
      }
      if (introduced !== null) {
        const covers = introduced === '0' || satisfies(version, `>=${introduced}`);
        if (covers) return { introduced, fixed: null, range: introduced === '0' ? 'all versions' : `>=${introduced}`, affectedRecord: a };
      }
    }
  }
  return null;
}

export function fixedVersionsFor(advisory, name) {
  const fixed = new Set();
  for (const a of advisory.affected || []) {
    if (!a.package || a.package.ecosystem !== 'npm' || a.package.name !== name) continue;
    for (const r of a.ranges || []) {
      for (const ev of r.events || []) if (ev.fixed) fixed.add(ev.fixed);
    }
  }
  return [...fixed].filter((v) => parse(v)).sort((x, y) => {
    const a = parse(x), b = parse(y);
    return (a.major - b.major) || (a.minor - b.minor) || (a.patch - b.patch);
  });
}
