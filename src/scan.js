// Orchestrates one scan: lockfile -> install graph -> source graph -> OSV ->
// classification -> remediation -> findings.

import path from 'node:path';
import fs from 'node:fs';
import { loadProject } from './lockfile.js';
import { buildGraph } from './graph.js';
import { queryVersions, loadAdvisories, affectedRangeFor, readSnapshot, writeSnapshot } from './osv.js';
import { severityOf } from './severity.js';
import { compare } from './semver.js';
import { classify, symbolsIn, symbolEvidence, STATUS, STATUS_RANK } from './classify.js';
import { remediation } from './fix.js';
import { createRegistry } from './registry.js';

export async function scan({
  root = process.cwd(),
  cacheDir = path.join(root, '.zarva', 'cache'),
  offline = false,
  snapshot = null,
  snapshotOut = null,
  entry = [],
  minSeverity = 'LOW',
  failOn = null,
  includeDev = true,
  log = () => {},
  now = () => new Date(),
} = {}) {
  const started = Date.now();
  const project = loadProject(root);
  if (project.error) throw new Error(project.error);

  const graph = buildGraph(root, project.manifest, { entryOverride: entry });
  if (!graph.entries.length) {
    log('warning: no entry point detected; every import is treated as unreachable');
  }

  const packages = [...project.packages.values()].filter((p) => includeDev || !p.dev);
  const unique = [];
  const seen = new Set();
  for (const p of packages) {
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push({ name: p.name, version: p.version });
  }

  let versionIndex, advisories;
  if (snapshot) {
    const snap = readSnapshot(snapshot);
    versionIndex = new Map();
    advisories = new Map();
    for (const [key, ids] of snap.versions) versionIndex.set(key, ids);
    for (const [id, rec] of snap.advisories) advisories.set(id, rec);
    log(`using snapshot ${snapshot} captured ${snap.created_at}`);
  } else {
    versionIndex = await queryVersions(unique, { cacheDir, offline, log });
    const ids = [...versionIndex.values()].flat();
    advisories = await loadAdvisories(ids, { cacheDir, offline, log });
  }

  const registry = createRegistry({ cacheDir, offline });
  const readFile = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

  const findings = [];
  const minRank = { LOW: 1, MODERATE: 2, HIGH: 3, CRITICAL: 4 }[minSeverity] ?? 1;
  const packageRecords = new Map();
  for (const p of project.packages.values()) {
    if (!packageRecords.has(p.name)) packageRecords.set(p.name, p);
    if (p.path === `node_modules/${p.name}`) packageRecords.set(p.name, p);
  }

  for (const pkg of project.packages.values()) {
    const ids = versionIndex.get(`${pkg.name}@${pkg.version}`) || [];
    if (!ids.length) continue;
    const cls = classify(project, graph, pkg.name, { readFile });
    const symbols = [];
    for (const id of ids) {
      const advisory = advisories.get(id);
      if (!advisory) continue;
      const sev = severityOf(advisory);
      if (sev.rank < minRank) continue;
      const range = affectedRangeFor(advisory, pkg.name, pkg.version);
      if (!range) continue;

      const syms = symbolsIn(advisory, pkg.name);
      const symEv = cls.status === STATUS.REACHABLE ? symbolEvidence(syms, cls.evidence.map((e) => e.file), readFile) : null;
      const fix = await remediation({ advisory, name: pkg.name, version: pkg.version, lock: project, pkg, registry });
      const url = `https://osv.dev/vulnerability/${id}`;
      findings.push({
        advisory_id: id,
        aliases: advisory.aliases || [],
        summary: advisory.summary || advisory.details || '',
        severity: { label: sev.label, score: sev.score, vector: sev.vector },
        url,
        references: (advisory.references || []).slice(0, 4).map((r) => r.url),
        published: advisory.published || null,
        package: {
          name: pkg.name,
          version: pkg.version,
          path: pkg.path,
          direct: project.direct.has(pkg.name),
          dev: pkg.dev,
        },
        affected_range: range.range,
        status: cls.status,
        status_rank: STATUS_RANK[cls.status],
        reason: cls.reason,
        confidence: cls.confidence,
        caveats: cls.caveats || [],
        evidence: cls.evidence,
        symbol_evidence: symEv ? { candidates: syms, ...symEv } : null,
        fix,
        priority: sev.rank * 100 + (STATUS_RANK[cls.status] || 0) * 10 + (project.direct.has(pkg.name) ? 5 : 0),
      });
    }
  }

  findings.sort((a, b) => b.priority - a.priority || a.package.name.localeCompare(b.package.name));

  // Collapse per-advisory findings into per-package upgrades. This is the unit
  // a person actually acts on: one command per package, and how many
  // advisories that one command closes.
  const byPackage = new Map();
  for (const f of findings) {
    const key = `${f.package.name}@${f.package.version}`;
    if (!byPackage.has(key)) {
      byPackage.set(key, {
        name: f.package.name,
        version: f.package.version,
        status: f.status,
        status_rank: f.status_rank,
        reason: f.reason,
        direct: f.package.direct,
        advisories: [],
        severity_rank: 0,
        severity_max: 'UNKNOWN',
        target: null,
        commands: [],
      });
    }
    const p = byPackage.get(key);
    p.advisories.push(f.advisory_id);
    if (f.severity.rank > p.severity_rank) { p.severity_rank = f.severity.rank; p.severity_max = f.severity.label; }
    if (f.status_rank > p.status_rank) { p.status = f.status; p.status_rank = f.status_rank; p.reason = f.reason; }
    if (f.fix && f.fix.target && (!p.target || compare(f.fix.target, p.target) > 0)) {
      p.target = f.fix.target;
      p.commands = f.fix.commands || [];
      p.blocking = f.fix.blocking || [];
      p.bump = f.fix.bump;
    }
  }
  const packageSummaries = [...byPackage.values()]
    .map((p) => {
      const closed = findings.filter((f) => f.package.name === p.name && f.package.version === p.version && f.fix && f.fix.target && p.target && compare(p.target, f.fix.target) >= 0).length;
      return { ...p, advisories_closed: closed, advisories_total: p.advisories.length };
    })
    .sort((a, b) => b.status_rank - a.status_rank || b.severity_rank - a.severity_rank || b.advisories_total - a.advisories_total);

  const byStatus = {};
  for (const s of Object.values(STATUS)) byStatus[s] = 0;
  const bySeverity = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0, UNKNOWN: 0 };
  for (const f of findings) {
    byStatus[f.status] = (byStatus[f.status] || 0) + 1;
    bySeverity[f.severity.label] = (bySeverity[f.severity.label] || 0) + 1;
  }

  const actionable = findings.filter((f) => f.status === STATUS.REACHABLE || f.status === STATUS.REACHABLE_TRANSITIVE);
  const gate = failOn
    ? {
      threshold: failOn,
      failed: actionable.some((f) => (STATUS_RANK[f.status] || 0) >= (STATUS_RANK[failOn] || 0)),
      count: actionable.filter((f) => (STATUS_RANK[f.status] || 0) >= (STATUS_RANK[failOn] || 0)).length,
    }
    : null;

  if (snapshotOut) writeSnapshot(snapshotOut, versionIndex, advisories);

  return {
    schema: 1,
    tool: 'zarvadon-reach',
    generated_at: now().toISOString(),
    project: {
      root: path.resolve(root),
      name: project.rootName,
      lockfile_version: project.lockfileVersion,
      packages: project.packages.size,
      packages_queried: unique.length,
      source_files: graph.files.length,
      entries: graph.entries,
      entries_source: graph.entrySource,
      unresolved_imports: graph.unresolved,
      computed_requires: graph.dynamicUnknown.length,
    },
    summary: {
      advisories: new Set(findings.map((f) => f.advisory_id)).size,
      findings: findings.length,
      actionable: actionable.length,
      by_status: byStatus,
      by_severity: bySeverity,
    },
    gate,
    duration_ms: Date.now() - started,
    triage: {
      findings: findings.length,
      packages_affected: byPackage.size,
      packages_reachable: packageSummaries.filter((p) => p.status_rank >= 4).length,
      upgrades_for_reachable: packageSummaries.filter((p) => p.status_rank >= 4 && p.target).length,
    },
    packages: packageSummaries,
    findings,
  };
}
