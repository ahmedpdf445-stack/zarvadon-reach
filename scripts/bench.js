#!/usr/bin/env node
// Before/after bench: plain `npm audit` against zarva on the same lockfiles.
//
// Every number in evidence/bench.md comes from this script. Run it with:
//   node scripts/bench.js fixtures/vulnapp ~/repos/undici ...
// It writes evidence/bench.json and prints the table.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { scan } from '../src/scan.js';

const run = promisify(execFile);

async function npmAudit(dir) {
  const started = Date.now();
  try {
    const { stdout } = await run('npm', ['audit', '--json'], { cwd: dir, timeout: 240000, maxBuffer: 64 * 1024 * 1024 });
    return { ...parse(stdout), ms: Date.now() - started, ok: true };
  } catch (err) {
    // npm audit exits non-zero when it finds anything; the JSON is still on stdout
    if (err.stdout) return { ...parse(err.stdout), ms: Date.now() - started, ok: true };
    return { ok: false, error: String(err.message || err).slice(0, 200), ms: Date.now() - started };
  }
}

function parse(stdout) {
  try {
    const j = JSON.parse(stdout);
    const v = j.vulnerabilities || {};
    const counts = { critical: 0, high: 0, moderate: 0, low: 0, info: 0 };
    let directlyAffected = 0;
    let propagated = 0;
    const advisories = new Set();
    for (const rec of Object.values(v)) {
      counts[rec.severity] = (counts[rec.severity] || 0) + 1;
      // npm audit marks a package vulnerable if anything it depends on is
      // vulnerable. An entry whose `via` holds only package names is pure
      // propagation: no advisory of its own.
      const hasOwnAdvisory = (rec.via || []).some((x) => typeof x === 'object');
      if (hasOwnAdvisory) {
        directlyAffected++;
        for (const x of rec.via || []) if (typeof x === 'object' && x.source) advisories.add(x.source);
      } else {
        propagated++;
      }
    }
    return {
      packages: Object.keys(v).length,
      counts,
      total: Object.values(v).length,
      directly_affected: directlyAffected,
      propagated,
      audit_advisory_sources: advisories.size,
    };
  } catch {
    return { packages: 0, counts: {}, total: 0, parse_error: true };
  }
}

async function gitCommit(dir) {
  try {
    const { stdout } = await run('git', ['rev-parse', '--short', 'HEAD'], { cwd: dir });
    return stdout.trim();
  } catch { return null; }
}

const targets = process.argv.slice(2).map((p) => path.resolve(p.replace(/^~/, os.homedir())));
if (!targets.length) {
  console.error('usage: node scripts/bench.js <repo-dir>...');
  process.exit(2);
}

const cacheDir = path.join(path.dirname(new URL(import.meta.url).pathname), '..', '.zarva', 'cache');
const audits = await Promise.all(targets.map((t) => npmAudit(t)));
const rows = [];
for (const [i, dir] of targets.entries()) {
  const result = await scan({ root: dir, cacheDir, log: () => {} });
  const audit = audits[i];
  const reachPkgs = result.packages.filter((p) => p.status_rank >= 4);
  rows.push({
    repo: path.basename(dir),
    commit: await gitCommit(dir),
    installed_packages: result.project.packages,
    npm_audit: {
      packages_flagged: audit.packages || 0,
      directly_affected: audit.directly_affected || 0,
      propagated_rows: audit.propagated || 0,
      by_severity: audit.counts || {},
      seconds: +(audit.ms / 1000).toFixed(1),
    },
    zarva: {
      advisories: result.summary.advisories,
      findings: result.summary.findings,
      packages_affected: result.triage.packages_affected,
      packages_reachable: result.triage.packages_reachable,
      reachable_findings: result.summary.actionable,
      by_status: result.summary.by_status,
      seconds: +(result.duration_ms / 1000).toFixed(1),
      upgrades: reachPkgs.map((p) => ({ package: p.name, from: p.version, to: p.target, closes: p.advisories_closed, of: p.advisories_total })),
    },
  });
}

const out = {
  generated_at: new Date().toISOString(),
  node: process.version,
  platform: `${os.platform()} ${os.release()}`,
  rows,
};
fs.mkdirSync('evidence', { recursive: true });
fs.writeFileSync('evidence/bench.json', JSON.stringify(out, null, 2));

const md = [];
md.push('| repository | packages | npm audit rows | of which direct | propagated rows | zarva advisories | reachable findings | reachable packages | audit s | zarva s |');
md.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
for (const r of rows) {
  md.push(`| ${r.repo} | ${r.installed_packages} | ${r.npm_audit.packages_flagged} | ${r.npm_audit.directly_affected} | ${r.npm_audit.propagated_rows} | ${r.zarva.advisories} | ${r.zarva.reachable_findings} | ${r.zarva.packages_reachable} | ${r.npm_audit.seconds} | ${r.zarva.seconds} |`);
}
fs.writeFileSync('evidence/bench.md', md.join('\n') + '\n');
console.log(md.join('\n'));
