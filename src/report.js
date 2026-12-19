// Output formats. The text and markdown reports lead with what can run, and
// put the filtered-out advisories underneath with the reason each was set
// aside, so a reviewer can audit the filter rather than trust it.

import { STATUS, STATUS_RANK } from './classify.js';

const ORDER = [STATUS.REACHABLE, STATUS.REACHABLE_TRANSITIVE, STATUS.UNKNOWN, STATUS.TEST_ONLY, STATUS.SCRIPT_ONLY, STATUS.DEV_ONLY, STATUS.NOT_IMPORTED];

const LABEL = {
  REACHABLE: 'reachable at runtime',
  REACHABLE_TRANSITIVE: 'in the runtime install closure',
  UNKNOWN: 'undetermined',
  TEST_ONLY: 'test-only',
  SCRIPT_ONLY: 'imported outside the entry graph',
  DEV_ONLY: 'dev-only, never imported',
  NOT_IMPORTED: 'never imported',
};

function sevTag(f) {
  const score = f.severity.score !== null && f.severity.score !== undefined ? ` ${f.severity.score}` : '';
  return `[${f.severity.label}${score}]`;
}

function fixLine(f) {
  const fx = f.fix || {};
  if (!fx.target) return `fix: none published  (${fx.note || 'no fixed version'})`;
  const bits = [`fix: ${fx.target} (${fx.bump})`];
  if (fx.blocking && fx.blocking.length) bits.push(`${fx.blocking.length} dependent(s) block it`);
  else bits.push('dependent ranges allow it');
  return bits.join('  ·  ');
}

export function toText(result, { verbose = false } = {}) {
  const lines = [];
  const p = result.project;
  const s = result.summary;
  lines.push(`ZARVADON Reach  ·  ${p.name}  ·  ${p.root}`);
  lines.push(`${p.packages} installed packages, ${p.packages_queried} queried, ${p.source_files} source files, entry: ${p.entries.join(', ') || 'none detected'}`);
  lines.push('');
  lines.push(`${s.advisories} advisories affect an installed version: ${s.findings} package-advisory pairs across ${result.triage.packages_affected} packages.`);
  const order = ORDER.filter((st) => s.by_status[st]);
  for (const st of order) lines.push(`  ${String(s.by_status[st]).padStart(3)}  ${LABEL[st]}`);
  lines.push('');
  lines.push(`${s.actionable} can run when the app runs (${result.triage.packages_reachable} packages). ${s.findings - s.actionable} cannot be loaded from any entry point.`);
  lines.push('');

  const reachPkgs = (result.packages || []).filter((p) => p.status_rank >= STATUS_RANK[STATUS.REACHABLE_TRANSITIVE]);
  if (reachPkgs.length) {
    lines.push(`UPGRADES THAT CLOSE WHAT CAN RUN  (${reachPkgs.length} package${reachPkgs.length === 1 ? '' : 's'})`);
    const w = Math.max(...reachPkgs.map((p) => p.name.length));
    for (const p of reachPkgs) {
      const target = p.target ? `${p.version} -> ${p.target}` : `${p.version} (no fix published)`;
      lines.push(`  ${p.name.padEnd(w)}  ${target.padEnd(22)} closes ${String(p.advisories_closed).padStart(2)}/${p.advisories_total}  ${p.commands[0] || ''}`);
    }
    lines.push('');
  }

  const actionable = result.findings.filter((f) => f.status_rank >= STATUS_RANK[STATUS.REACHABLE_TRANSITIVE]);
  if (actionable.length) {
    lines.push('CAN RUN IN PRODUCTION');
    for (const f of actionable) {
      lines.push('');
      lines.push(`${sevTag(f)} ${f.advisory_id}  ${f.package.name}@${f.package.version}${f.package.direct ? '  (direct)' : ''}`);
      lines.push(`  ${f.summary.split('\n')[0].slice(0, 160)}`);
      lines.push(`  ${f.status}: ${f.reason}`);
      for (const e of f.evidence.slice(0, 3)) {
        if (e.chain && e.chain.length) lines.push(`  ${e.chain.join(' -> ')}${e.line ? `:${e.line}` : ''}`);
        else if (e.file) lines.push(`  ${e.file}:${e.line || '?'}  (${e.kind || 'import'})`);
        else if (e.note) lines.push(`  ${e.chain.join(' > ')}  (${e.note})`);
      }
      if (f.symbol_evidence && f.symbol_evidence.candidates.length) {
        const se = f.symbol_evidence;
        lines.push(`  symbols named by the advisory: ${se.candidates.join(', ')} -> ${se.verdict}`);
      }
      lines.push(`  ${fixLine(f)}`);
      for (const c of (f.fix.commands || []).slice(0, 2)) lines.push(`  $ ${c}`);
      lines.push(`  ${f.url}`);
    }
  } else {
    lines.push('CAN RUN IN PRODUCTION');
    lines.push('  none.');
  }

  const rest = result.findings.filter((f) => f.status_rank < STATUS_RANK[STATUS.REACHABLE_TRANSITIVE]);
  if (rest.length) {
    lines.push('');
    lines.push('SET ASIDE, WITH THE REASON');
    const grouped = new Map();
    for (const f of rest) {
      if (!grouped.has(f.status)) grouped.set(f.status, []);
      grouped.get(f.status).push(f);
    }
    for (const st of ORDER) {
      const list = grouped.get(st);
      if (!list) continue;
      lines.push(`  ${LABEL[st]} (${list.length})`);
      for (const f of list.slice(0, verbose ? 999 : 12)) {
        lines.push(`    ${sevTag(f)} ${f.package.name}@${f.package.version}  ${f.advisory_id}  ${f.reason}`);
        if (verbose) for (const e of f.evidence.slice(0, 2)) lines.push(`      ${e.file || (e.chain || []).join(' > ')}:${e.line || ''}`);
      }
      if (!verbose && list.length > 12) lines.push(`    ... ${list.length - 12} more`);
    }
  }
  if (result.gate) {
    lines.push('');
    lines.push(result.gate.failed
      ? `GATE FAILED: ${result.gate.count} finding(s) at or above ${result.gate.threshold}`
      : `GATE PASSED: nothing at or above ${result.gate.threshold}`);
  }
  lines.push('');
  lines.push(`scan took ${result.duration_ms} ms`);
  return lines.join('\n');
}

export function toMarkdown(result) {
  const s = result.summary;
  const p = result.project;
  const out = [];
  out.push(`# Reachability report: ${p.name}`);
  out.push('');
  out.push(`- Lockfile: \`${p.lockfile_version}\`, ${p.packages} installed packages`);
  out.push(`- Source files analysed: ${p.source_files}; entry points: ${p.entries.map((e) => `\`${e}\``).join(', ') || 'none detected'}`);
  out.push(`- Generated: ${result.generated_at}`);
  out.push('');
  out.push('| Status | Findings |');
  out.push('| --- | --- |');
  for (const st of ORDER) if (s.by_status[st]) out.push(`| ${LABEL[st]} | ${s.by_status[st]} |`);
  out.push(`| **total** | **${s.findings}** |`);
  out.push('');
  out.push('## Upgrades that close what can run');
  out.push('');
  out.push('| Package | Installed | Target | Closes | Command |');
  out.push('| --- | --- | --- | --- | --- |');
  for (const p of (result.packages || []).filter((x) => x.status_rank >= STATUS_RANK[STATUS.REACHABLE_TRANSITIVE])) {
    out.push(`| \`${p.name}\` | ${p.version} | ${p.target || 'no fix published'} | ${p.advisories_closed}/${p.advisories_total} | \`${(p.commands[0] || '').replace(/\|/g, '\\|')}\` |`);
  }
  out.push('');
  out.push('## Can run in production');
  out.push('');
  const actionable = result.findings.filter((f) => f.status_rank >= STATUS_RANK[STATUS.REACHABLE_TRANSITIVE]);
  if (!actionable.length) out.push('None.');
  for (const f of actionable) {
    out.push(`### ${f.severity.label} · \`${f.package.name}@${f.package.version}\` · ${f.advisory_id}`);
    out.push('');
    out.push(f.summary.split('\n')[0]);
    out.push('');
    out.push(`- Status: **${f.status}**, ${f.reason}`);
    for (const e of f.evidence.slice(0, 3)) {
      if (e.chain && e.chain.length) out.push(`- Path: \`${e.chain.join(' -> ')}\`${e.line ? ` line ${e.line}` : ''}`);
      else if (e.file) out.push(`- Import: \`${e.file}:${e.line}\``);
    }
    if (f.symbol_evidence && f.symbol_evidence.candidates.length) {
      out.push(`- Symbols named by the advisory: ${f.symbol_evidence.candidates.map((c) => `\`${c}\``).join(', ')}; ${f.symbol_evidence.verdict}`);
    }
    out.push(`- Affected range: \`${f.affected_range}\``);
    out.push(`- ${fixLine(f)}`);
    if (f.fix.commands && f.fix.commands.length) {
      out.push('');
      out.push('```');
      for (const c of f.fix.commands) out.push(c);
      out.push('```');
    }
    out.push('');
    out.push(`Advisory: ${f.url}`);
    out.push('');
  }
  out.push('## Set aside');
  out.push('');
  out.push('| Severity | Package | Advisory | Status | Reason |');
  out.push('| --- | --- | --- | --- | --- |');
  for (const f of result.findings.filter((x) => x.status_rank < STATUS_RANK[STATUS.REACHABLE_TRANSITIVE])) {
    out.push(`| ${f.severity.label} | \`${f.package.name}@${f.package.version}\` | ${f.advisory_id} | ${f.status} | ${f.reason} |`);
  }
  return out.join('\n');
}

export function toJson(result) {
  return JSON.stringify(result, null, 2);
}

export function toSarif(result) {
  const rules = new Map();
  const results = [];
  for (const f of result.findings) {
    if (!rules.has(f.advisory_id)) {
      rules.set(f.advisory_id, {
        id: f.advisory_id,
        name: f.advisory_id,
        shortDescription: { text: (f.summary || f.advisory_id).split('\n')[0].slice(0, 200) },
        fullDescription: { text: f.summary || '' },
        helpUri: f.url,
        properties: {
          severity: f.severity.label,
          cvss: f.severity.score,
          aliases: f.aliases,
        },
      });
    }
    const level = f.severity.label === 'CRITICAL' || f.severity.label === 'HIGH' ? 'error'
      : f.severity.label === 'MODERATE' ? 'warning' : 'note';
    const loc = f.evidence.find((e) => e.file);
    const res = {
      ruleId: f.advisory_id,
      level,
      message: {
        text: `${f.package.name}@${f.package.version} is affected by ${f.advisory_id} (${f.status}: ${f.reason})`,
      },
      properties: {
        reachability: f.status,
        package: f.package.name,
        installed: f.package.version,
        fix: f.fix ? f.fix.target : null,
      },
    };
    if (loc) {
      res.locations = [{
        physicalLocation: {
          artifactLocation: { uri: loc.file },
          region: { startLine: loc.line || 1 },
        },
      }];
    }
    results.push(res);
  }
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'ZARVADON Reach',
          informationUri: 'https://github.com/ahmedpdf445-stack/zarvadon-reach',
          version: '0.1.0',
          rules: [...rules.values()],
        },
      },
      results,
    }],
  }, null, 2);
}

export function format(result, fmt, opts) {
  switch (fmt) {
    case 'json': return toJson(result);
    case 'markdown': case 'md': return toMarkdown(result);
    case 'sarif': return toSarif(result);
    default: return toText(result, opts);
  }
}
