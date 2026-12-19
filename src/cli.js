import fs from 'node:fs';
import path from 'node:path';
import { scan } from './scan.js';
import { format, toText } from './report.js';

const HELP = `ZARVADON Reach - reachability-aware advisory triage for npm projects

Usage
  zarva scan [options]                 scan the current project
  zarva explain <advisory-id> [options]  show one advisory and its evidence
  zarva snapshot [options]             write a reproducible advisory snapshot

Options for scan
  --project <dir>        project root (default: .)
  --format <fmt>         text | json | markdown | sarif (default: text)
  --out <file>           write the report to a file instead of stdout
  --entry <file>         treat this file as an entry point (repeatable)
  --min-severity <s>     LOW | MODERATE | HIGH | CRITICAL (default: LOW)
  --fail-on <status>     exit 1 if findings at or above REACHABLE_TRANSITIVE | REACHABLE
  --no-dev               skip dev-only packages
  --offline              use only the local advisory cache
  --snapshot <file>      read advisories from a snapshot instead of the network
  --snapshot-out <file>  also write the advisories used to a snapshot
  --cache <dir>          cache directory (default: <project>/.zarva/cache)
  --verbose              print every set-aside finding with its evidence
  --quiet                suppress progress messages

Exit codes: 0 ok, 1 gate failed, 2 error
`;

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { args._.push(a); continue; }
    const key = a.slice(2);
    const takeValue = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`--${key} needs a value`);
      return v;
    };
    switch (key) {
      case 'project': args.project = takeValue(); break;
      case 'format': args.format = takeValue(); break;
      case 'out': args.out = takeValue(); break;
      case 'entry': (args.entry = args.entry || []).push(takeValue()); break;
      case 'min-severity': args.minSeverity = takeValue().toUpperCase(); break;
      case 'fail-on': args.failOn = takeValue().toUpperCase(); break;
      case 'cache': args.cache = takeValue(); break;
      case 'snapshot': args.snapshot = takeValue(); break;
      case 'snapshot-out': args.snapshotOut = takeValue(); break;
      case 'no-dev': args.includeDev = false; break;
      case 'offline': args.offline = true; break;
      case 'verbose': args.verbose = true; break;
      case 'quiet': args.quiet = true; break;
      case 'help': args.help = true; break;
      case 'version': args.version = true; break;
      default: throw new Error(`unknown option --${key}`);
    }
  }
  return args;
}

export async function main(argv) {
  let args;
  try { args = parseArgs(argv); } catch (e) {
    process.stderr.write(`zarva: ${e.message}\n\n${HELP}`);
    return 2;
  }
  if (args.version) { process.stdout.write('0.1.0\n'); return 0; }
  const cmd = args._[0] || (args.help ? 'help' : 'scan');
  if (cmd === 'help' || args.help) { process.stdout.write(HELP); return 0; }

  const root = path.resolve(args.project || '.');
  const log = args.quiet ? () => {} : (m) => process.stderr.write(`  ${m}\n`);

  if (cmd === 'scan' || cmd === 'snapshot') {
    try {
      const result = await scan({
        root,
        cacheDir: args.cache || path.join(root, '.zarva', 'cache'),
        offline: args.offline,
        snapshot: args.snapshot,
        snapshotOut: args.snapshotOut,
        entry: args.entry || [],
        minSeverity: args.minSeverity || 'LOW',
        failOn: args.failOn,
        includeDev: args.includeDev !== false,
        log,
      });
      if (cmd === 'snapshot') {
        const out = args.out || path.join(root, '.zarva', 'snapshot.json');
        fs.writeFileSync(out, JSON.stringify(result, null, 2));
        process.stdout.write(`wrote ${out}\n`);
        return 0;
      }
      const body = format(result, args.format || 'text', { verbose: args.verbose });
      if (args.out) {
        fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
        fs.writeFileSync(args.out, body);
        process.stdout.write(`wrote ${args.out}\n`);
      } else {
        process.stdout.write(body + '\n');
      }
      return result.gate && result.gate.failed ? 1 : 0;
    } catch (e) {
      process.stderr.write(`zarva: ${e.message}\n`);
      return 2;
    }
  }

  if (cmd === 'explain') {
    const id = args._[1];
    if (!id) { process.stderr.write('zarva: explain needs an advisory id\n'); return 2; }
    try {
      const result = await scan({ root, cacheDir: args.cache || path.join(root, '.zarva', 'cache'), offline: args.offline, snapshot: args.snapshot, quiet: true, log });
      const hits = result.findings.filter((f) => f.advisory_id === id || (f.aliases || []).includes(id));
      if (!hits.length) {
        process.stdout.write(`No finding for ${id} in ${result.project.name}. It may not affect any installed version.\n`);
        return 0;
      }
      for (const f of hits) {
        process.stdout.write(toText({ ...result, findings: [f], gate: null }, { verbose: true }).split('\n').slice(6).join('\n') + '\n');
      }
      return 0;
    } catch (e) {
      process.stderr.write(`zarva: ${e.message}\n`);
      return 2;
    }
  }

  process.stderr.write(`zarva: unknown command ${cmd}\n\n${HELP}`);
  return 2;
}
