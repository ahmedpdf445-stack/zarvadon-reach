# ZARVADON Reach

Every dependency advisory your project reports, sorted by whether your code can actually load it.

`npm audit` answers "is a vulnerable package installed". It does not answer "does my program load it". Those are different questions, and on real repositories the gap between them is most of the report.

```
95 advisories affect an installed version: 98 pairs across 21 packages.
   14  reachable at runtime
   17  in the runtime install closure
   24  test-only
   37  imported outside the entry graph
    6  dev-only, never imported

31 can run when the app runs (13 packages). 67 cannot be loaded from any entry point.
```

## The problem, measured

The claim "most audit findings are noise" is testable, so it is tested here rather than asserted. `node scripts/bench.js` runs `npm audit` and this tool on the same lockfiles. Results from 19 December 2026:

| repository | packages | npm audit rows | of which direct | propagated rows | zarva advisories | reachable findings | reachable packages | audit s | zarva s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `fixtures/vulnapp` | 111 | 22 | 19 | 3 | 95 | 31 | 13 | 3.3 | 0.2 |
| `gothinkster/node-express-realworld-example-app` | 773 | 79 | 35 | 44 | 97 | 20 | 10 | 10.9 | 0.4 |
| `nodejs/undici` | 639 | 27 | 3 | 24 | 7 | 0 | 0 | 8.2 | 0.8 |
| `socketio/socket.io` | 1469 | 51 | 18 | 33 | 67 | 19 | 10 | 6.6 | 0.4 |
| `axios/axios` | 699 | 2 | 2 | 0 | 2 | 0 | 0 | 3.6 | 0.1 |

Seconds are wall clock on one machine with a warm advisory cache. A cold cache adds the OSV round trips: 10 s for the 773-package app, 9 s for the fixture.

Three separate effects show up in that table, and only the first one is usually discussed:

1. **Propagation.** npm audit marks a package vulnerable when something it depends on is vulnerable. On `undici`, 24 of its 27 rows are that: `@jest/core` is flagged because `jest-config` is, and so on. Three packages actually carry an advisory.
2. **Collapsing.** In the other direction, npm audit reports one row per package, so a package with 24 advisories looks like one line. `axios@0.21.1` has 24 advisories on OSV and one row in `npm audit`.
3. **Unreachable code.** On the real-world app, 20 of 97 advisory findings are in packages the server loads at startup. The rest are in test runners, linters, and build scripts.

None of that is a defect in `npm audit`. It reports what is installed, which is the right answer to the question it asks. It is the wrong question for a team deciding what to do before Friday.

## What it does

1. **Reads the install tree** from `package-lock.json` (v1, v2, v3) with parent edges, so a dev-only subtree is distinguishable from a runtime one.
2. **Builds the project's own import graph.** A tokenizer over every `.js/.mjs/.cjs/.jsx/.ts/.tsx` file, entry points from the manifest (`main`, `module`, `bin`, `exports`), relative specifiers resolved with Node's rules, bare specifiers mapped to package names. Type-only imports are kept out of the runtime graph.
3. **Asks OSV per installed version.** `POST /v1/querybatch` answers "is this exact version affected", which is not the same as "does this range exist". Advisories are cached on disk; a snapshot makes a run reproducible offline.
4. **Classifies each advisory** against the import graph, with the file and line that loads the package, or the reason it cannot be loaded.
5. **Computes the fix**: the smallest published version the advisory does not cover, the bump type, and whether existing dependents' ranges allow it or will need an `overrides` entry.

## Quick start

```bash
git clone https://github.com/ahmedpdf445-stack/zarvadon-reach
cd zarvadon-reach
node bin/zarva.js scan --project /path/to/your/app
```

No install step and no runtime dependencies: Node 18 or newer is the whole requirement.

Useful flags:

```bash
zarva scan --format markdown --out report.md     # also json, sarif, text
zarva scan --fail-on REACHABLE                   # CI gate, exit 1 on a reachable finding
zarva scan --min-severity HIGH                   # ignore the long tail
zarva scan --offline --snapshot snap.json        # reproducible, no network
zarva explain GHSA-phwq-j96m-2c2q                # one advisory with its evidence
```

## Reproduce every number in this README

```bash
node --test test/*.test.js                                   # 34 tests
node bin/zarva.js scan --project fixtures/vulnapp \
  --snapshot evidence/vulnapp-snapshot.json --offline        # the fixture report, offline
node scripts/bench.js fixtures/vulnapp ~/repos/undici        # the before/after table
```

`fixtures/vulnapp` is a small Express service with deliberately pinned old dependencies. Its advisory snapshot is committed, so the report in `evidence/vulnapp-before.txt` reproduces byte-for-byte without the network.

## What each status means

| Status | Meaning | Evidence attached |
| --- | --- | --- |
| `REACHABLE` | Imported by a file the app loads from an entry point | import chain, file, line, import kind |
| `REACHABLE_TRANSITIVE` | Not imported by your code, but inside the install closure of a package that is | the chain from your import down to it |
| `UNKNOWN` | Could not be determined (no source files found) | why |
| `TEST_ONLY` | Imported only by test files | the test file and line |
| `SCRIPT_ONLY` | Imported, but only by files no entry point reaches | the file and line |
| `DEV_ONLY` | A dev-only install that nothing imports | — |
| `NOT_IMPORTED` | Installed, never imported by any analysed file | — |

No status means "safe". `NOT_IMPORTED` means this static analysis did not find a load path, and it says so, including the count of computed `require()` calls that could hide one.

## Demo

A 30-second recording of a real run, from the failing gate to the passing one: `docs/demo.mp4`.

The written evidence is in `evidence/`: the before and after reports, the `npm audit` output for the fixture, the bench table, and the advisory snapshot that makes the fixture report reproducible offline.

## What this does not claim

- **Not proof of exploitability.** Reachable is not exploitable: the vulnerable function may never be called with attacker-controlled input. The tool narrows the question; it does not answer it.
- **Static analysis only.** No runtime instrumentation. A package loaded through a computed specifier, a plugin system, or a config file is invisible here, which is why computed requires are counted and surfaced.
- **Your code's import edges, not the dependency's internals.** `REACHABLE_TRANSITIVE` means the package is in the runtime closure, not that its vulnerable code runs.
- **Monorepos are analysed as one tree.** Every workspace's entry points count as entry points.
- **TypeScript path aliases are not resolved.** They show up in the unresolved-import count rather than being guessed at.
- **The advisory data is a snapshot in time.** OSV changes daily. Pin a snapshot when you need a fixed answer.

## Repository layout

```
bin/zarva.js        CLI entry
src/lockfile.js     lockfile parsing and parent edges
src/graph.js        entry detection, module graph, resolution
src/imports.js      tokenizer and specifier extraction
src/osv.js          OSV client, cache, snapshot, affected ranges
src/severity.js     CVSS v3.1 base score from the vector
src/classify.js     statuses, evidence, symbol matching
src/fix.js          smallest safe version, blockers, commands
src/report.js       text, markdown, json, sarif
src/scan.js         orchestration
scripts/bench.js    the before/after measurement
docs/               technical design and case study
evidence/           the outputs quoted above
```

## License

MIT. See `LICENSE`.
