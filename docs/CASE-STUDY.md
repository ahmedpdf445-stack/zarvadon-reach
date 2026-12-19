# Case study: 98 advisories, 13 decisions, 2 rounds

This walks three findings from a real run, end to end: what `npm audit` says, what this tool says, what was done, and what changed. Every command and number below is from the run recorded in `evidence/`.

The subject is `fixtures/vulnapp`, a small Express service with dependencies pinned to versions that were current in 2020–2021. It is a fixture, not a product, and it is deliberately vulnerable: the point is to have a case where the answer is not "nothing to do".

## The setup

```
fixtures/vulnapp
  package.json        12 dependencies, 2 dev dependencies
  package-lock.json   111 installed packages
  src/server.js       entry point
  src/util/template.js, src/util/version.js, src/routes/auth.js
  scripts/build.js, scripts/fetch-report.js
  test/api.test.js
```

`npm audit` on that lockfile: **22 rows**, 5 critical, 11 high.

```
$ npm audit --json | jq '.metadata.vulnerabilities'
{ "info": 0, "low": 5, "moderate": 1, "high": 11, "critical": 5, "total": 22 }
```

22 rows is a number, not a plan. Three rows are examined below.

## Case 1: `ejs` - one row, two advisories, one command

**What npm audit says.** One row. It does list both advisories inside `via`, and a fix at 3.1.10. What it does not say is whether this service renders templates (it does, on every invoice request) or which file does it.

**What the tool says.**

```
[CRITICAL 9.8] GHSA-phwq-j96m-2c2q  ejs@3.1.5  (direct)
  ejs template injection vulnerability
  REACHABLE: loaded at runtime from an entry point of the app
  src/server.js -> src/util/template.js:1
  fix: 3.1.7 (patch)  ·  dependent ranges allow it
```

Two things are worth noticing. The path `src/server.js -> src/util/template.js:1` is checkable in one glance: `server.js` imports `renderInvoice`, and `renderInvoice` is the only thing that calls `ejs.render`. Second, the per-advisory fix is 3.1.7, but the package-level target is 3.1.10, because a second advisory on the same package needs 3.1.10. The tool groups per package so the reviewer runs one command, not two:

```
  ejs             3.1.5 -> 3.1.10        closes  2/2  npm install ejs@3.1.10
```

**What was done.** `npm install ejs@3.1.10`, as the report says.

## Case 2: `tar` - 31 advisories behind one row, and nothing loads it

**What npm audit says.** One row: `tar`, severity critical, `via` with 31 entries, `fixAvailable` at 8.1.10 with `isSemVerMajor: true`.

A team reading that row has two bad options: do a major upgrade of a packaging library for a critical vulnerability, or accept the risk. The missing fact is whether the server ever loads `tar`.

**What the tool says.**

```
[CRITICAL ...] tar@6.1.0
  SCRIPT_ONLY: imported, but only by files that no entry point reaches
  evidence: scripts/build.js:2
```

`scripts/build.js` is the release packer. It runs on a maintainer's machine, never in the deployed service, and the entry graph confirms nothing reaches it. The 31 advisories stay in the report, under "set aside", with the reason and the file - not deleted.

**What was done.** Nothing this week. That is a decision with evidence attached, which is the difference between deferring and ignoring.

## Case 3: `proxy-addr` on a real repository - critical, transitive, and fixable in place

The same run against `gothinkster/node-express-realworld-example-app` (773 installed packages, `npm audit` reports 79 rows):

```
[CRITICAL 9.1] GHSA-jqcg-44mw-7w3h  proxy-addr@2.0.7
  proxy-addr vulnerable to IP spoofing via IPv4-mapped IPv6 trust subnet
  REACHABLE_TRANSITIVE: not imported by the app, but it is in the install closure
                        of a package the app does load at runtime
  proxy-addr@2.0.7 -> express@4.18.2
  fix: 2.0.8 (patch)  ·  dependent ranges allow it
```

The application never imports `proxy-addr`. Express does, and express is imported on line 1 of `src/main.ts`. The tool checked express's declared range (`~2.0.7`), saw that 2.0.8 satisfies it, and therefore proposed `npm update proxy-addr` rather than an override. That distinction matters: the same tool says "override needed" for `qs` in the same repository, because `body-parser` pins `6.11.0` exactly and a plain update would leave a second copy behind.

Of the 20 reachable findings in that repository, 10 packages and 10 commands cover all of them.

## Before and after, on the same inputs

The fixture was fixed in two rounds, then re-scanned with the same command. The second round exists because the first one's fix target was itself affected by a newer advisory: `lodash@4.18.0` has an advisory fixed in 4.18.1, and `qs@6.16.0` has one fixed in 6.16.1. A tool that reports a fix and never re-checks would have stopped at round one and declared victory one advisory short.

| round | command | reachable findings | reachable packages | gate |
| --- | --- | --- | --- | --- |
| before | `zarva scan` | 31 | 13 | fails |
| round 1 | 13 upgrades (5 installs, 8 overrides) | 2 | 2 | fails |
| round 2 | `npm install lodash@4.18.1`, `overrides.qs = 6.16.1` | 0 | 0 | passes |

The full before report is `evidence/vulnapp-before.txt`, the after report is `evidence/vulnapp-after.txt`, and the gate exit code is 0 in the second.

What did not change: 67 advisories are still in that lockfile after the fixes. They are in the dev runner, the build script, and the two ops scripts. They are reported, with reasons, and they do not block the build. That is the whole argument of this tool in one sentence: the number that matters is not how many advisories exist, it is how many of them your program can reach.

## What this case study does not prove

- It does not prove `ejs` was exploitable in that fixture. It proves the code path that renders templates is reachable from the HTTP handler, which is a precondition.
- It does not prove `tar` was safe to defer forever. It proves nothing in the deployed entry graph loads it, as of this lockfile and this source tree.
- It does not prove the upgrade did not break the app: no test suite was run against the fixed tree, only a lockfile regeneration and a re-scan.
- The 31 to 0 figure is about reachability of known advisories, not about the absence of vulnerabilities.
