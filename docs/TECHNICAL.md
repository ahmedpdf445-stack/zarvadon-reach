# How ZARVADON Reach decides what is reachable

This document explains the analysis, the categories, and where each one can be wrong. The point of writing it down is that a reader should be able to disagree with a specific decision rather than with the output as a whole.

## 1. The question, stated precisely

An advisory says a package version is affected. That is a fact about the package. The fact a team needs is different:

> When this program runs, can the affected code be loaded?

Loading is necessary for exploitation, not sufficient. So the tool answers the narrower question exactly and refuses to answer the wider one.

## 2. Pipeline

```
package-lock.json ──► install graph ──┐
                                      ├──► classification ──► findings ──► report
source files ──────► import graph ────┘            ▲
                                                   │
OSV querybatch (per installed version) ────────────┘
```

**Install graph.** `packages` from lockfile v2/v3, or the nested tree of v1. Each entry keeps its install path, so two copies of the same package at different versions stay separate, and each declared dependency is resolved with Node's algorithm: look in `<pkg>/node_modules`, then walk up. That resolution is what makes "who drags this in" answerable.

**Import graph.** Every source file is tokenized (comments, strings, template literals, regex literals handled), and five specifier forms are extracted with their line and column: static `import`, side-effect `import 'x'`, `require()`, literal `import()`, and `export ... from`. Type-only imports are recorded separately because TypeScript erases them and they create no runtime edge.

**Entry points.** From the manifest: `main`, `module`, `browser`, `bin`, and every file path reachable inside `exports`. If none of those resolve to a file in the tree (common in libraries whose manifest points at build output), the tool falls back to every non-test source file and says so in the output. The fallback errs toward reporting more reachable, because a silent false negative is the expensive direction for a security tool.

**Advisories.** OSV `querybatch` answers per installed version. The tool then re-checks the version against the advisory's own `affected.ranges` before reporting it, so a stale index cannot produce a finding that the advisory does not support.

## 3. The taxonomy

Each status is a claim plus the evidence for it.

### REACHABLE
The package is imported by a file that is reachable from an entry point. Evidence: the import chain from the entry file, the file and line of the import, and the import kind. Confidence is `high` for static, side-effect and `require` imports; `medium` when the only load path is a literal `import()`, because literal dynamic imports are sometimes guarded by configuration.

### REACHABLE_TRANSITIVE
Not imported by the project's own code, but inside the install closure of a package that is. Evidence: the chain from the imported package down to this one. Confidence `medium` on purpose: Node loads a dependency only when the parent requires it, and some parents require lazily. This status means "this ships with your runtime and something in that closure declares it", not "this runs".

### TEST_ONLY
Imported, but only from test files. Tests are compiled into nothing in production, so the risk is limited to a compromised CI runner. Test detection covers `test/`, `tests/`, `__tests__/`, `__mocks__/`, `spec/`, `e2e/`, `cypress/`, `playwright/`, and `*.test.*` / `*.spec.*`.

### SCRIPT_ONLY
Imported by files that exist in the repository but that no entry point reaches: build scripts, one-off migrations, release tooling. The evidence names the importing file, so a reader can check whether that script really never runs in production.

### DEV_ONLY
A `dev: true` install that nothing imports. Nothing loads it at runtime, and no test does either.

### NOT_IMPORTED
Installed, and no analysed file imports it. If the codebase contains computed `require()` or `import()` calls, confidence drops to `medium` and the count is reported as a caveat, because those are exactly where a load path can hide.

### UNKNOWN
The source tree yielded no JavaScript or TypeScript files to analyse. Reporting `NOT_IMPORTED` in that case would be a lie with a confident face, so the tool refuses.

## 4. Symbol matching (and why it never downgrades a status)

Advisory prose often names the affected functions (`_.template`, `toNumber`, `trimEnd`). The tool extracts those identifiers, then checks whether any file that imports the package references them. The result is reported as `referenced`, `not-referenced`, or `not-listed`.

It is deliberately not used to lower a status. Absence of a symbol proves nothing: property access can be dynamic, wrappers re-export, and the advisory's prose is not a specification. A `not-referenced` verdict is a hint for the reviewer, not a clearance.

## 5. Severity

GHSA records carry a label in `database_specific.severity`. Records that carry only a CVSS vector get their base score computed from the vector using the CVSS v3.1 formula, not copied from a field. A record with neither is `UNKNOWN`, and `UNKNOWN` sorts last rather than being silently treated as low.

## 6. Remediation

For each advisory the tool computes the **smallest published version at or above what is installed that the advisory does not cover**. This is stricter than taking the first `fixed` event: one advisory can carry several affected ranges, and the first fix in the list may not apply to the installed line.

Then it asks whether the upgrade lands cleanly. Every dependent's declared range is tested against the target:

- **No blockers:** `npm install pkg@target`, or `npm update pkg` for a transitive one.
- **Blockers:** the tool says so, names them, and proposes an `overrides` entry or an upgrade of the package that pulls it in. A plain install in that situation creates a second copy instead of replacing the vulnerable one, which is the failure mode that makes "just bump it" advice wrong.
- **Ranges that are not semver** (npm aliases, git URLs, `workspace:*`) are counted as unverifiable rather than assumed safe.

The tool then groups per package: one command, and how many advisories that command closes. That grouping is the part that turns 98 findings into 13 decisions.

## 7. Determinism

Two runs on the same inputs must produce the same answer. Advisories and packuments are cached under `.zarva/cache`; `--snapshot` writes the advisory set to one JSON file and `--offline` reads only that. The fixture's snapshot is committed, so its report reproduces without the network and without depending on what OSV says next month.

## 8. Known limits

| Limit | Effect | Mitigation in the tool |
| --- | --- | --- |
| Computed `require()` / `import()` | A load path can be missed | Counted and reported as a caveat; confidence drops |
| Plugin architectures, config-driven loads | Same | Same |
| Monorepos | All workspaces count as one app | Entry points list is printed |
| TS path aliases | Relative-looking imports may not resolve | Counted in `unresolved_imports` |
| Conditional exports | Only the first resolvable target is followed | Import kind recorded per site |
| No function-level proof | `REACHABLE` does not mean exploitable | Symbol evidence reported, never used to clear |
| Private registries | Packuments unavailable, so fix targets fall back to advisory data | `basis` field says which source was used |

## 9. Where this sits next to other tools

- `npm audit` answers "what is installed and vulnerable", with propagation. It is fast, built in, and does not read your source.
- `osv-scanner` answers the same question against OSV, across ecosystems, without reachability.
- Snyk, Socket and similar commercial tools add reachability and other signals, priced per developer, and generally require sending your manifest or code to their service.
- This tool runs locally, needs no account, and prints the evidence for every status so a reviewer can check the reasoning instead of trusting a badge.

That last property is the whole design goal: a finding you can argue with.
