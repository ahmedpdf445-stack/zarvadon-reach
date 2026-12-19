# Changelog

## 0.1.0 - 2026-12-19

First public version.

- Lockfile parsing for npm v1, v2 and v3, with parent edges and Node resolution.
- Import graph over JS/TS/JSX/TSX with a tolerant tokenizer; type-only imports excluded from runtime reachability.
- Entry-point detection from `main`, `module`, `browser`, `bin`, `exports`, with a documented fallback when the manifest points at build output.
- OSV per-version queries with an on-disk cache and a reproducible snapshot format.
- Seven reachability statuses, each with attached evidence (file, line, chain, reason).
- CVSS v3.1 base score computed from the vector.
- Remediation: smallest unaffected published version, bump type, blocking dependents, and a command per case.
- Reports: text, markdown, JSON, SARIF. CI gate with `--fail-on`.
- Bench harness comparing `npm audit` against this tool on real repositories.
