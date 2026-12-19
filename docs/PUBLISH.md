# Publish pack

Status on 19 December 2026, 13:36 EET: **nothing published.** The repository is committed locally at `~/projects/zarvadon-reach` but could not be pushed: the GitHub connection available to this agent can create issues and pull requests, not repositories or branches. See "Blocker" at the end.

Everything below is a draft for approval. Nothing here has been posted.

## The one-line claim, and what backs it

> 98 advisories on a small Express app. 31 can run when it runs. 13 upgrades close all 31.

Backed by `evidence/vulnapp-before.txt` (the scan) and `evidence/vulnapp-after.txt` (the same scan after two rounds of upgrades), both reproducible from the committed snapshot with no network.

## X thread

1/ npm audit tells you a package is vulnerable. It does not tell you whether your program loads it.

On a 111-package Express app: 95 advisories, 98 findings. 31 can actually run. The other 67 are in tests, build scripts and dev tooling.

2/ I measured this on 5 real lockfiles instead of asserting it. `npm audit` vs a reachability pass on the same inputs:

- 773-package app: 79 audit rows, 44 of them pure propagation, 20 genuinely reachable
- undici: 27 audit rows, 3 packages actually carry an advisory, 0 reachable
- socket.io: 51 rows, 19 reachable
- axios: 2 rows, 0 reachable

3/ The propagation part surprised me. npm marks a package vulnerable when anything it depends on is vulnerable. On undici, 24 of 27 rows are that: `@jest/core` is flagged because `jest-config` is.

Three packages actually carry an advisory. Twenty-four rows are a chain.

4/ The other direction is worse for triage: one row can hide dozens. `tar@6.1.0` is one row in that fixture and 31 advisories on OSV, with a fix that is a major bump. It is imported by `scripts/build.js` and nothing else. That is a decision you can defend this week.

5/ So I built the pass. It reads the lockfile, builds your import graph from your entry points, asks OSV per installed version, and attaches the file and line that loads the package. Then it computes the smallest version the advisory does not cover and whether your dependents allow it.

6/ Fixture result: 31 reachable findings, 13 packages, 13 commands. Two rounds later: 0 reachable, gate passes, 67 advisories still in the lockfile and none of them reachable. Full method, limits and the case study in the repo. It is 34 tests and zero runtime dependencies.

https://github.com/ahmedpdf445-stack/zarvadon-reach

## LinkedIn

Most of a dependency audit is noise, and the noise has three different shapes. I measured them on five real lockfiles instead of guessing.

npm audit marks a package vulnerable when something it depends on is vulnerable. On undici, 24 of its 27 rows are exactly that: `@jest/core` is flagged because `jest-config` is. Three packages actually carry an advisory.

In the other direction, one row can hide thirty. `tar@6.1.0` is a single row and 31 advisories, with a major-version fix. In that project, the only file that imports it is the release packer, which never runs in production.

The third shape is the obvious one: test runners, linters and build scripts.

So I built a pass that answers the question an audit cannot: can this program load the package? It reads the lockfile, builds the import graph from the entry points, asks OSV per installed version, and attaches the file and line that does the loading. Then it computes the smallest published version the advisory does not cover, checks whether the dependents' ranges allow it, and prints one command per package.

On a deliberately stale Express fixture: 95 advisories, 31 reachable findings across 13 packages, 13 commands. Two rounds later, zero reachable. 67 advisories remain in the lockfile and none of them can be loaded.

34 tests, no runtime dependencies, runs locally, no account. It is not proof of exploitability and the README says so in the section called "what this does not claim".

Code and the full evidence: https://github.com/ahmedpdf445-stack/zarvadon-reach

## Reddit self-post (r/node, or r/devsecops)

**Title:** I measured npm audit's noise on 5 real lockfiles, then built the reachability pass

Body: the LinkedIn text above, with the evidence table pasted in and the limits paragraph kept. Reddit punishes a post that reads like a launch, so the title leads with the measurement and the repo link goes at the end.

Note: the user's Reddit account is currently banned at platform level, so this cannot be posted until that is resolved. LinkedIn and X are the live channels.

## Reply targets (verified, this week)

Each of these is a real thread from the last seven days where this work answers the question being asked. Reply with the substance, link once, no pitch.

1. **HN: "Redis confirms GitHub breach: Hijacked accounts hit signing key"** — 18 Dec 2026, 283 points, 112 comments.
   https://news.ycombinator.com/item?id=50957204
   Angle: the comment thread is about CI and secrets. The dependency question underneath it is which of your installed packages can actually be loaded by the process that holds those secrets.
   Draft: "The part that keeps biting is that the dependency list and the code that runs are different sets. On the five lockfiles I measured this week, between 0 and 20 of the advisories in each one were in packages the app actually loads from an entry point; the rest were test runners, build scripts and propagation. That does not make the CI problem smaller, but it does mean 'patch everything' and 'patch what runs' are different jobs with different costs."

2. **Question: "How do you filter out irrelevant CVEs in frontend dependencies?"** — 15 Dec 2026.
   https://yomotherboard.com/question/how-do-you-filter-out-irrelevant-cves-in-frontend-dependencies/
   Draft: answer the question directly with the method (entry points -> import graph -> per-version advisory check -> group by package), then the numbers, then the repo. No link in the first sentence.

3. **Zenn: "`npm audit --omit=dev` returns zero but still ships to production"** — 14 Dec 2026.
   https://zenn.dev/t_azk/articles/npm-audit-omit-dev-zero-in-vite-project?locale=en
   Angle: the article's finding is that a build-time dependency's output ships. Reachability is the complementary check: what the bundle actually imports at runtime, not what the audit scopes out.

Not usable: LinkedIn needs an in-app search to find threads, and there is no LinkedIn integration here. If the user wants LinkedIn replies, he should paste two or three post URLs and the replies can be written against them.

## Blocker

The repository could not be pushed to `github.com/ahmedpdf445-stack`. The connected GitHub account (`ahmedpdf445@gmail.com`, handle `ahmedpdf445-stack`) exposes issue and pull-request actions only, and `gh` in this environment has no credentials. Creating the repository and pushing needs one of:

- a GitHub connection that can create repositories and push branches, or
- a personal access token with `repo` scope, which must go into the vault, not into a chat message.

Until then, the deliverable is the local git repository, `dist/zarvadon-reach-0.1.0.tar.gz` and `dist/zarvadon-reach.bundle`, both of which can be pushed from any machine with `git clone zarvadon-reach.bundle zarvadon-reach && cd zarvadon-reach && git remote add origin git@github.com:ahmedpdf445-stack/zarvadon-reach.git && git push -u origin main`.
