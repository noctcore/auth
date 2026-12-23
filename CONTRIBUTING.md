# Contributing

## Before you start

- Open an issue with one of the forms first for anything larger than a small fix, so we agree on
  the shape before you write code. A stricter default or a missing check goes in the "Security
  hardening idea" form.
- A vulnerability never goes in a public issue: see [SECURITY.md](SECURITY.md).
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Layout

```
packages/auth          core: primitives, flows, plugin seams, and the /argon2, /testing, /two-factor,
                       /membership, /invitations, /oauth, /api-keys and /device-code subpaths
packages/auth-redis    SessionStore and CounterStore on ioredis, plus the two-factor, membership and invitations stores
packages/auth-prisma   UserStore and TokenStore on Prisma, SessionStore and CounterStore on PostgreSQL, the two-factor,
                       membership, invitations, API keys and provider account stores, plus prisma/auth.prisma
packages/auth-drizzle  UserStore, TokenStore, SessionStore and CounterStore on Drizzle ORM (PostgreSQL), the provider
                       account store, plus migrations/
packages/auth-nestjs   the NestJS module: session guard, CSRF middleware, decorators
packages/auth-trpc     tRPC context, guarded procedures, CSRF on mutations, error mapping, schemas
packages/auth-nextjs   Next.js App Router: session helpers, guarded actions and routes, the proxy
```

`packages/auth/src` is split into folders that form layers. A folder may import only from the
folders listed before it, and lint enforces it (`LAYERS` in `eslint.config.js`):

```
shared/      email, durations, results and errors, request meta
crypto/      randomness, hashing, the server secret and its derived keys
ports/       the contracts the app implements: stores, mail, audit, logging, clock, captcha
http/        cookies, CSRF, client IP, the Turnstile client
password/    policy, breach check, hasher contract, Argon2id, timing-safe verify
session/     SessionManager and its options     (session, tokens and throttle never
tokens/      one-time codes and links            import one another)
throttle/    rate limits, lockout, device tokens
core/        AuthCore, config, hooks, plugins, the plugin context
flows/       register, login, verification, reset, password change, session management
testing/     the /testing subpath: in-memory stores, fakes, conformance suites
create-auth.ts and index.ts   the composition root and the public barrel
```

## Checks

A new feature or behaviour change comes with tests in the same pull request.

```sh
bun run build && bun run format:check && bun run typecheck && bun run lint && bun run test
bun run check:package && bun run check:api
bun run services:up && bun run test:integration
```

`test:integration` reads `REDIS_URL` and `DATABASE_URL` (values in `.env.example`, matching
`docker-compose.yml`). Without them the integration suites skip locally; CI sets
`AUTH_REQUIRE_SERVICES=1` so they can never skip there.

The examples share that database with the adapters' tests, so the root scripts run them through
`scripts/run-example.ts`, which gives each its own Postgres schema (the `schema` parameter of
`DATABASE_URL`); a copied example uses the default `public` schema. Run an example's own script
the same way, e.g. `bun scripts/run-example.ts nestjs-drizzle test:integration`, not from its folder.

In a fresh checkout of the monorepo, a kit script that calls a workspace package's `bin` (such as
`auth-drizzle-check-migrations` in `db:check`) fails with `command not found` even after
`bun run build`: Bun links a workspace package's `bin` into `node_modules/.bin` only when the target
file in `dist/` already exists at install time. Run `bun install` once more after the first
`bun run build` so the bins are linked.

- `bun run format` rewrites every file with Prettier; `format:check` only reports.
- `bun run lint` uses type information, so run it after `bun run build` (the adapters read the
  core package's emitted declarations) and `bun run typecheck` (which generates the Prisma
  clients), and never with `--cache`: the cache does not notice when an
  imported function's type changes. `bunx eslint . --fix` applies the blank-line rules.
- `bun run check:api` compares each entry point's public API (runtime export names and the
  emitted declarations) with the reports in `api/`. When a change to the API is intended, run
  `bun run api:update` after the build and commit the new reports with the change.

- `bun run check:package` checks the packed tarballs twice. `scripts/check-package-shape.ts` runs
  publint and attw on each, and fails a package whose tarball has no `LICENSE` matching the root
  one, so a new package needs its own copy. It also fails a package whose `dist` bundles other
  packages unless its `THIRD_PARTY_NOTICES` is packed and current; after a build,
  `bun run notices:update` rewrites that file (a bumped bundled dependency needs it). `scripts/check-consumer.ts` (also `bun run check:consumer`, after a
  build, needs network for the install) installs all seven tarballs plus their peers into a scratch
  project outside the workspace, imports every entry point from an ES module file and (under
  `node16` and `nodenext`) a CommonJS file with `skipLibCheck: false` under `node16`, `nodenext` and
  `bundler`, and bundles every entry point for a worker target. The type check fails on any error in
  our declarations; errors inside third-party declarations are counted and ignored; a finding in our
  own declarations that waits for a source change goes in `scripts/consumer-known-errors.json` with
  its reason. The bundle fails when an entry point reaches a Node built-in (`node:*`) or the native
  Argon2 module, unless the entry is in `scripts/node-only-entries.json` (the `argon2` and `testing`
  entries of the core and the drizzle and redis stores). A listing that no longer applies fails too,
  so both lists stay true. A known error pins its code, a piece of its message and its count, so one
  more or fewer fails. **`check:package` needs network access** (the consumer check installs from
  the npm registry and fails with a message saying so when offline). The install runs with
  `--ignore-scripts`, with the repo's `bunfig.toml` cooldown, and with every peer and tool pinned to
  the version `bun.lock` records; only the transitive tree below those pins can float.

- `bun run --filter @noctcore/auth-docs docs:build` builds the docs site and fails on a broken
  internal link or anchor, twice. The `starlight-links-validator` plugin (in `site/astro.config.mjs`)
  checks the built pages, none excluded (the generated API reference and the changelog page
  included), and also rejects a relative link such as `../csrf/`: write site links as
  `/auth/learn/csrf/`. Then
  `site/scripts/check-build.ts` reads the emitted HTML for links, assets and ids. Only internal
  links are checked, not external URLs.

## Conventions

- Commits are `type(scope): lowercase summary`, one logical change each.
- Every source module starts with a comment that says which attack or mistake it exists for.
- Flows return `AuthResult` values; they never throw for a user error and never touch HTTP.
- A refusal's public `code` never reveals account state. The internal `reason` is for audit rows only.
- No em or en dashes in code, comments or docs.
- One blank line between logical steps: lint asks for one before a `return`, after a run of
  declarations, and around blocks and multi-line statements. A run of one-line guards stays
  together.
- A lint exception goes in a scoped `files` override in `eslint.config.js` with the reason, never
  in an inline disable comment.

## Attack tests

`packages/auth/tests/attacks/` holds one numbered file per attack the library defends against
(`A001-...test.ts`), indexed in [ATTACKS.md](packages/auth/tests/attacks/ATTACKS.md). An adapter
that adds attack surface keeps its attack tests in its own `tests/attacks/` folder, numbered in
the same sequence and indexed in the same file.

- Attack tests are never deleted, and a number is never reused. An attack that stops applying keeps
  its file, with a comment saying why.
- Every security fix adds an attack test that fails before the fix: a new numbered file, or a test
  in the file of the attack it closes. Add the row to ATTACKS.md in the same commit.
- Each file starts with a header naming the attack, the module that stops it and its Learn page.
  `tests/attacks/index.test.ts` fails when the files, the index or the numbering disagree.

## Production readiness

The site page [How this library is tested](https://noctcore.github.io/auth/security/testing/)
explains what each gate catches. Run the local command before pushing.

**Required on every pull request.** These jobs are required checks on `main`: a pull request cannot
merge until each one passes, and none is `continue-on-error`.

| Gate | CI job | Locally |
|---|---|---|
| Formatting | `build · lint · typecheck · package shape` | `bun run format:check` |
| Types (strict, `exactOptionalPropertyTypes`, `noPropertyAccessFromIndexSignature`) | `build · lint · typecheck · package shape` | `bun run typecheck` |
| Lint, including layering and the secret-comparison rule | `build · lint · typecheck · package shape` | `bun run lint` (after a build) |
| Public API unchanged | `build · lint · typecheck · package shape` | `bun run check:api` (after a build) |
| Package shape | `build · lint · typecheck · package shape` | `bun run check:package` (after a build) |
| Runtime dependency allowlist | `build · lint · typecheck · package shape` | `bun run check:deps` |
| Actions pinned to SHAs, least-privilege permissions | `build · lint · typecheck · package shape` | `bun run check:workflows` |
| Workflow security lint (template injection, permissions, persisted credentials; ignores in `.github/zizmor.yml`) | `zizmor` | `zizmor --persona=pedantic .github/workflows` |
| Workflow syntax, expressions and shell | `actionlint` | `actionlint` |
| Unit, attack and property tests with coverage thresholds | `test`, `test · node 24`, `test · windows` | `bun run test` |
| Attack suite index (files, rows and numbering agree) | `test`, `test · node 24`, `test · windows` | `bun run test` |
| Conformance and end to end on Redis and Postgres | `integration · redis + postgres` | `bun run services:up && bun run test:integration` |
| A changeset on every package change | `changeset status` | `bun run changeset` |
| Release plan, release notes format and publish dry run (only on PRs that touch release files) | `release dry run and notes check` | `bun run release:dry-run` |
| CodeQL (security-extended) | `codeql · javascript-typescript` | CI only |
| Dependency review (high severity, licence allowlist) | `dependency review` | CI only |

Code scanning fails a same-repository pull request only on alerts of high or error severity, so a
low or pedantic `zizmor` finding may show only as an alert on the Security tab and an annotation
while the `zizmor` check is green: read the alerts, not just the check.

CI pins Node with `actions/setup-node` in every job, so the Node a run uses does not drift with the
runner image: Node 22 (the `engines` floor) in every job, Node 24 (current LTS) as an extra leg of the
unit tests on Linux (`test · node 24`), and Node 22 on Windows. Use Node 22 or later locally.

**Scheduled, not required to merge.** These run on a schedule, and each can also be started by hand. A
failure shows as a failed run on `main` to fix, not as a blocked pull request.

| Check | CI job | Locally |
|---|---|---|
| Property tests with a new seed and 20000 cases | `fuzz · property tests (nightly)` | `FC_SEED=<n> FC_NUM_RUNS=20000 bunx vitest run tests/property` in `packages/auth` |
| Mutation score at or above `break` in `packages/auth/stryker.config.mjs` | `mutation · stryker (weekly)` | `bun run test:mutation` |
| Newest Next.js (latest and canary), NestJS, tRPC and Zod, Drizzle and Prisma against the adapters | `next@latest`, `next@canary`, `nestjs@latest`, `trpc and zod@latest`, `drizzle-orm@latest`, `prisma@latest` (`nightly latest`, every night) | install the framework at `latest` in the adapter's folder, then `bun run typecheck && bun run test` |
| OpenSSF Scorecard, target 7.5 | `scorecard` (weekly and on every push to `main`) | the badge in the README |
| `packages/auth` suites on Bun, Deno and Cloudflare workerd | `runtimes · bun`, `runtimes · deno`, `runtimes · workerd` (weekly with the newest Bun and Deno, and on a pull request that changes `packages/auth`; a path-filtered workflow cannot be a required check) | in `packages/auth`: `bun run test:runtimes:bun`, `test:runtimes:deno` (needs Deno 2.9 or newer), `test:runtimes:workerd` |
| Each kit follows the README template and `examples/kits.json`: headings, stack table in step with `package.json`, a `.env.example`, no `workspace:` ranges, a row on the "Pick your stack" page | `examples-conformance` (on every push to `main`, and on a pull request that changes a kit or the checker; a path-filtered workflow cannot be a required check; the `test` job runs the same check as `scripts/check-kits.test.ts` except the stack tables' versions, which Dependabot moves, so only this job and `version-packages` hold them: run `bun scripts/check-kits.ts --write` on a Dependabot PR that bumps a kit) | `bun run check:kits` |
| Each example installs, typechecks and passes its tests as a copy outside the repository: on the packed tarballs, and weekly with every dependency at its newest version | `examples-standalone`, `examples-standalone · macos`, `examples-standalone · windows` (weekly, on every push to `main`, and on a pull request that changes a kit, a package or the export; a path-filtered workflow cannot be a required check) | `bun run build && bun scripts/export-example.ts --pack <tarballs>`, then `bun scripts/export-example.ts <name> <dir> --tarballs <tarballs>` and `npm install && npm run typecheck && npm test` in `<dir>` |

`bun run bench:timing` measures login, sign-up and reset timing on the wall clock. It is for
reading, not a gate, and no job runs it. `bun run bench:timing:stores` measures sign-up on Postgres
and Redis (after `services:up` and a build).

## Changesets

A pull request that changes a published package carries a changeset (`bun run changeset`). Changes
that release nothing opt out with `bun run changeset --empty`.

The changeset's text is its entry in the release notes, so it follows one format (full rules in
[.changeset/README.md](.changeset/README.md)):

- the first paragraph is a one-line summary (at most 200 characters);
- optional paragraphs start with `Behaviour change:`, `Action needed:` or `Docs:` (one site path);
- every other paragraph is the full text, shown collapsed.

An entry with a behaviour change or an action needed is listed first, under "Behaviour changes and
actions needed"; otherwise a `minor` bump is "New", a `patch` bump is "Fixes" and an empty changeset
with text is "Docs". The PR link is added for you. `bun run check:changesets` (`harness release-notes
check`) checks the format, and the `changeset status` job runs it, followed by a dry run of the version
step on a throwaway changeset.

```md
---
'@noctcore/auth-trpc': minor
---

Add `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter.

Behaviour change: `node(opts)` still refuses a WebSocket upgrade, and its error now points at `ws`.

Docs: /build/trpc/

The upgrade must pass the same `Origin` allowlist and `Sec-Fetch-Site` checks as an HTTP mutation, or
the whole connection is refused before anything reads the session. No cookie is handed out on a socket.
```

## Releasing

Releases go out through the `release` workflow. The flow, the owner-only steps and how
prereleases work are in [RELEASING.md](RELEASING.md).
