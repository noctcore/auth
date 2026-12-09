# Releasing

Releases are made by the `release` workflow (`.github/workflows/release.yml`) with
[changesets](https://github.com/changesets/changesets). Publishing goes through npm trusted
publishing (GitHub OIDC), so there is no npm token anywhere, and every version carries provenance.

All packages share one version (`fixed` in `.changeset/config.json`): a release of one is a
release of all of them.

## The plan

Each milestone ships a 0.x minor with a changelog, a git tag and a GitHub release. After the last
milestone come release candidates during a soak, then 1.0.0.

## The flow

1. **Pull requests carry a changeset.** A PR that changes a published package runs
   `bun run changeset`; a PR that releases nothing runs `bun run changeset --empty`. The
   `changeset status` check enforces it, and checks each changeset's text against the entry format
   in [.changeset/README.md](.changeset/README.md) (`bun run check:changesets`).
2. **Merging to `main` opens or updates the "Version Packages" PR.** A `plan` job reads the tree
   (`bun scripts/release-plan.ts`); with changesets pending, the `version` job runs
   `bun run version-packages`, which:
   - reads the pending changesets, and looks up the PR that added each one and the issues that PR
     closes (GitHub API, with the workflow token);
   - runs `changeset version`, which bumps versions, updates the internal dependency pins and writes
     each package's `CHANGELOG.md` through the `@noctcore/harness/changesets-changelog` hook set in
     `.changeset/config.json` (no commit hashes, no
     "Updated dependencies" lines; a package with no change of its own gets a pointer to the
     combined notes);
   - adds the new version to `changelog/releases.json` and rewrites the root `CHANGELOG.md` from it
     (`harness release-notes version`, from the `@noctcore/harness` root devDependency);
   - refreshes `bun.lock`.
3. **Review the Version Packages PR.** Its diff shows exactly the notes that will be published: the
   new section of the root `CHANGELOG.md` has the same entries as the GitHub release body, and the new entry in
   `changelog/releases.json` is what the docs site's changelog page shows. Check:
   - the versions in every `package.json`;
   - that each entry sits in the right section, and every behaviour change and action needed is
     there, under "Behaviour changes and actions needed";
   - that each entry has its PR link (a missing one means the lookup failed; the workflow log says
     why) and that `Docs:` links point at pages that exist.

   Edit a changeset on `main` if the wording is wrong, and the PR updates itself.
4. **Merging the Version Packages PR publishes, after an approval.** With no changesets pending and a
   version that npm does not have, the `publish` job starts and waits for the `release`
   environment's required reviewer, or a repository admin's bypass (see "The release approval"). Once approved it builds
   and tests, then runs `bun run release` (`changeset publish`). Each package that has a new
   version goes to npm with provenance, and the workflow pushes a `@noctcore/<name>@<version>` tag
   for it. Then it creates one GitHub release, tagged `v<version>`, for all the packages, with the
   notes of that version rendered from `changelog/releases.json`
   (`bun run release-notes render <version>` prints them locally; `bun run release-notes check` checks
   the pending changesets).

The release jobs run only on `main`: dispatching the workflow from any other branch does nothing, so
a manual dispatch is only for re-running a release from `main`.

## The release approval

`release.yml` has three jobs that matter for the approval (and a fourth after them, below). `plan`
(read only) picks the path. `version` (write token, no OIDC) opens or updates the Version Packages
PR whenever changesets are pending, with no approval, so a push to `main` never waits on anyone.
`publish` is the only job with `id-token: write` and the only one in `environment: release`: it runs
only when no changesets are pending and a public package's version is not on npm (the push that
merged the Version Packages PR), or on a manual dispatch from `main`, and it stops until the
environment's required reviewer approves the run in the Actions UI (or a repository admin bypasses
the protection: the environment keeps admin bypass on). A push that has nothing to publish skips the
job, so nobody is asked to approve a no-op. A manual dispatch (for a missing GitHub release, see
above) asks for the approval as well.

A fourth job, `kit-smoke`, runs after a `publish` that succeeded (it needs `publish`, so it never
delays or changes it). It has a read-only token, no secrets, no `id-token` and no environment. It
waits up to 10 minutes for npm to serve the exact version of every package, copies each kit under
`examples/` out with `scripts/export-example.ts`, installs it from the registry with npm (no cache,
install scripts enabled so `postinstall` hooks such as `prisma generate` run), checks with
`scripts/export-example.ts --check-published` that every resolved `@noctcore/*` copy in
`package-lock.json` (top-level, nested or aliased via `name`) is a non-link `https://` registry
install of the version just published, then runs `npm run typecheck` and `npm test` in it (the unit
tests: the integration suites need services and run in `examples` on every push to `main`). The
lockfile check also fails on any `@noctcore/*` package that this repository does not publish, so a
kit depending on an outside `@noctcore` package needs a skip list first. A run of `release` can
therefore end red after everything was published.

`kit-smoke` runs inside the release workflow's concurrency group (`cancel-in-progress: false`), so a
push to `main` while `kit-smoke` is running queues behind it until it finishes (up to its 30 minute
timeout).

When `kit-smoke` fails, nothing is rolled back (npm cannot unpublish a version people may have
installed). Read the failing step in the run:

- "was not on the npm registry 10 minutes after the publish": the publish run itself is the thing
  to check (npm status, the `publish` job log). Once the versions show on npm, re-run only the
  failed job from the Actions UI.
- A kit failed to install, typecheck or test against the published packages: the kit, or the release,
  is broken for a user who copies it. Reproduce it with `bun scripts/export-example.ts <kit> <dir>`
  (outside the repository) and `npm install && npm run typecheck && npm test` in `<dir>`. Fix the
  cause on `main` with a changeset (a fix to a package ships as the next patch version, which
  `kit-smoke` then checks again; a fix to a kit alone ships with the next push to `main`, and the
  tag copy of the kit stays as it was released), and say in the release notes if a released version
  is the broken one.
- A flaky install (a registry or network error): re-run the failed job.

A `publish` run that is waiting for its approval holds the workflow's concurrency group, and the
group never cancels a run in flight, so a push to `main` meanwhile queues behind it: the Version
Packages PR is not updated until the waiting run is approved, rejected or cancelled. Approve or
reject the prompt promptly; a rejected or cancelled run releases the group, and the next push
re-plans.

First gated publish checklist (the environment prompt cannot be exercised before a real publish, so
this is the proof of the split): after merging the first Version Packages PR, check that (1) the
`version` job did not run and `publish` is shown waiting on `release`, (2) the Version Packages PR
was not blocked behind another approval before it, (3) after approving, the run publishes with
provenance and creates the GitHub release, and (4) `npm trust list` shows the environment
binding (see Owner-only steps) on every package.

The pull request check `release check` (`.github/workflows/release-check.yml`) runs
`bun run check:changesets`, `bun scripts/release-plan.ts` and `bun run release:dry-run` when a PR
touches `.changeset/`, `changelog/`, this file, `scripts/release-*`, the root `package.json`,
`bun.lock`, any `packages/*/package.json` or the release workflows (`release.yml` and
`release-check.yml`).

npm makes a trusted publish visible a few minutes after the job ends (0.14.0 took up to four
minutes), so the plan job also counts a version as published when its release tag
(`@noctcore/<name>@<version>`, the one the workflow pushes per package) exists on origin, and prints a note when npm does not
show it yet. If a second approval request for `publish` appears right after a release anyway,
reject it: everything is already published, and approving it fails with `E409 Cannot publish over
previously staged version`.

Never run `npm publish` by hand and never push release tags by hand. If a run fails halfway,
re-run the failed workflow: `changeset publish` skips versions that already exist on npm, and the
release step skips a release that exists. If every package was published but the GitHub release is
missing, run the workflow by hand from `main`: with no changesets pending, it creates the release of
the version whose `@noctcore/auth@<version>` tag exists, and does nothing when that release is there.
When the tag is missing it fails if the version is on npm (the publish run did not finish, so the tags
and the release need you) or if npm cannot be asked; it does nothing only when the version is not on
npm. `bun run release-notes release --recover` run by a person always fails without the tag.

## Release notes

The notes are written once, in the changesets, and rendered from one data file by the `harness
release-notes` command of `@noctcore/harness` (a root devDependency, so the changesets hook resolves
from the repository root; the settings are in `.noctcore/release-notes.json`: one fixed version group,
the seven packages, the pre-1.0 warning). The command's guide is on the
[harness docs site](https://noctcore.github.io/harness/guides/release-notes/).

- `changelog/releases.json` holds every version from 0.5.0 on (newest first), each entry with its
  section, packages, bump, summary, behaviour change, action needed, docs path, full text, PR, closed
  issues and commit, plus one summarised block for 0.2.0 to 0.4.0. The version step adds to it; never
  edit it by hand. A version's date is the day the Version Packages PR was last regenerated (each push
  to `main` regenerates it), not the publish day, so expect the two to differ by however long the PR
  waited before it was merged. `bun run release-notes backfill --from 0.5.0` rebuilds 0.5.0 onward from git
  history (it needs `gh auth login`).
- The GitHub release of each version, the root `CHANGELOG.md` and the docs site's changelog page are
  rendered from it. Releases before 0.13.0 are per package and stay as they were.
- The pre-1.0 warning is added to the top of every release while the version is 0.x. A release
  candidate (`1.0.0-rc.N`) is marked as a prerelease on GitHub and never as the latest release.
- Each package's own `CHANGELOG.md` keeps its history and gets a short entry per change. Every
  package section of a version starts with a link to that version's release notes, which have each
  entry's full text; a package with no change of its own gets only that link.
- In pre mode each candidate's notes list the changesets new in that candidate. The stable version
  after `changeset pre exit` lists every changeset since `pre enter` (the candidates' ones wait in
  `.changeset/pre/` until then), the same set changesets puts in the package changelogs.

## Owner-only steps

- Merge the Version Packages PR, then approve the `publish` run waiting on the `release`
  environment.
- One-time repository setting (an agent never changes it): the `release` environment with the owner
  as required reviewer and deployment branches limited to `main`. A job that names an environment
  that does not exist makes GitHub create it with no protection, so keep it in place.
- **Required, right after the PR that adds the environment merges and before the first publish
  that uses it:** bind each npm trusted publisher to the environment `release`. Until it is done
  the approval is not enforced against everyone: npm trusted publishing checks the repository and
  the workflow file name, not the branch or the environment, so anyone who can push a branch could
  push a `release.yml` that drops `environment:` and the `main` guard and publish from it. With the
  environment bound, npm accepts only tokens GitHub issued to a job running in `release`, and that
  environment admits only `main`, and only after its reviewer approves or a repository admin
  bypasses the approval. A trusted publisher that names no environment
  has to be replaced, not added to: list the existing one, revoke it, create the bound one (the
  `npm trust` command comes with npm 12 and is not in npm 10, so run it as `npx npm@12 trust ...`
  if `npm` is older; the flags below are the ones `npx npm@12 trust github --help` lists; run it
  logged in to npm with 2FA):

  ```sh
  for pkg in auth auth-redis auth-prisma auth-drizzle auth-nestjs auth-trpc auth-nextjs; do
    npm trust list "@noctcore/$pkg"
    # npm trust revoke "@noctcore/$pkg" --id=<id of the entry that has no environment>
    npm trust github "@noctcore/$pkg" --file release.yml --repository noctcore/auth --environment release --allow-publish
  done
  ```

  `npm trust list` shows each package's entries afterwards: every one must show repository
  `noctcore/auth`, workflow `release.yml` and environment `release`.
- Register a trusted publisher on npmjs.com for every new package name (repository
  `noctcore/auth`, workflow `release.yml`) before its first release. npm only allows this on a
  package that exists, so a new name is first created from the npm website or with a placeholder
  version.
- Move dist-tags (see below), which needs an interactive npm login with 2FA.
- Consumers add `@noctcore/*` to their minimum-release-age exclusions so a security release can be
  adopted the same day.

## Release candidates

Before 1.0.0, a soak of release candidates uses changesets' prerelease mode. Do not enter it until
the last 0.x milestone is out.

```sh
bun run changeset pre enter rc     # writes .changeset/pre.json, commit it
```

While `pre.json` exists, each Version Packages PR produces `1.0.0-rc.0`, `1.0.0-rc.1` and so on,
and `changeset publish` publishes them under the `rc` dist-tag, never `latest`, so
`bun add @noctcore/auth` keeps resolving to the last stable version. Changesets refuses a custom
`--tag` in pre mode, so the dist-tag always equals the pre tag.

The soak plan names the `next` dist-tag. To have `next` point at the newest candidate as well,
run this after each candidate is published, once per package: all seven share one version, so
leave none behind (it is an owner step, because trusted publishing only covers `npm publish`):

```sh
npm dist-tag add @noctcore/auth@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-redis@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-prisma@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-drizzle@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-nestjs@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-trpc@1.0.0-rc.1 next
npm dist-tag add @noctcore/auth-nextjs@1.0.0-rc.1 next
```

If you would rather not move tags by hand, enter pre mode with `bun run changeset pre enter next`
instead: the versions become `1.0.0-next.0` and so on, and the dist-tag is `next` with no extra step.

To ship 1.0.0 after the soak:

```sh
bun run changeset pre exit         # commit the change to pre.json
```

The next Version Packages PR then produces `1.0.0` and publishes it as `latest`.

## Checks before a release

`bun run check:package` (publint and arethetypeswrong) and `bun run release:dry-run` (build, then
`npm publish --dry-run` per package) show what would be published. The packages ship only `dist`,
`README.md` and, for `@noctcore/auth-prisma`, the `prisma` schema folder (for `@noctcore/auth-drizzle`, the `migrations` folder).
