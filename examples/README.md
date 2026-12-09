# Kits

Each folder here is a kit: a whole app on `@noctcore/auth` that a user copies out with `npx degit noctcore/auth/examples/<directory> my-app` and runs on its own. The kits are listed in [`kits.json`](./kits.json). `bun scripts/check-kits.ts` keeps them in one shape, and CI runs it on every change under `examples/` (the `examples-conformance` job, and `scripts/check-kits.test.ts` in the `test` job). This page is the template every kit README follows.

Inside a fresh checkout of the monorepo, run `bun install` once more after the first `bun run build` before running a kit script that invokes a workspace package's `bin` (such as `auth-drizzle-check-migrations` in `db:check`): Bun links a workspace `bin` only when its built target under `dist/` already exists at install time.

## Adding a kit

1. Name the folder `<framework>-<orm>` (the first kit keeps `basic`, because its degit URL is already public; the NestJS kit moved to `nestjs-drizzle` when it moved to Drizzle, and the Next.js kit to `nextjs-prisma` when a Drizzle one joined it, and a release tag before each move still has `examples/nestjs` or `examples/nextjs`). The package in it is private and named `@noctcore/example-<directory>`.
2. Add an entry to `kits.json`:
   - `name`: what the docs call it, such as `Next.js`;
   - `directory`: the folder name;
   - `adapter`: the adapter package it uses (`@noctcore/auth` for a plain Node server);
   - `stores`: the store packages it uses;
   - `docsPage`: the guide it belongs to, as a path under `site/src/content/docs` without the extension, such as `build/nextjs`; the guide ends with the kit's "Starter kit" callout;
   - `firstRelease`: the first release version that holds this kit as a standalone copy, such as `0.15.2` (no leading `v`).
3. Put the kit in the "Pick your stack" page (`site/src/content/docs/start/choose-a-stack.mdx`): link `https://github.com/noctcore/auth/tree/main/examples/<directory>` in the Kit column of the row of its guide.
4. Give the kit a `.env.example` and a `package.json` whose `@noctcore/*` ranges are `^<current version>` (no `workspace:`), and keep every import inside the kit's folder: a copy gets nothing else.
5. Write the README from the template below, then run `bun scripts/check-kits.ts --write` to fill the stack table, header line and tag copy sentence, and `bun scripts/check-kits.ts` to see what is left.

The version-packages script runs `bun scripts/check-kits.ts --write` after the versions change, so the Version Packages PR carries the new "Tested against" line and stack tables.

The docs show kit code by region, never by copy: a `// #region name` and `// #endregion name` pair (in the file's own comment syntax) marks the lines a guide embeds with `<KitCode>`. Renaming or deleting a marker breaks that guide's build, so search `site/src/content/docs` for the file first. How to add a region and embed it: "Kit code in a guide" in [`site/src/components/docs/README.md`](../site/src/components/docs/README.md).

## The template

Copy this, replace what is in angle brackets, and keep every heading, in this order. Extra material goes under a `###` heading inside the section it belongs to, never a new `##`.

````md
# Example: <framework> with <orm> and <stores>

<One line: what the kit is and the one thing it shows best.>

> Tested against @noctcore/auth 0.0.0 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

<The rules block: copy it, markers included, from skills/noctcore-auth/SKILL.md (between the noctcore-auth-rules comments). A test in site/scripts fails when a kit README's copy differs.>

## Stack

<!-- kit-stack:start -->
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/<directory> my-app
cd my-app
```

<Keep this sentence about releases, with the directory and firstRelease filled in:> The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/<directory>#v<version> my-app`. A tag copy works from v<firstRelease> on.

## Run it in under 5 minutes

```sh
cp .env.example .env
<the services, the install, the schema, the start command>
```

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| <what the kit does> | `src/<file>` | [<page title>](https://noctcore.github.io/auth/<section>/<page>/) |

## Walkthrough

1. `src/<file>`: <what it wires>. Stops: <the attack>, in the words of its Learn page ([Learn: <Title>](https://noctcore.github.io/auth/learn/<page>/)).
2. ... six to ten entries in all.

## Make it yours

<What to replace, what to keep, and what to set for production.>

## Tests and updating

<How to run the tests (`npm test`, the integration suite), and how to move the kit to a newer version.>
````

What the checker holds each part to:

- **Header:** the first line is `# <title>`, the next paragraph is the one-line promise, and the quote line says `Tested against @noctcore/auth X.Y.Z in CI.` with `X.Y.Z` the current version, plus a report-a-problem link to the repository's issue form.
- **Stack:** the table between the two comments is generated from the kit's `package.json` (Node.js from `engines`, then every dependency and dev dependency except `@types/*`); edit `package.json` and run `--write`, never the table.
- **Get it:** has the degit command for the kit's directory and the sentence `A tag copy works from v<firstRelease> on.` matching `firstRelease` in `kits.json`.
- **Run it in under 5 minutes:** a `sh` block that copies `.env.example`. If it takes longer than five minutes on a fresh machine, shorten it.
- **What it shows:** a table with the columns Feature, File and Docs page; each file exists in the kit and each docs page is a link to a page the site has.
- **Walkthrough:** six to ten numbered entries. Each starts with a file of the kit in backticks, says what it wires, says `Stops:` and the attack, and links the Learn page for it. Say only what the code and tests prove, and name the exceptions.
- **Make it yours** and **Tests and updating:** not empty; the second names `npm test`.

Every link to the site must point at a page that exists and, when it has a `#fragment`, at a heading of that page (the checker mirrors the ids Starlight gives headings). `bun run --filter '@noctcore/auth-docs' docs:build` checks the site's own pages, never the kit READMEs.

The stack table's versions are the one thing the required `test` job does not compare with `package.json`, because Dependabot's weekly PRs move the pinned dependencies between releases. `examples-conformance` and `bun run check:kits` compare them, and `bun scripts/check-kits.ts --write` brings a README back in step; the Version Packages PR gets this from the `version-packages` script. A Dependabot PR that bumps a kit's dependencies shows `examples-conformance` red until `--write` is run on it.
