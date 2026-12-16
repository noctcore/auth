/**
 * Keeps every kit under examples/ in one shape. A kit is a folder a user copies
 * out with `npx degit noctcore/auth/examples/<directory>`; the template its
 * README follows is in examples/README.md, and examples/kits.json lists the
 * kits. This script fails, with a message that says what to change, when:
 *
 * - examples/kits.json and the folders under examples/ disagree, an entry
 *   lacks a field, or its adapter, stores or docs page are not what the kit
 *   depends on or the site has;
 * - package.json has a `workspace:` range, an `@noctcore/*` range that is not
 *   `^<current version>`, or a package name other than `@noctcore/example-<directory>`;
 * - a file of the kit points outside the kit's folder (a `../..` import);
 * - there is no `.env.example`;
 * - the README is missing a heading of the template, has the headings out of
 *   order, or has an entry that lacks its file, its attack or its Learn link;
 * - the README's stack table or "Tested against" line is out of sync with
 *   package.json and the current version (`--write` regenerates both);
 * - the "Pick your stack" page does not list the kit beside its guide.
 *
 *   bun scripts/check-kits.ts           check every kit
 *   bun scripts/check-kits.ts --write   regenerate the stack table and the
 *                                       "Tested against" line of every README
 *                                       (the version-packages script calls this)
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exampleNames, kitFiles, manifestProblems, outsideReferences } from './export-example.js';
import { publishedPackages, type PackageManifest } from './package-tarballs.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const DOCS = join(ROOT, 'site/src/content/docs');
const MATRIX_PAGE = 'start/choose-a-stack';
const SITE_ORIGIN = 'https://noctcore.github.io/auth';
const KIT_TREE = 'https://github.com/noctcore/auth/tree/main/examples';

/** The `##` headings of a kit README, in order. */
export const README_HEADINGS = [
  'Stack',
  'Get it',
  'Run it in under 5 minutes',
  'What it shows',
  'Walkthrough',
  'Make it yours',
  'Tests and updating',
] as const;

export const WALKTHROUGH_MIN = 6;
export const WALKTHROUGH_MAX = 10;

const STACK_START = '<!-- kit-stack:start -->';
const STACK_END = '<!-- kit-stack:end -->';
const TESTED_AGAINST = /^> Tested against @noctcore\/auth (\S+) in CI\./mu;
const REPORT_LINK = /\]\(https:\/\/github\.com\/noctcore\/auth\/issues\/new[^)\s]*\)/u;
const FIRST_RELEASE = /^\d+\.\d+\.\d+(?:-[\da-zA-Z.-]+)?$/u;
const TAG_COPY_SENTENCE = /A tag copy works (?:(?!\r?\n\r?\n)[\s\S])*?\.(?=\s|$)/u;
const RETIRED_TAG_COPY = /\bfirst\s+release\s+after\s+0\.15\.0\b/u;

const URL_IN_TEXT = /https:\/\/[^\s)>"']+/gu;
const DOC_SECTIONS = new Set(['learn', 'build', 'start', 'reference', 'security']);

export interface Kit {
  readonly name: string;
  readonly directory: string;
  readonly adapter: string;
  readonly stores: readonly string[];
  /** The guide the kit belongs to, as a site path without the base, e.g. `build/node-server`. */
  readonly docsPage: string;
  /** The first release version (without a leading `v`) that holds this kit as a standalone copy. */
  readonly firstRelease: string;
}

export interface KitPackage {
  readonly name?: string;
  readonly engines?: { readonly node?: string };
  readonly scripts?: Record<string, string>;
  readonly dependencies?: Record<string, string>;
  readonly devDependencies?: Record<string, string>;
  readonly peerDependencies?: Record<string, string>;
  readonly optionalDependencies?: Record<string, string>;
  readonly overrides?: Record<string, string>;
}

/** What a README check needs to know about the kit and the site, so it can run on text alone. */
export interface KitContext {
  readonly kit: Kit;
  readonly manifest: KitPackage;
  /** The version of @noctcore/auth the README must say it was tested against. */
  readonly version: string;
  /** Files of the kit as a copy gets them, relative to the kit's folder. */
  readonly files: readonly string[];
  /** The source of a site page, as `learn/csrf`, or undefined when the site has none. */
  readonly pageText: (page: string) => string | undefined;
  /** Whether the stack table's versions must match package.json (default true). */
  readonly stackVersions?: boolean;
}

// The generated parts -------------------------------------------------------

/** The stack table: Node.js and every dependency and dev dependency but `@types/*`, from package.json. */
export function stackTable(manifest: KitPackage): string {
  const rows: [string, string][] = [];

  if (manifest.engines?.node) rows.push(['Node.js', manifest.engines.node]);

  const all = { ...manifest.dependencies, ...manifest.devDependencies };

  for (const name of Object.keys(all).sort())
    if (!name.startsWith('@types/')) rows.push([name, all[name] ?? '']);

  return [
    '| Package | Version |',
    '| --- | --- |',
    ...rows.map(([name, version]) => `| ${name} | ${version} |`),
  ].join('\n');
}

/** The header line under the promise: the tested-against version and the report link. */
export function headerLine(version: string): string {
  return `> Tested against @noctcore/auth ${version} in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)`;
}

/** The tag-copy sentence in "## Get it" for a kit's first standalone release. */
export function tagCopySentence(firstRelease: string): string {
  return `A tag copy works from v${firstRelease} on.`;
}

/**
 * The README with its stack table, header line and (when `firstRelease` is
 * given) "## Get it" tag-copy sentence regenerated, or as it was when there is
 * nothing to replace.
 */
export function syncReadme(
  readme: string,
  manifest: KitPackage,
  version: string,
  firstRelease?: string,
): string {
  const start = readme.indexOf(STACK_START);
  const end = readme.indexOf(STACK_END);
  let next = readme.replace(/^> Tested against @noctcore\/auth .*$/mu, () => headerLine(version));

  if (start !== -1 && end > start)
    next = `${next.slice(0, next.indexOf(STACK_START) + STACK_START.length)}\n${stackTable(manifest)}\n${next.slice(next.indexOf(STACK_END))}`;

  if (firstRelease !== undefined) {
    const getItStart = next.search(/^##\s+Get it\s*$/mu);

    if (getItStart !== -1) {
      const rest = next.slice(getItStart);
      const nextHeading = rest.slice(1).search(/^##\s+/mu);
      const getItEnd = nextHeading === -1 ? next.length : getItStart + 1 + nextHeading;

      const updated = next
        .slice(getItStart, getItEnd)
        .replace(TAG_COPY_SENTENCE, () => tagCopySentence(firstRelease));

      next = `${next.slice(0, getItStart)}${updated}${next.slice(getItEnd)}`;
    }
  }

  return next;
}

// README parsing ------------------------------------------------------------

/** The lines outside fenced code blocks, with their index in the text. */
function proseLines(text: string): { line: string; index: number }[] {
  let fenced = false;
  const out: { line: string; index: number }[] = [];

  text.split(/\r?\n/u).forEach((line, index) => {
    if (/^\s*(?:```|~~~)/u.test(line)) fenced = !fenced;
    else if (!fenced) out.push({ line, index });
  });

  return out;
}

/** The body of each `##` section of the README, by heading, and the headings in order. */
function sections(readme: string): { headings: string[]; bodies: Map<string, string> } {
  const lines = readme.split(/\r?\n/u);
  const headings: string[] = [];
  const bodies = new Map<string, string[]>();

  const heads = new Map(
    proseLines(readme)
      .map(({ line, index }) => [index, /^##\s+(.+?)\s*$/u.exec(line)?.[1]] as const)
      .filter((entry): entry is readonly [number, string] => entry[1] !== undefined),
  );

  let current: string | undefined;

  lines.forEach((line, index) => {
    const heading = heads.get(index);

    if (heading !== undefined) {
      headings.push(heading);
      current = heading;
      bodies.set(heading, []);
    } else if (current !== undefined) bodies.get(current)?.push(line);
  });

  return { headings, bodies: new Map([...bodies].map(([key, value]) => [key, value.join('\n')])) };
}

interface DocLink {
  readonly page: string;
  readonly fragment: string;
}

/** The ids Starlight gives a page's headings: lowercased, punctuation dropped, spaces to hyphens, repeats numbered. */
export function headingIds(source: string): Set<string> {
  const ids = new Set<string>();
  const seen = new Map<string, number>();

  for (const { line } of proseLines(source)) {
    const match = /^#{1,6}\s+(.+?)\s*#*\s*$/u.exec(line);

    if (!match) continue;

    const slug = (match[1] ?? '')
      .replace(/!?\[([^\]]*)\]\([^)]*\)/gu, '$1')
      .replace(/[`*]/gu, '')
      .trim()
      .toLowerCase()
      .replace(/[^\p{L}\p{M}\p{N}_ -]/gu, '')
      .replace(/ /gu, '-');

    const count = seen.get(slug) ?? 0;

    seen.set(slug, count + 1);
    ids.add(count === 0 ? slug : `${slug}-${count}`);
  }

  return ids;
}

/** The links a text makes to the published site, and the https URLs in it that cannot be parsed. */
function siteLinks(text: string): { links: DocLink[]; malformed: string[] } {
  const links: DocLink[] = [];
  const malformed: string[] = [];

  for (const [candidate] of text.matchAll(URL_IN_TEXT)) {
    let url: URL;

    try {
      url = new URL(candidate);
    } catch {
      malformed.push(candidate);
      continue;
    }

    const [, base, section = '', slug = ''] = url.pathname.split('/');

    if (
      url.host === 'noctcore.github.io' &&
      base === 'auth' &&
      DOC_SECTIONS.has(section) &&
      slug !== ''
    )
      links.push({ page: `${section}/${slug}`, fragment: decodeURIComponent(url.hash.slice(1)) });
  }

  return { links, malformed };
}

/** The site pages a text links to, as `learn/csrf`. */
function docLinks(text: string): string[] {
  return siteLinks(text).links.map(({ page }) => page);
}

/** Each linked site page or heading that does not exist, and each URL that is not one, as a message. */
function brokenLinks(text: string, context: KitContext, where: string): string[] {
  const { links, malformed } = siteLinks(text);

  const problems = malformed.map((url) => `${where}: "${url}" is not a valid URL`);

  for (const { page, fragment } of links) {
    const source = context.pageText(page);

    if (source === undefined)
      problems.push(
        `${where}: ${SITE_ORIGIN}/${page}/ is not a page of the site (site/src/content/docs/${page}.md or .mdx)`,
      );
    else if (fragment !== '' && fragment !== '_top' && !headingIds(source).has(fragment))
      problems.push(
        `${where}: ${SITE_ORIGIN}/${page}/#${fragment} names no heading of that page (site/src/content/docs/${page})`,
      );
  }

  return problems;
}

/** The package names in a stack table, in order. */
function stackNames(table: string): string[] {
  return tableRows(table)
    .slice(1)
    .map((cells) => cells[0] ?? '');
}

/** Table rows (cells trimmed) of the first table in a section, header row first, separator dropped. */
function tableRows(body: string): string[][] {
  return body
    .split('\n')
    .filter((line) => line.trimStart().startsWith('|'))
    .map((line) =>
      line
        .trim()
        .replace(/^\||\|$/gu, '')
        .split('|')
        .map((cell) => cell.trim()),
    )
    .filter((cells) => !cells.every((cell) => /^:?-{3,}:?$/u.test(cell)));
}

/** The numbered entries of a section: each starts at `N. ` and runs to the next one. */
function entries(body: string): string[] {
  const found: string[] = [];

  for (const line of body.split('\n')) {
    if (/^\d+\.\s/u.test(line)) found.push(line);
    else if (found.length > 0 && /^\s+\S/u.test(line))
      found[found.length - 1] = `${found[found.length - 1]} ${line.trim()}`;
  }

  return found;
}

/** The file a cell or entry starts with, in backticks, when the kit does not have it. */
function missingFile(cell: string, files: readonly string[]): string | undefined {
  const file = /^\s*(?:\d+\.\s+)?`([^`\s]+)`/u.exec(cell)?.[1];

  if (file === undefined) return '(none: start with the file in backticks)';

  return files.includes(file) ? undefined : file;
}

// The checks ----------------------------------------------------------------

/** Problems with the README's shape: headings, header line, stack table, and each section's content. */
export function readmeProblems(readme: string, context: KitContext): string[] {
  const { kit, manifest, version, files } = context;
  const problems: string[] = [];
  const add = (message: string) => problems.push(`README.md: ${message}`);
  const { headings, bodies } = sections(readme);
  const lines = readme.split(/\r?\n/u);
  const first = proseLines(readme).find(({ line }) => line.trim() !== '');

  if (!first || !/^#\s+\S/u.test(first.line))
    add('start with a "# <title>" line (see examples/README.md)');

  const afterTitle = lines.slice((first?.index ?? 0) + 1).filter((line) => line.trim() !== '');

  if (!afterTitle[0] || /^(?:#|>|\||[-*]\s|\d+\.\s|```)/u.test(afterTitle[0]))
    add('put the one-line promise directly under the title');

  // The header line is the paragraph right under the promise.
  const headerText = afterTitle[1] ?? '';
  const header = TESTED_AGAINST.exec(headerText);

  if (!header) add(`the line under the promise must be the header line: ${headerLine(version)}`);
  else if (header[1] !== version)
    add(
      `"Tested against @noctcore/auth ${header[1]}" but the current version is ${version}: run \`bun scripts/check-kits.ts --write\``,
    );

  if (header && !REPORT_LINK.test(headerText))
    add(
      'add a "[Report a problem](https://github.com/noctcore/auth/issues/new?...)" link to the header line',
    );

  for (const heading of README_HEADINGS)
    if (!headings.includes(heading)) add(`missing the "## ${heading}" heading`);

  const known = headings.filter((heading) =>
    (README_HEADINGS as readonly string[]).includes(heading),
  );

  const expected = README_HEADINGS.filter((heading) => known.includes(heading));

  if (known.join('|') !== expected.join('|'))
    add(`the "##" headings are out of order: expected ${README_HEADINGS.join(', ')}`);

  for (const heading of headings)
    if (!(README_HEADINGS as readonly string[]).includes(heading))
      add(
        `"## ${heading}" is not in the template: make it a "###" under the section it belongs to`,
      );

  problems.push(...brokenLinks(readme, context, 'README.md'));

  // Stack ------------------------------------------------------------------
  const stack = bodies.get('Stack');

  if (stack !== undefined) {
    const start = stack.indexOf(STACK_START);
    const end = stack.indexOf(STACK_END);

    if (start === -1 || end <= start)
      add(
        `"## Stack" needs ${STACK_START} and ${STACK_END} around the table: run \`bun scripts/check-kits.ts --write\` after adding them`,
      );
    else {
      const table = stack.slice(start + STACK_START.length, end).trim();

      if (context.stackVersions !== false) {
        if (table !== stackTable(manifest))
          add(
            'the stack table does not match package.json: run `bun scripts/check-kits.ts --write`',
          );
      } else {
        const have = stackNames(table);
        const want = stackNames(stackTable(manifest));
        const missing = want.filter((name) => !have.includes(name));
        const invented = have.filter((name) => !want.includes(name));

        if (missing.length > 0 || invented.length > 0)
          add(
            `the stack table's packages do not match package.json (missing: ${missing.join(', ') || 'none'}; not in package.json: ${invented.join(', ') || 'none'}): run \`bun scripts/check-kits.ts --write\``,
          );
      }
    }
  }

  // Get it -----------------------------------------------------------------
  const getIt = bodies.get('Get it');

  if (getIt !== undefined) {
    if (!getIt.includes(`npx degit noctcore/auth/examples/${kit.directory} my-app`))
      add(
        `"## Get it" needs the line \`npx degit noctcore/auth/examples/${kit.directory} my-app\``,
      );

    if (!getIt.replace(/\s+/gu, ' ').includes(`A tag copy works from v${kit.firstRelease} on`))
      add(
        `"## Get it" must keep the sentence "${tagCopySentence(kit.firstRelease)}": run \`bun scripts/check-kits.ts --write\``,
      );
  }

  // Run it -----------------------------------------------------------------
  const run = bodies.get('Run it in under 5 minutes');

  if (run !== undefined && !/```(?:sh|bash)\n[\s\S]*\.env\.example[\s\S]*```/u.test(run))
    add(
      '"## Run it in under 5 minutes" needs a ```sh block that copies .env.example and starts the kit',
    );

  // What it shows ----------------------------------------------------------
  const shows = bodies.get('What it shows');

  if (shows !== undefined) {
    const [head, ...rows] = tableRows(shows);

    if (head?.join('|') !== 'Feature|File|Docs page')
      add('"## What it shows" needs a table with the columns Feature, File, Docs page');
    else if (rows.length === 0) add('"## What it shows" has no rows');

    for (const row of rows) {
      const missing = missingFile(row[1] ?? '', files);

      if (missing !== undefined)
        add(`"What it shows" row "${row[0] ?? ''}": file ${missing} is not in the kit`);

      if (docLinks(row[2] ?? '').length === 0)
        add(
          `"What it shows" row "${row[0] ?? ''}": the Docs page cell needs a link to ${SITE_ORIGIN}/...`,
        );
    }
  }

  // Walkthrough ------------------------------------------------------------
  const walkthrough = bodies.get('Walkthrough');

  if (walkthrough !== undefined) {
    const items = entries(walkthrough);

    if (items.length < WALKTHROUGH_MIN || items.length > WALKTHROUGH_MAX)
      add(
        `"## Walkthrough" has ${items.length} entries: write ${WALKTHROUGH_MIN} to ${WALKTHROUGH_MAX} numbered entries`,
      );

    items.forEach((item, index) => {
      const label = `Walkthrough entry ${index + 1}`;
      const missing = missingFile(item, files);

      if (missing !== undefined)
        add(`${label}: starts with a file in backticks that is not in the kit (${missing})`);

      if (!item.includes('Stops:')) add(`${label}: say the attack it stops after "Stops:"`);

      if (!docLinks(item).some((page) => page.startsWith('learn/')))
        add(`${label}: link the Learn page, as [Learn: CSRF](${SITE_ORIGIN}/learn/csrf/)`);
    });
  }

  // The last two -----------------------------------------------------------
  for (const heading of ['Make it yours', 'Tests and updating'])
    if (bodies.has(heading) && (bodies.get(heading) ?? '').trim() === '')
      add(`"## ${heading}" is empty`);

  const tests = bodies.get('Tests and updating');

  if (tests !== undefined && !tests.includes('npm test'))
    add('"## Tests and updating" needs to say how to run the tests (`npm test`)');

  return problems;
}

const DEPENDENCY_FIELDS = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
  'overrides',
] as const;

/** Problems with package.json: `workspace:` ranges, `@noctcore/*` ranges, the package name. */
export function packageProblems(
  kit: Kit,
  manifest: KitPackage,
  packages: readonly PackageManifest[],
): string[] {
  const problems: string[] = [];

  for (const field of DEPENDENCY_FIELDS)
    for (const [name, range] of Object.entries(manifest[field] ?? {}))
      if (typeof range === 'string' && range.startsWith('workspace:'))
        problems.push(
          `package.json ${field}: ${name} is "${range}", which installs nowhere outside the workspace: use a published version`,
        );

  problems.push(
    ...manifestProblems(manifest as Parameters<typeof manifestProblems>[0], packages)
      .filter((problem) => !problem.includes('"workspace:'))
      .map((problem) => `package.json ${problem}`),
  );

  const expected = `@noctcore/example-${kit.directory}`;

  if (manifest.name !== expected)
    problems.push(`package.json name is "${manifest.name ?? ''}", expected "${expected}"`);

  const allDependencies = {
    ...manifest.optionalDependencies,
    ...manifest.peerDependencies,
    ...manifest.devDependencies,
    ...manifest.dependencies,
  };

  if (
    '@noctcore/auth-drizzle' in allDependencies &&
    (typeof manifest.scripts?.['db:check'] !== 'string' ||
      manifest.scripts['db:check'].trim() === '')
  )
    problems.push(
      'package.json scripts: a kit depending on @noctcore/auth-drizzle must declare a "db:check" script',
    );

  return problems;
}

/** The packages a kit can pull Playwright in through; one version across them all. */
const PLAYWRIGHT_PACKAGES = ['@playwright/test', 'playwright'] as const;

/**
 * Problems with the kits' Playwright versions. The `integration` job in
 * ci.yml installs the browser system libraries once, from one kit, for all of
 * them, so every kit that declares `@playwright/test` or `playwright` must pin one
 * version, written the same way (the ranges are compared as written).
 */
export function playwrightVersionProblems(manifests: ReadonlyMap<string, KitPackage>): string[] {
  const versions = new Map<string, string[]>();

  for (const [directory, manifest] of manifests) {
    const declared = { ...manifest.dependencies, ...manifest.devDependencies };

    for (const name of PLAYWRIGHT_PACKAGES) {
      const range = declared[name];

      if (range !== undefined)
        versions.set(range, [...(versions.get(range) ?? []), `${directory} ${name}`]);
    }
  }

  if (versions.size <= 1) return [];

  const found = [...versions].map(([range, kits]) => `${range} (${kits.join(', ')})`).join('; ');

  return [
    `examples/*/package.json: kits pin different Playwright versions: ${found}. The integration job installs the browser system libraries once for all of them, so use one version`,
  ];
}

/** Problems with the kits.json entries against the folders and the kits' dependencies. */
export function manifestEntryProblems(
  kits: readonly Kit[],
  directories: readonly string[],
  manifests: ReadonlyMap<string, KitPackage>,
  pageExists: (page: string) => boolean,
): string[] {
  const problems: string[] = [];
  const names = new Set<string>();

  for (const directory of directories)
    if (!kits.some((kit) => kit.directory === directory))
      problems.push(`examples/${directory} is not in examples/kits.json: add an entry for it`);

  for (const kit of kits) {
    const at = `examples/kits.json "${kit.directory}"`;

    for (const field of ['name', 'directory', 'adapter', 'docsPage'] as const)
      if (typeof kit[field] !== 'string' || kit[field] === '')
        problems.push(`${at}: "${field}" must be a non-empty string`);

    if (typeof kit.firstRelease !== 'string' || !FIRST_RELEASE.test(kit.firstRelease))
      problems.push(
        `${at}: "firstRelease" must be a release version without a leading "v" (e.g. "0.15.2")`,
      );

    if (!Array.isArray(kit.stores) || kit.stores.length === 0)
      problems.push(`${at}: "stores" must list the store packages the kit uses`);

    if (names.has(kit.name)) problems.push(`${at}: the name "${kit.name}" is used twice`);

    names.add(kit.name);

    if (!directories.includes(kit.directory)) {
      problems.push(`${at}: there is no folder examples/${kit.directory}`);
      continue;
    }

    const manifest = manifests.get(kit.directory);
    const dependencies = { ...manifest?.dependencies, ...manifest?.devDependencies };

    for (const name of [kit.adapter, ...(kit.stores ?? [])])
      if (!(name in dependencies))
        problems.push(
          `${at}: lists ${name}, which examples/${kit.directory}/package.json does not depend on`,
        );

    if (!pageExists(kit.docsPage))
      problems.push(`${at}: docsPage "${kit.docsPage}" is not a page under site/src/content/docs`);
  }

  return problems;
}

/** Problems with the "Pick your stack" page: each kit must sit in the row of its guide, and no unknown kit may be linked. */
export function matrixProblems(mdx: string, kits: readonly Kit[]): string[] {
  const rows = mdx.split('\n').filter((line) => line.trimStart().startsWith('|'));
  const problems: string[] = [];

  for (const kit of kits) {
    const link = `${KIT_TREE}/${kit.directory})`;
    const guide = `/auth/${kit.docsPage}/`;

    if (!rows.some((row) => row.includes(link)))
      problems.push(
        `site/src/content/docs/${MATRIX_PAGE}.mdx: no row links the ${kit.name} kit: add [${kit.directory}](${KIT_TREE}/${kit.directory}) to the row of ${guide}`,
      );
    else if (!rows.some((row) => row.includes(link) && row.includes(guide)))
      problems.push(
        `site/src/content/docs/${MATRIX_PAGE}.mdx: the ${kit.name} kit is not in the row of its guide ${guide}`,
      );
  }

  for (const match of mdx.matchAll(/examples\/([\w-]+)\)/gu))
    if (!kits.some((kit) => kit.directory === match[1]))
      problems.push(
        `site/src/content/docs/${MATRIX_PAGE}.mdx links examples/${match[1] ?? ''}, which is not in examples/kits.json`,
      );

  if (RETIRED_TAG_COPY.test(mdx))
    problems.push(
      `site/src/content/docs/${MATRIX_PAGE}.mdx still claims every kit works from the first release after 0.15.0: point readers at each kit's README for its first release tag`,
    );

  return problems;
}

/** Problems with the repository's root README.md tag-copy guidance. */
export function rootReadmeProblems(readme: string): string[] {
  if (RETIRED_TAG_COPY.test(readme))
    return [
      "README.md still claims every kit works from the first release after 0.15.0: point readers at each kit's README for its first release tag",
    ];

  return [];
}

/** Problems with a kit's guide when it shows a prose release-tag degit command. */
export function guideProblems(kit: Kit, mdx: string): string[] {
  const degitTag = `npx degit noctcore/auth/examples/${kit.directory}#v`;

  if (!mdx.includes(degitTag)) return [];

  if (!mdx.replace(/\s+/gu, ' ').includes(`A tag copy works from v${kit.firstRelease} on`))
    return [
      `site/src/content/docs/${kit.docsPage}.mdx: shows a tag copy for examples/${kit.directory} without "${tagCopySentence(kit.firstRelease)}"`,
    ];

  return [];
}

// The tree --------------------------------------------------------------------

function sitePageText(page: string): string | undefined {
  return readOptional(join(DOCS, `${page}.mdx`)) ?? readOptional(join(DOCS, `${page}.md`));
}

const sitePageExists = (page: string): boolean => sitePageText(page) !== undefined;

/** The file's text, or undefined when there is none. */
function readOptional(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

export function readKits(): Kit[] {
  return readJson<{ kits: Kit[] }>(join(ROOT, 'examples/kits.json')).kits;
}

function currentVersion(): string {
  const core = publishedPackages().find(({ manifest }) => manifest.name === '@noctcore/auth');

  if (!core) throw new Error('packages/auth is not a published package');

  return core.manifest.version;
}

/** Every problem in one kit's folder: package.json, imports, `.env.example` and the README. */
export function kitProblems(
  kit: Kit,
  root: string,
  files: readonly string[],
  site: {
    readonly version: string;
    readonly packages: readonly PackageManifest[];
    readonly pageText: (page: string) => string | undefined;
    readonly stackVersions?: boolean;
  },
): string[] {
  const manifest = readJson<KitPackage>(join(root, 'package.json'));
  const problems = packageProblems(kit, manifest, site.packages);

  problems.push(
    ...outsideReferences(root, files).map(
      (reference) => `points outside the kit's folder, which a copy does not have: ${reference}`,
    ),
  );

  if (!files.includes('.env.example'))
    problems.push('.env.example is missing: a copy needs it to run');

  if (!files.includes('README.md'))
    problems.push('README.md is missing: copy the template from examples/README.md');
  else
    problems.push(
      ...readmeProblems(readFileSync(join(root, 'README.md'), 'utf8'), {
        kit,
        manifest,
        version: site.version,
        files,
        pageText: site.pageText,
        ...(site.stackVersions === undefined ? {} : { stackVersions: site.stackVersions }),
      }),
    );

  return problems;
}

/**
 * Every problem in the working tree, or none. With `stackVersions: false` the
 * stack tables' versions are not compared with package.json (Dependabot bumps
 * them between releases); everything else is.
 */
export function checkTree(options: { readonly stackVersions?: boolean } = {}): string[] {
  const kits = readKits();
  const directories = exampleNames();
  const version = currentVersion();
  const packages = publishedPackages().map(({ manifest }) => manifest);
  const manifests = new Map<string, KitPackage>();

  for (const directory of directories)
    manifests.set(
      directory,
      readJson<KitPackage>(join(ROOT, 'examples', directory, 'package.json')),
    );

  const problems = manifestEntryProblems(kits, directories, manifests, sitePageExists);

  problems.push(...playwrightVersionProblems(manifests));

  for (const kit of kits) {
    if (!directories.includes(kit.directory)) continue;

    problems.push(
      ...kitProblems(kit, join(ROOT, 'examples', kit.directory), kitFiles(kit.directory), {
        version,
        packages,
        pageText: sitePageText,
        ...(options.stackVersions === undefined ? {} : { stackVersions: options.stackVersions }),
      }).map((problem) => `examples/${kit.directory}: ${problem}`),
    );

    const guide = sitePageText(kit.docsPage);

    if (guide !== undefined) problems.push(...guideProblems(kit, guide));
  }

  const matrix = join(DOCS, `${MATRIX_PAGE}.mdx`);

  problems.push(...matrixProblems(readFileSync(matrix, 'utf8'), kits));
  problems.push(...rootReadmeProblems(readFileSync(join(ROOT, 'README.md'), 'utf8')));

  return problems;
}

/** Regenerates the stack table, header line and tag-copy sentence of every kit README. Returns the folders it changed. */
export function writeTree(): string[] {
  const version = currentVersion();
  const changed: string[] = [];

  for (const kit of readKits()) {
    const root = join(ROOT, 'examples', kit.directory);
    const readme = join(root, 'README.md');

    const before = readOptional(readme);

    if (before === undefined) continue;

    const after = syncReadme(
      before,
      readJson<KitPackage>(join(root, 'package.json')),
      version,
      kit.firstRelease,
    );

    if (after !== before) {
      writeFileSync(readme, after);
      changed.push(`examples/${kit.directory}/README.md`);
    }
  }

  return changed;
}

function main(argv: readonly string[]): void {
  if (argv.includes('--write')) {
    const changed = writeTree();

    process.stdout.write(
      changed.length === 0
        ? 'check-kits: every README is already in sync\n'
        : `check-kits: updated ${changed.join(', ')}\n`,
    );

    return;
  }

  const problems = checkTree();

  if (problems.length > 0) {
    process.stderr.write(
      `check-kits: ${problems.length} problem(s), template in examples/README.md:\n  - ${problems.join('\n  - ')}\n`,
    );

    process.exit(1);
  }

  process.stdout.write(`check-kits: ${readKits().length} kits conform\n`);
}

if (import.meta.main) main(process.argv.slice(2));
