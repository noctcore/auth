/**
 * Checks kit code in the docs without building the site (the build fails on
 * the same problems, later): every region marker in every kit file under
 * examples/, every <KitCode> on a docs page, and the "Starter kit" callout
 * that ends the guide of each kit in examples/kits.json. The site's
 * `typecheck` script runs it after the snippet compile, and
 * kit-code.test.ts runs the same checks.
 *
 *   bun scripts/check-kit-code.ts
 */
import { readdirSync, readFileSync } from 'node:fs';
import { extname, join, relative, sep } from 'node:path';
import { kitExcerpt, parseRegions, readKits, repoRoot, type TagLookup } from '../src/kit-code';

const SKIP = new Set(['node_modules', 'generated', 'dist', 'test-results', 'playwright-report']);
const TEXT = new Set(['.ts', '.tsx', '.js', '.mjs', '.sql', '.prisma', '.yml', '.yaml', '.html', '.css', '.md', '.sh']);

function walk(dir: string, keep: (file: string) => boolean, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;

    const path = join(dir, entry.name);

    if (entry.isDirectory()) walk(path, keep, out);
    else if (keep(path)) out.push(path);
  }

  return out;
}

const posix = (root: string, path: string) => relative(root, path).split(sep).join('/');

/** Every marker problem in the kit files. */
export function markerProblems(root: string = repoRoot()): string[] {
  const problems: string[] = [];

  for (const file of walk(join(root, 'examples'), (path) => TEXT.has(extname(path)))) {
    try {
      parseRegions(readFileSync(file, 'utf8'), posix(root, file));
    } catch (error) {
      problems.push((error as Error).message);
    }
  }

  return problems;
}

export interface Embed {
  readonly page: string;
  readonly kit: string;
  readonly file: string;
  readonly region?: string;
}

/** The value of one attribute of a component tag, or undefined. */
const attribute = (tag: string, name: string) =>
  new RegExp(`\\b${name}="([^"]*)"`, 'u').exec(tag)?.[1];

/** The docs pages, as `build/trpc.mdx`, with their source. */
export function docsPages(root: string = repoRoot()): { page: string; text: string }[] {
  const docs = join(root, 'site', 'src', 'content', 'docs');

  return walk(docs, (path) => /\.mdx?$/u.test(path) && !path.includes(`${sep}reference${sep}api${sep}`)).map(
    (path) => ({ page: posix(docs, path), text: readFileSync(path, 'utf8') }),
  );
}

/** Every <KitCode> tag on a docs page. */
export function embeds(pages: readonly { page: string; text: string }[]): Embed[] {
  return pages.flatMap(({ page, text }) =>
    [...text.matchAll(/<KitCode\b[^>]*\/>/gu)].map(([tag]) => {
      const region = attribute(tag, 'region');

      return {
        page,
        kit: attribute(tag, 'kit') ?? '',
        file: attribute(tag, 'file') ?? '',
        ...(region === undefined ? {} : { region }),
      };
    }),
  );
}

/** Region checks need no release tag: every lookup answers yes, and git is never asked. */
const NO_TAGS: TagLookup = { hasTag: () => true, has: () => true };

/** Every <KitCode> that names a missing kit, file or region. */
export function embedProblems(root: string = repoRoot()): string[] {
  const problems: string[] = [];

  for (const embed of embeds(docsPages(root))) {
    try {
      kitExcerpt(embed, root, NO_TAGS);
    } catch (error) {
      problems.push(`site/src/content/docs/${embed.page}: ${(error as Error).message}`);
    }
  }

  return problems;
}

const STARTER = /\n## Starter kit\n\n<StarterKit kit="([^"]+)" \/>\n*$/u;

/** The guide of each kit must end with its callout, and no other page may carry one. */
export function starterProblems(root: string = repoRoot()): string[] {
  const kits = readKits(root);
  const problems: string[] = [];

  for (const { page, text } of docsPages(root)) {
    const slug = page.replace(/\.mdx?$/u, '');
    const kit = kits.find((entry) => entry.docsPage === slug);
    const callout = STARTER.exec(text)?.[1];
    const uses = (text.match(/<StarterKit\b/gu) ?? []).length;

    if (kit && callout !== kit.directory)
      problems.push(
        `site/src/content/docs/${page}: end the guide with "## Starter kit" and <StarterKit kit="${kit.directory}" />`,
      );
    else if (!kit && uses > 0)
      problems.push(
        `site/src/content/docs/${page}: <StarterKit> belongs only on a kit's guide (its docsPage in examples/kits.json)`,
      );
    else if (uses > 1) problems.push(`site/src/content/docs/${page}: one <StarterKit> per guide`);
  }

  return problems;
}

export function allProblems(root: string = repoRoot()): string[] {
  return [...markerProblems(root), ...embedProblems(root), ...starterProblems(root)];
}

if (import.meta.main) {
  const problems = allProblems();

  if (problems.length > 0) {
    process.stderr.write(`check-kit-code: ${problems.length} problem(s):\n  - ${problems.join('\n  - ')}\n`);
    process.exit(1);
  }

  process.stdout.write(`check-kit-code: ${embeds(docsPages()).length} kit excerpts resolve\n`);
}
