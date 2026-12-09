/**
 * Kit code in the docs: a guide shows a region of a starter kit file under
 * examples/, read from the file at build time, so the page and the kit have
 * one copy of the code. A region is marked in the kit file with a comment pair
 * in the file's own comment syntax:
 *
 *   // #region name          (.ts, .tsx, .js, .prisma)
 *   // #endregion name
 *   -- #region name          (.sql)
 *   # #region name           (.yml, .yaml, .env, .sh)
 *   /* #region name *\/      (.css)
 *   <!-- #region name -->    (.html, .md)
 *
 * Names are lowercase words joined by hyphens. Regions may nest, never
 * overlap, and the end marker repeats the name. Every marker line is dropped
 * from what the page shows, and the excerpt loses its common indentation.
 * A missing kit, file or region, and a marker that is malformed, unclosed,
 * unopened or used twice, throws: the docs build fails on it, and so do the
 * site tests (scripts/kit-code.test.ts), which check every kit file.
 *
 * The "View in kit" link names a git ref: the release tag `v<version>` of the
 * current @noctcore/auth version (the version the kits are tested against)
 * when that tag has the file, otherwise `main`, and the page says why: no
 * release has the kit yet (a new or renamed folder), or the file came after
 * the release. Git answers that from the checkout, so the build needs the
 * release tags (the docs workflow fetches them); without the tag every link
 * names `main` and the build prints a warning.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, extname, join, normalize, sep } from 'node:path';

export const REPO = 'https://github.com/noctcore/auth';

const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u;

/** A line that starts like a region marker, in any of the comment syntaxes. */
const MARKER_START = /^\s*(?:\/\/|--|#|\/\*|<!--)\s*#(region|endregion)\b(.*)$/u;

export class KitCodeError extends Error {
  override readonly name = 'KitCodeError';
}

export interface Region {
  /** Index of the `#region` line. */
  readonly open: number;
  /** Index of the `#endregion` line. */
  readonly close: number;
}

interface Marker {
  readonly kind: 'region' | 'endregion';
  readonly name: string;
}

/** The marker on a line, or null when the line is not one; throws on a malformed one. */
function markerOf(line: string, where: string): Marker | null {
  const match = MARKER_START.exec(line);

  if (!match) return null;

  const kind = match[1] as Marker['kind'];
  // The closing token of a block or HTML comment: `*/`, `-->` or the `--!>`
  // that HTML parsers also accept as the end of a comment.
  const rest = (match[2] ?? '').replace(/\s*(?:\*\/|--!?>)\s*$/u, '').trim();

  if (!NAME.test(rest))
    throw new KitCodeError(
      `${where}: "${line.trim()}" is not a region marker: write "#${kind} <name>", the name in lowercase words joined by hyphens`,
    );

  return { kind, name: rest };
}

/** Every region of a file by name, checked: no duplicate, unclosed, unopened or overlapping marker. */
export function parseRegions(text: string, file: string): Map<string, Region> {
  const lines = text.split(/\r?\n/u);
  const regions = new Map<string, Region>();
  const open: { name: string; line: number }[] = [];

  lines.forEach((line, index) => {
    const where = `${file}:${index + 1}`;
    const marker = markerOf(line, where);

    if (!marker) return;

    if (marker.kind === 'region') {
      if (regions.has(marker.name) || open.some((entry) => entry.name === marker.name))
        throw new KitCodeError(`${where}: region "${marker.name}" is marked twice in the file`);

      open.push({ name: marker.name, line: index });

      return;
    }

    const innermost = open.pop();

    if (!innermost)
      throw new KitCodeError(`${where}: "#endregion ${marker.name}" closes no open region`);

    if (innermost.name !== marker.name)
      throw new KitCodeError(
        `${where}: "#endregion ${marker.name}" closes region "${innermost.name}" (line ${innermost.line + 1}): regions nest, they do not overlap`,
      );

    regions.set(marker.name, { open: innermost.line, close: index });
  });

  const unclosed = open[0];

  if (unclosed)
    throw new KitCodeError(
      `${file}:${unclosed.line + 1}: region "${unclosed.name}" has no "#endregion ${unclosed.name}"`,
    );

  return regions;
}

/** Lines without their common indentation. */
function dedent(lines: readonly string[]): string[] {
  const indents = lines
    .filter((line) => line.trim() !== '')
    .map((line) => /^[ \t]*/u.exec(line)?.[0].length ?? 0);

  const common = indents.length === 0 ? 0 : Math.min(...indents);

  return lines.map((line) => line.slice(common));
}

/**
 * The code of one region (or of the whole file without `region`), with every
 * marker line dropped, the common indentation removed and blank lines trimmed
 * from both ends.
 */
export function extractRegion(text: string, file: string, region?: string): string {
  const regions = parseRegions(text, file);
  const lines = text.split(/\r?\n/u);
  let body: string[];

  if (region === undefined) body = lines;
  else {
    const found = regions.get(region);

    if (!found)
      throw new KitCodeError(
        `${file}: no region "${region}" (the file has ${regions.size === 0 ? 'none' : [...regions.keys()].map((name) => `"${name}"`).join(', ')})`,
      );

    body = lines.slice(found.open + 1, found.close);
  }

  const kept = body.filter((line, index) => markerOf(line, `${file}:${index + 1}`) === null);

  while (kept.length > 0 && kept[0]?.trim() === '') kept.shift();
  while (kept.length > 0 && kept[kept.length - 1]?.trim() === '') kept.pop();

  if (kept.length === 0)
    throw new KitCodeError(`${file}: region "${region ?? '(whole file)'}" is empty`);

  return dedent(kept).join('\n');
}

// The repository ------------------------------------------------------------

export interface Kit {
  readonly name: string;
  readonly directory: string;
  readonly docsPage: string;
}

/** The repository root: the nearest folder up from here that has examples/kits.json. */
export function repoRoot(from: string = process.cwd()): string {
  let dir = from;

  for (;;) {
    if (existsSync(join(dir, 'examples', 'kits.json'))) return dir;

    const parent = dirname(dir);

    if (parent === dir) throw new KitCodeError(`no examples/kits.json above ${from}`);

    dir = parent;
  }
}

export function readKits(root: string = repoRoot()): Kit[] {
  return (JSON.parse(readFileSync(join(root, 'examples', 'kits.json'), 'utf8')) as { kits: Kit[] })
    .kits;
}

/** The version of @noctcore/auth the kits are tested against: the current package version. */
export function testedVersion(root: string = repoRoot()): string {
  return (
    JSON.parse(readFileSync(join(root, 'packages', 'auth', 'package.json'), 'utf8')) as {
      version: string;
    }
  ).version;
}

export function findKit(directory: string, root: string = repoRoot()): Kit {
  const kit = readKits(root).find((entry) => entry.directory === directory);

  if (!kit)
    throw new KitCodeError(`kit "${directory}" is not in examples/kits.json (use its directory)`);

  return kit;
}

/** What the repository's git knows about a release tag. */
export interface TagLookup {
  /** Whether the tag is in this checkout. */
  hasTag(tag: string): boolean;
  /** Whether the tag has this path (a file or a folder). */
  has(tag: string, path: string): boolean;
}

/** Answers from `git` in the repository; a missing git or tag answers false. */
export function gitTags(root: string = repoRoot()): TagLookup {
  const run = (args: string[]): boolean => {
    try {
      execFileSync('git', args, { cwd: root, stdio: 'ignore' });

      return true;
    } catch {
      return false;
    }
  };

  return {
    hasTag: (tag) => run(['rev-parse', '--verify', '--quiet', `refs/tags/${tag}^{commit}`]),
    has: (tag, path) => run(['cat-file', '-e', `refs/tags/${tag}:${path}`]),
  };
}

/** Why a link names `main` instead of the release tag. */
export type MainReason = 'unreleased' | 'newer' | 'no-tag';

export type KitRef =
  | { readonly ref: string; readonly released: true }
  | { readonly ref: 'main'; readonly released: false; readonly reason: MainReason };

const warned = new Set<string>();

/**
 * The ref a link to `path` (the kit's folder or a file in it) names: the
 * release tag when the tag has it, otherwise main, with the reason.
 */
export function refFor(kit: Kit, path: string, version: string, tags: TagLookup): KitRef {
  const tag = `v${version}`;

  if (!tags.hasTag(tag)) {
    if (!warned.has(tag)) {
      warned.add(tag);
      process.stderr.write(
        `kit-code: tag ${tag} is not in this checkout, so kit links name main (fetch the tags)\n`,
      );
    }

    return { ref: 'main', released: false, reason: 'no-tag' };
  }

  if (tags.has(tag, path)) return { ref: tag, released: true };

  return {
    ref: 'main',
    released: false,
    reason: tags.has(tag, `examples/${kit.directory}`) ? 'newer' : 'unreleased',
  };
}

/** The sentence after the file path when a link names main. */
export const MAIN_NOTE: Readonly<Record<MainReason, string>> = {
  unreleased: 'no release has this kit yet',
  newer: 'this file was added after the last release',
  'no-tag': 'the tag of the last release is not published yet',
};

const LANGS: Readonly<Record<string, string>> = {
  '.ts': 'ts',
  '.tsx': 'tsx',
  '.js': 'js',
  '.mjs': 'js',
  '.sql': 'sql',
  '.prisma': 'prisma',
  '.yml': 'yaml',
  '.yaml': 'yaml',
  '.html': 'html',
  '.css': 'css',
  '.json': 'json',
  '.md': 'md',
  '.sh': 'sh',
};

export interface KitExcerpt {
  readonly code: string;
  readonly lang: string;
  /** The file's path inside the kit, as a copy of the kit has it. */
  readonly title: string;
  /** The file's path in the repository. */
  readonly path: string;
  readonly url: string;
  /** The ref the link names, and why it is main when it is. */
  readonly link: KitRef;
}

/** A region of a kit file, ready for the page; throws when anything is missing. */
export function kitExcerpt(
  input: { readonly kit: string; readonly file: string; readonly region?: string },
  root: string = repoRoot(),
  tags: TagLookup = gitTags(root),
): KitExcerpt {
  const kit = findKit(input.kit, root);
  const file = normalize(input.file).split(sep).join('/');

  if (file.startsWith('../') || file.startsWith('/') || file === '..')
    throw new KitCodeError(`${input.file}: name a file inside examples/${kit.directory}`);

  const path = `examples/${kit.directory}/${file}`;
  const absolute = join(root, path);

  if (!existsSync(absolute)) throw new KitCodeError(`${path} does not exist`);

  // A symbolic link may point anywhere: read only a file whose real path is
  // inside the kit's real folder, itself inside the real examples folder.
  const real = realpathSync(absolute);
  const examples = realpathSync(join(root, 'examples'));
  const kitFolder = realpathSync(join(root, 'examples', kit.directory));

  if (!kitFolder.startsWith(examples + sep))
    throw new KitCodeError(`examples/${kit.directory} resolves outside examples`);

  if (!real.startsWith(kitFolder + sep))
    throw new KitCodeError(`${path} resolves outside examples/${kit.directory}`);

  const lang = LANGS[extname(file)];

  if (!lang) throw new KitCodeError(`${path}: no code language for "${extname(file)}" files`);

  const code = extractRegion(readFileSync(real, 'utf8'), path, input.region);
  const link = refFor(kit, path, testedVersion(root), tags);

  return { code, lang, title: file, path, url: `${REPO}/blob/${link.ref}/${path}`, link };
}
