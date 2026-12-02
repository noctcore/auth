/**
 * The file and git side of the release notes: reading pending changesets and
 * package manifests, and writing `changelog/releases.json`, the root
 * CHANGELOG.md and the pointer in a package changelog. Kept apart from
 * `notes.js`, which stays pure so the changelog function and the tests share it.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { format, resolveConfig } from 'prettier';

import {
  buildEntry,
  packageNotesPointer,
  packagePointer,
  renderRootChangelog,
  sortEntries,
  type Changeset,
  type Entry,
  type ReleaseData,
  type VersionRecord,
} from './notes.js';
import { parseChangesetFile } from './changeset-file.js';
import type { FullOrigin } from './origins.js';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));
export const DATA_FILE = join('changelog', 'releases.json');

export interface PendingChangeset extends Changeset {
  readonly id: string;
}

const IGNORED = new Set(['README.md', 'AGENTS.md', 'CLAUDE.md', 'GEMINI.md']);

function readChangesetDir(root: string, sub: string): PendingChangeset[] {
  const dir = join(root, '.changeset', sub);

  if (!existsSync(dir)) return [];

  return readdirSync(dir)
    .filter((file) => file.endsWith('.md') && !file.startsWith('.') && !IGNORED.has(file))
    .sort()
    .map((file) => {
      const id = `${sub === '' ? '' : `${sub}/`}${file.slice(0, -3)}`;

      try {
        return { id, ...parseChangesetFile(readFileSync(join(dir, file), 'utf8')) };
      } catch (error) {
        throw new Error(
          `.changeset/${id}.md: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }
    });
}

/**
 * The changesets `changeset version` consumes now, by the rule changesets v3
 * applies (`getRelevantChangesets`): every `.changeset/*.md` but the README,
 * and in the release that exits prerelease mode (`pre.json` mode `exit`) also
 * the ones each candidate consumed, which wait in `.changeset/pre/` until then.
 * In prerelease mode itself only the new ones count, so each candidate lists
 * what is new in it and the stable version lists everything since pre enter.
 */
export function readPendingChangesets(root: string): PendingChangeset[] {
  const preFile = join(root, '.changeset', 'pre.json');

  const preState = existsSync(preFile)
    ? (JSON.parse(readFileSync(preFile, 'utf8')) as { mode?: string })
    : null;

  const consumed = preState?.mode === 'exit' ? readChangesetDir(root, 'pre') : [];

  return [...consumed, ...readChangesetDir(root, '')];
}

/** The file a changeset was added as: one consumed by a candidate was added at the top level. */
export function changesetPath(id: string): string {
  return `.changeset/${id.replace(/^pre\//u, '')}.md`;
}

/** The published packages' names, sorted. */
export function packageNames(root: string): string[] {
  const dir = join(root, 'packages');

  return readdirSync(dir)
    .filter((name) => existsSync(join(dir, name, 'package.json')))
    .map(
      (name) =>
        JSON.parse(readFileSync(join(dir, name, 'package.json'), 'utf8')) as {
          name: string;
          private?: boolean;
        },
    )
    .filter((manifest) => manifest.private !== true)
    .map((manifest) => manifest.name)
    .sort();
}

/** The version every package shares, read from the core package's manifest. */
export function currentVersion(root: string): string {
  const manifest = JSON.parse(
    readFileSync(join(root, 'packages', 'auth', 'package.json'), 'utf8'),
  ) as {
    version: string;
  };

  return manifest.version;
}

export function readData(root: string): ReleaseData {
  const file = join(root, DATA_FILE);

  if (!existsSync(file)) return { versions: [], summarised: null };

  return JSON.parse(readFileSync(file, 'utf8')) as ReleaseData;
}

/** Writes the data file formatted the way `prettier --check` expects, and the root CHANGELOG.md from it. */
export async function writeData(root: string, data: ReleaseData): Promise<void> {
  const file = join(root, DATA_FILE);
  const options = (await resolveConfig(file)) ?? {};

  mkdirSync(join(root, 'changelog'), { recursive: true });
  writeFileSync(file, await format(JSON.stringify(data), { ...options, filepath: file }));
  writeFileSync(join(root, 'CHANGELOG.md'), renderRootChangelog(data));
}

/** One version's record from its changesets and their origins, entries in section order. */
export function buildVersionRecord(
  changesets: readonly PendingChangeset[],
  origins: Readonly<Record<string, FullOrigin>>,
  version: string,
  date: string,
): VersionRecord {
  const entries = changesets
    .map((changeset) => buildEntry(changeset, origins[changeset.id]))
    .filter((entry): entry is Entry => entry !== null);

  return { version, date, entries: sortEntries(entries) };
}

/**
 * Points every package section of a version at the combined notes, which have
 * each entry's full text: a package with changes gets a line under the version
 * heading, and changesets' "No changes in this release." of a package with
 * none is replaced by the pointer. Safe to run twice. Returns the files it changed.
 */
export function pointPackagesToNotes(root: string, version: string): string[] {
  const changed: string[] = [];
  const dir = join(root, 'packages');
  const heading = `## ${version}\n\n`;
  const empty = `${heading}No changes in this release.`;

  for (const name of readdirSync(dir).sort()) {
    const file = join(dir, name, 'CHANGELOG.md');

    if (!existsSync(file)) continue;

    const text = readFileSync(file, 'utf8').replace(/\r\n/gu, '\n');

    const pointed = text.includes(empty)
      ? text.replace(empty, `${heading}${packagePointer(version)}`)
      : text.includes(`${heading}${packageNotesPointer(version)}`) ||
          text.includes(`${heading}${packagePointer(version)}`)
        ? text
        : text.replace(heading, `${heading}${packageNotesPointer(version)}\n\n`);

    if (pointed === text) continue;

    writeFileSync(file, pointed);
    changed.push(file);
  }

  return changed;
}

export function git(root: string, args: readonly string[]): string | null {
  const result = spawnSync('git', args, { cwd: root, encoding: 'utf8' });

  return result.status === 0 ? result.stdout.trim() : null;
}

/** The newest commit (at or before `ref`) that added `.changeset/<id>.md`. */
export function addingCommit(root: string, id: string, ref = 'HEAD'): string | null {
  const sha = git(root, [
    'log',
    '--diff-filter=A',
    '--format=%H',
    '-1',
    ref,
    '--',
    changesetPath(id),
  ]);

  return sha === null || sha === '' ? null : sha;
}

/**
 * A token for the GitHub API: the workflow's GITHUB_TOKEN, GH_TOKEN, or the gh
 * CLI's login when asked (a local run; in Actions the token comes from the env).
 */
export function githubToken(options: { readonly allowGhCli: boolean }): string | null {
  const fromEnv = process.env['GITHUB_TOKEN'] ?? process.env['GH_TOKEN'];

  if (fromEnv !== undefined && fromEnv !== '') return fromEnv;
  if (!options.allowGhCli) return null;

  const result = spawnSync('gh', ['auth', 'token'], {
    encoding: 'utf8',
    shell: process.platform === 'win32',
  });

  return result.status === 0 && result.stdout.trim() !== '' ? result.stdout.trim() : null;
}
