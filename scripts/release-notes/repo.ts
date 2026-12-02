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
  packagePointer,
  parseChangesetFile,
  renderRootChangelog,
  sortEntries,
  type Changeset,
  type Entry,
  type ReleaseData,
  type VersionRecord,
} from './notes.js';
import type { FullOrigin } from './origins.js';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));
export const DATA_FILE = join('changelog', 'releases.json');

export interface PendingChangeset extends Changeset {
  readonly id: string;
}

const IGNORED = new Set(['README.md', 'AGENTS.md', 'CLAUDE.md', 'GEMINI.md']);

/** The changesets `changeset version` would consume: every `.changeset/*.md` but the README. */
export function readPendingChangesets(root: string): PendingChangeset[] {
  const dir = join(root, '.changeset');

  return readdirSync(dir)
    .filter((file) => file.endsWith('.md') && !file.startsWith('.') && !IGNORED.has(file))
    .sort()
    .map((file) => {
      const text = readFileSync(join(dir, file), 'utf8');

      try {
        return { id: file.slice(0, -3), ...parseChangesetFile(text) };
      } catch (error) {
        throw new Error(
          `.changeset/${file}: ${error instanceof Error ? error.message : String(error)}`,
          {
            cause: error,
          },
        );
      }
    });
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
 * Replaces changesets' "No changes in this release." under a version heading
 * of each package changelog with a pointer to the combined notes. Returns the
 * files it changed.
 */
export function pointPackagesWithoutChanges(root: string, version: string): string[] {
  const changed: string[] = [];
  const dir = join(root, 'packages');
  const heading = `## ${version}\n\nNo changes in this release.`;

  for (const name of readdirSync(dir).sort()) {
    const file = join(dir, name, 'CHANGELOG.md');

    if (!existsSync(file)) continue;

    const text = readFileSync(file, 'utf8').replace(/\r\n/gu, '\n');

    if (!text.includes(heading)) continue;

    writeFileSync(file, text.replace(heading, `## ${version}\n\n${packagePointer(version)}`));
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
    `.changeset/${id}.md`,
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
