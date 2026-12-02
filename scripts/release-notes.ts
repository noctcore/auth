/**
 * The release notes, from changesets to the combined GitHub release.
 *
 * The notes a user reads are rendered from one data file,
 * `changelog/releases.json`, which the docs site's changelog page also reads,
 * so the GitHub release, the root CHANGELOG.md and the page cannot disagree.
 *
 *   bun scripts/release-notes.ts version   the version step (`bun run version-packages`): reads the
 *                                          pending changesets and their PRs, runs `changeset version`,
 *                                          then adds the version to the data file and rewrites the
 *                                          root CHANGELOG.md, so the Version Packages PR shows the notes
 *   bun scripts/release-notes.ts render [version] [--out <file>]
 *                                          prints the combined release body of a version (default: the
 *                                          current one)
 *   bun scripts/release-notes.ts release [--recover]
 *                                          the release workflow's step after a publish: creates the one
 *                                          GitHub release `v<version>` unless it exists
 *   bun scripts/release-notes.ts check     the format check of pending changesets (`check:changesets`)
 *   bun scripts/release-notes.ts backfill  rebuilds 0.5.0 onward of the data file from the changesets in
 *                                          git history (needs the GitHub API: `gh auth login` or a token)
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  REPO,
  compareVersions,
  parseEntryBody,
  renderReleaseNotes,
  upsertVersion,
  type ReleaseData,
} from './release-notes/notes.js';
import { todayUtc } from './release-notes/clock.js';
import { parseChangesetFile } from './release-notes/changeset-file.js';
import { githubApi, resolveOrigins, type GitHubApi } from './release-notes/origins.js';
import {
  ROOT,
  addingCommit,
  buildVersionRecord,
  currentVersion,
  git,
  githubToken,
  packageNames,
  pointPackagesToNotes,
  readData,
  readPendingChangesets,
  writeData,
  type PendingChangeset,
} from './release-notes/repo.js';
import {
  decideRecovery,
  publishedVersion,
  releaseArgs,
  SUMMARISED,
} from './release-notes/release.js';

const FIRST_FULL_VERSION = '0.5.0';

function warn(message: string): void {
  console.warn(`release-notes: ${message}`);
}

function fail(message: string): never {
  console.error(`release-notes: ${message}`);
  process.exit(1);
}

function run(command: string, args: readonly string[], env: NodeJS.ProcessEnv = process.env): void {
  const result = spawnSync(command, args, { cwd: ROOT, stdio: 'inherit', env });

  if (result.status !== 0)
    fail(`${command} ${args.join(' ')} exited with ${result.status ?? 'a signal'}`);
}

function api(allowGhCli: boolean): GitHubApi | null {
  const token = githubToken({ allowGhCli });

  return token === null
    ? null
    : githubApi({ token, repo: process.env['GITHUB_REPOSITORY'] ?? REPO });
}

function option(args: readonly string[], name: string): string | undefined {
  const index = args.indexOf(name);

  return index < 0 ? undefined : args[index + 1];
}

async function version(): Promise<void> {
  const pending = readPendingChangesets(ROOT);
  const before = currentVersion(ROOT);

  const origins = await resolveOrigins(
    pending.map((changeset) => changeset.id),
    {
      addingCommit: (id) => addingCommit(ROOT, id),
      github: api(process.env['GITHUB_ACTIONS'] !== 'true'),
      warn,
    },
  );

  const scratch = mkdtempSync(join(tmpdir(), 'release-notes-'));
  const meta = join(scratch, 'origins.json');

  writeFileSync(meta, JSON.stringify(origins));

  try {
    run(process.execPath, ['run', 'changeset', 'version'], {
      ...process.env,
      RELEASE_NOTES_META: meta,
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  const after = currentVersion(ROOT);

  if (after === before) {
    console.log(`release-notes: the version stays ${after}, so the notes are unchanged`);

    return;
  }

  const record = buildVersionRecord(pending, origins, after, todayUtc());

  await writeData(ROOT, upsertVersion(readData(ROOT), record));
  pointPackagesToNotes(ROOT, after);
  console.log(`release-notes: added ${after} to changelog/releases.json and CHANGELOG.md\n`);
  console.log(renderReleaseNotes(record, { packages: packageNames(ROOT) }));
}

function notesFor(data: ReleaseData, target: string): string {
  const record = data.versions.find((candidate) => candidate.version === target);

  if (record === undefined) fail(`changelog/releases.json has no entry for ${target}`);

  return renderReleaseNotes(record, { packages: packageNames(ROOT) });
}

function render(args: readonly string[]): void {
  const target =
    args.find((arg, index) => !arg.startsWith('--') && args[index - 1] !== '--out') ??
    currentVersion(ROOT);

  const notes = notesFor(readData(ROOT), target);
  const out = option(args, '--out');

  if (out === undefined) process.stdout.write(notes);
  else writeFileSync(out, notes);
}

function gh(args: readonly string[]): { status: number | null; stdout: string } {
  const result = spawnSync('gh', args, {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });

  return { status: result.status, stdout: result.stdout };
}

/** Whether a version of the core package is on npm; null when npm cannot be asked. */
async function onNpm(version: string): Promise<boolean | null> {
  try {
    const response = await fetch(`https://registry.npmjs.org/@noctcore%2Fauth/${version}`, {
      signal: AbortSignal.timeout(15_000),
    });

    if (response.status === 404) return false;

    return response.ok ? true : null;
  } catch {
    return null;
  }
}

async function release(args: readonly string[]): Promise<void> {
  const explicit = args.includes('--recover');
  const recover = explicit || process.env['RELEASE_RECOVER'] === 'true';
  const target = currentVersion(ROOT);
  const published = process.env['PUBLISHED_PACKAGES'];

  if (!recover) {
    const confirmed = publishedVersion(published ?? '[]', target);

    if (confirmed === null)
      fail(`no package was published at ${target} (published-packages: ${published ?? 'unset'})`);
  }

  const tag = `v${target}`;

  if (gh(['release', 'view', tag, '--json', 'tagName']).status === 0) {
    console.log(`release-notes: the release ${tag} exists, nothing to do`);

    return;
  }

  let commit = process.env['GITHUB_SHA'] ?? git(ROOT, ['rev-parse', 'HEAD']);

  if (recover) {
    const tagCommit = git(ROOT, ['rev-list', '-n', '1', `refs/tags/@noctcore/auth@${target}`]);

    const decision = await decideRecovery({
      version: target,
      tagCommit: tagCommit === '' ? null : tagCommit,
      explicit,
      onNpm: () => onNpm(target),
    });

    if (decision.action !== 'create') {
      if (decision.action === 'fail') fail(decision.message);

      console.log(`release-notes: ${decision.message}`);

      return;
    }

    commit = decision.commit;
  }

  if (commit === null) fail('cannot tell which commit to tag');

  const scratch = mkdtempSync(join(tmpdir(), 'release-notes-'));
  const notesFile = join(scratch, 'notes.md');

  try {
    writeFileSync(notesFile, notesFor(readData(ROOT), target));
    run('gh', releaseArgs({ version: target, commit, notesFile }));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function check(): void {
  const problems: string[] = [];
  const pending: PendingChangeset[] = [];

  try {
    pending.push(...readPendingChangesets(ROOT));
  } catch (error) {
    problems.push(error instanceof Error ? error.message : String(error));
  }

  for (const changeset of pending) {
    const named = changeset.releases.some((r) => r.type !== 'none');

    if (named && changeset.body === '')
      problems.push(`.changeset/${changeset.id}.md: names packages but has no text`);

    for (const problem of parseEntryBody(changeset.body, { strict: true }).problems)
      problems.push(`.changeset/${changeset.id}.md: ${problem}`);
  }

  if (problems.length > 0)
    fail(
      `changeset format check failed (see .changeset/README.md):\n${problems.map((p) => `  - ${p}`).join('\n')}`,
    );

  console.log(`changesets ok: ${pending.length} pending`);
}

async function backfill(): Promise<void> {
  const github = api(true);

  if (github === null)
    fail('backfill needs the GitHub API: run `gh auth login` or set GITHUB_TOKEN');

  const commits = (
    git(ROOT, ['log', '--diff-filter=D', '--format=%H %s', '--', '.changeset/*.md']) ?? ''
  )
    .split('\n')
    .filter((line) => line.endsWith(' Version Packages'))
    .map((line) => line.split(' ')[0] ?? '');

  let data: ReleaseData = { ...readData(ROOT), summarised: SUMMARISED };

  for (const commit of commits) {
    const parent = `${commit}^`;

    const target = (
      JSON.parse(git(ROOT, ['show', `${commit}:packages/auth/package.json`]) ?? '{}') as {
        version: string;
      }
    ).version;

    if (compareVersions(target, FIRST_FULL_VERSION) < 0) continue;

    const files = (
      git(ROOT, [
        'show',
        '--name-only',
        '--format=',
        '--diff-filter=D',
        commit,
        '--',
        '.changeset/*.md',
      ]) ?? ''
    )
      .split('\n')
      .filter((file) => file !== '');

    const changesets = files.sort().map((file) => ({
      id: file.replace(/^\.changeset\//u, '').replace(/\.md$/u, ''),
      ...parseChangesetFile(git(ROOT, ['show', `${parent}:${file}`]) ?? ''),
    }));

    const origins = await resolveOrigins(
      changesets.map((changeset) => changeset.id),
      { addingCommit: (id) => addingCommit(ROOT, id, parent), github, warn },
    );

    const published = await github.releaseDate(`@noctcore/auth@${target}`);

    if (published === null) fail(`no GitHub release @noctcore/auth@${target} to date ${target} by`);

    data = upsertVersion(
      data,
      buildVersionRecord(changesets, origins, target, published.slice(0, 10)),
    );

    console.log(`release-notes: ${target}: ${changesets.length} changesets`);
  }

  await writeData(ROOT, data);
}

const [command, ...rest] = process.argv.slice(2);

switch (command) {
  case 'version':
    await version();
    break;
  case 'render':
    render(rest);
    break;
  case 'release':
    await release(rest);
    break;
  case 'check':
    check();
    break;
  case 'backfill':
    await backfill();
    break;
  case undefined:
  default:
    fail(`unknown command "${command ?? ''}"; use version, render, release, check or backfill`);
}
