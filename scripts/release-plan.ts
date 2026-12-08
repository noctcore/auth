/**
 * Decides what the release workflow does on a push to main, before any job that
 * holds a write token or the `release` environment starts.
 *
 * - `changesets=true`: pending changesets exist, so the Version Packages PR is
 *   opened or updated (no approval needed, nothing is published).
 * - `unpublished=true`: no changesets are pending and at least one public package
 *   has a version npm does not know yet, so the publish job (which waits for the
 *   `release` environment) has something to do.
 * - both false: nothing to do, and nobody is asked for an approval.
 *
 * npm is asked with `npm view <name>@<version> version` (no token, no shell): exit 0
 * means published, an E404 means not on npm, and anything else (a network error, a
 * registry outage) fails the run: guessing "published" would skip a release and
 * guessing "unpublished" would prompt for an approval that does nothing. The name
 * and version read from each manifest must look like a package name and a semver
 * version before they reach the command.
 *
 * With GITHUB_OUTPUT set (in the workflow) the two values are appended to it; the
 * values are always printed too, so `bun scripts/release-plan.ts` shows the plan
 * locally.
 */
import { spawnSync } from 'node:child_process';
import { appendFileSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));

interface Manifest {
  name: string;
  version: string;
  private?: boolean;
}

function pendingChangesets(): string[] {
  return readdirSync(join(ROOT, '.changeset')).filter(
    (file) => file.endsWith('.md') && file !== 'README.md',
  );
}

function publicPackages(): Manifest[] {
  return readdirSync(join(ROOT, 'packages'))
    .sort()
    .map(
      (dir) =>
        JSON.parse(readFileSync(join(ROOT, 'packages', dir, 'package.json'), 'utf8')) as Manifest,
    )
    .filter((manifest) => manifest.private !== true);
}

const PACKAGE_NAME = /^@[a-z0-9-]+\/[a-z0-9-]+$/u;
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u;

function isOnNpm({ name, version }: Manifest): boolean {
  if (!PACKAGE_NAME.test(name) || !SEMVER.test(version))
    throw new Error(`unexpected package name or version: ${name}@${version}`);

  const result = spawnSync('npm', ['view', `${name}@${version}`, 'version'], {
    encoding: 'utf8',
    shell: process.platform === 'win32',
    timeout: 60_000,
  });

  if (result.status === 0) return true;
  if (result.stderr.includes('E404')) return false;

  throw new Error(`npm view failed for ${name}@${version}: ${result.stderr || result.error}`);
}

const changesets = pendingChangesets().length > 0;
let unpublished = false;

if (!changesets) {
  const packages = publicPackages();
  const known = packages.map((manifest) => isOnNpm(manifest));

  packages.forEach((manifest, index) => {
    if (known[index]) return;

    unpublished = true;
    console.log(`not on npm yet: ${manifest.name}@${manifest.version}`);
  });
}

const lines = [`changesets=${changesets}`, `unpublished=${unpublished}`];

console.log(lines.join('\n'));

const output = process.env['GITHUB_OUTPUT'];

if (output) appendFileSync(output, `${lines.join('\n')}\n`);
