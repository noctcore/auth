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
 * npm is asked over its public registry API (no token). A registry answer other
 * than 200 or 404 fails the run: guessing "published" would skip a release and
 * guessing "unpublished" would prompt for an approval that does nothing.
 *
 * With GITHUB_OUTPUT set (in the workflow) the two values are appended to it; the
 * values are always printed too, so `bun scripts/release-plan.ts` shows the plan
 * locally.
 */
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

async function isOnNpm({ name, version }: Manifest): Promise<boolean> {
  const response = await fetch(
    `https://registry.npmjs.org/${name.replace('/', '%2F')}/${encodeURIComponent(version)}`,
    { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(15_000) },
  );

  if (response.status === 200) return true;
  if (response.status === 404) return false;

  throw new Error(`npm answered ${response.status} for ${name}@${version}`);
}

const changesets = pendingChangesets().length > 0;
let unpublished = false;

if (!changesets) {
  const packages = publicPackages();
  const known = await Promise.all(packages.map((manifest) => isOnNpm(manifest)));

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
