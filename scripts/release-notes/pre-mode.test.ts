/**
 * Prerelease mode, driven by the real changesets CLI in a scratch workspace:
 * pre enter, two candidates, pre exit, then the stable version. Each candidate
 * lists the changesets new in it, and the stable version lists every
 * changeset consumed since pre enter, which changesets v3 keeps in
 * `.changeset/pre/` until the exit release.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { readPendingChangesets } from './repo.js';

const CLI = fileURLToPath(new URL('../../node_modules/@changesets/cli/bin.js', import.meta.url));
const root = mkdtempSync(join(tmpdir(), 'release-notes-pre-'));

void after(() => rmSync(root, { recursive: true, force: true }));

function write(path: string, text: string): void {
  writeFileSync(join(root, path), text);
}

function changeset(...args: string[]): void {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd: root, encoding: 'utf8' });

  assert.equal(result.status, 0, `changeset ${args.join(' ')}: ${result.stderr}${result.stdout}`);
}

function version(): string {
  return (
    JSON.parse(readFileSync(join(root, 'packages', 'a', 'package.json'), 'utf8')) as {
      version: string;
    }
  ).version;
}

const pending = (): string[] => readPendingChangesets(root).map((c) => c.id);

void test('candidates list their new changesets and the stable version lists all of them', () => {
  mkdirSync(join(root, 'packages', 'a'), { recursive: true });
  mkdirSync(join(root, '.changeset'));

  write(
    'package.json',
    JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'] }),
  );

  write('packages/a/package.json', JSON.stringify({ name: 'a', version: '0.1.0' }));
  // Without a lockfile the workspace tool is not detected and only the root is a package.
  write('package-lock.json', JSON.stringify({ lockfileVersion: 3 }));

  write(
    '.changeset/config.json',
    JSON.stringify({
      changelog: false,
      commit: false,
      fixed: [],
      linked: [],
      access: 'public',
      baseBranch: 'main',
      updateInternalDependencies: 'patch',
      ignore: [],
    }),
  );

  changeset('pre', 'enter', 'rc');
  write('.changeset/one.md', "---\n'a': minor\n---\n\nFirst.\n");
  assert.deepEqual(pending(), ['one']);
  changeset('version');
  assert.equal(version(), '0.2.0-rc.0');
  assert.deepEqual(pending(), []);

  write('.changeset/two.md', "---\n'a': patch\n---\n\nSecond.\n");
  assert.deepEqual(pending(), ['two']);
  changeset('version');
  assert.equal(version(), '0.2.0-rc.1');

  changeset('pre', 'exit');
  write('.changeset/three.md', "---\n'a': patch\n---\n\nThird.\n");
  assert.deepEqual(pending(), ['pre/one', 'pre/two', 'three']);
  changeset('version');
  assert.equal(version(), '0.2.0');
  assert.deepEqual(pending(), []);
});
