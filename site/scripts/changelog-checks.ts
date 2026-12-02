// What the changelog page must hold, shared by changelog.test.ts (against the
// data the page renders) and check-build.ts (against the built HTML). Not a
// test file: bun only runs *.test.ts.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareVersions, upgradeId, versionId } from '../src/changelog/model';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** Versions before this one are one summarised block, not a section each. */
export const FIRST_IN_FULL = '0.5.0';

/** Every `## x.y.z` heading of a package's CHANGELOG.md, newest first. */
export function publishedVersions(pkg = 'auth'): string[] {
  const text = readFileSync(join(REPO, 'packages', pkg, 'CHANGELOG.md'), 'utf8');

  return [...text.matchAll(/^## (\d+\.\d+\.\d+)\s*$/gmu)].map((m) => m[1] ?? '');
}

/** The version `packages/auth/package.json` declares. */
export function packageVersion(pkg = 'auth'): string {
  const json = JSON.parse(readFileSync(join(REPO, 'packages', pkg, 'package.json'), 'utf8')) as {
    version: string;
  };

  return json.version;
}

/** The versions the page has to show in full: the published ones from 0.5.0 up. */
export function requiredVersions(): string[] {
  const all = new Set([...publishedVersions(), packageVersion()]);

  return [...all].filter((v) => compareVersions(v, FIRST_IN_FULL) >= 0).sort((a, b) => compareVersions(b, a));
}

/** The ids a page defines, in order of appearance. */
export function idsIn(html: string): string[] {
  return [...html.matchAll(/\sid="([^"]+)"/gu)].map((m) => m[1] ?? '');
}

export function duplicates(ids: string[]): string[] {
  return [...new Set(ids.filter((id, at) => ids.indexOf(id) !== at))];
}

/**
 * What is wrong with a page's ids: a required version with no heading or no
 * upgrading anchor, or an id used twice.
 */
export function pageProblems(ids: string[], required = requiredVersions()): string[] {
  const problems: string[] = [];

  for (const version of required) {
    for (const id of [versionId(version), upgradeId(version)]) {
      if (!ids.includes(id)) problems.push(`missing #${id}`);
    }
  }

  for (const id of duplicates(ids)) problems.push(`duplicate id "${id}"`);

  return problems;
}
