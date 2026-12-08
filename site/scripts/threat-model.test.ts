import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dir, '..', '..');
const packagesDir = join(root, 'packages');
const threatModel = readFileSync(join(root, 'docs', 'THREAT_MODEL.md'), 'utf8');
const mirror = readFileSync(
  join(root, 'site', 'src', 'content', 'docs', 'security', 'threat-model.mdx'),
  'utf8',
);

/** The ids of every attack test file under packages/*\/tests/attacks/. */
function attackIds(): string[] {
  const ids = new Set<string>();
  for (const pkg of readdirSync(packagesDir)) {
    let files: string[];
    try {
      files = readdirSync(join(packagesDir, pkg, 'tests', 'attacks'));
    } catch {
      continue;
    }
    for (const file of files) {
      const id = /^(A\d{3})-/.exec(file)?.[1];
      if (id !== undefined) ids.add(id);
    }
  }
  return [...ids].sort();
}

describe('the threat model', () => {
  test('names every attack test in the suite', () => {
    // The id has to sit in the Test column (the last cell) of a table row.
    const named = new Set<string>();

    for (const line of threatModel.split('\n')) {
      if (!line.startsWith('|')) continue;

      const cells = line.split('|').slice(1, -1);
      const test = cells[cells.length - 1] ?? '';

      for (const id of test.match(/\bA\d{3}\b/g) ?? []) named.add(id);
    }

    const missing = attackIds().filter((id) => !named.has(id));
    expect(missing).toEqual([]);
  });

  test('is the one source the site page renders', () => {
    expect(mirror).toContain("import ThreatModel from '../../../../../docs/THREAT_MODEL.md'");
    expect(mirror).toContain('<ThreatModel />');
  });
});
