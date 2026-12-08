import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PACKAGES } from '../src/components/landing/packages';

const packagesDir = join(import.meta.dir, '..', '..', 'packages');

describe('landing page package list', () => {
  const published = readdirSync(packagesDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map(
      (entry) =>
        JSON.parse(readFileSync(join(packagesDir, entry.name, 'package.json'), 'utf8')).name as string,
    )
    .sort();

  test('lists exactly the packages in packages/', () => {
    expect(PACKAGES.map((pkg) => pkg.name).sort()).toEqual(published);
  });

  test('gives every package a one-line description', () => {
    for (const pkg of PACKAGES) expect(pkg.what.length).toBeGreaterThan(10);
  });
});
