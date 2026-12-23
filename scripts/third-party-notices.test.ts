import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { bundledPackages, renderNotices } from './third-party-notices.js';

const scratch = mkdtempSync(join(tmpdir(), 'notices-'));

afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function fixture(name: string, files: Readonly<Record<string, string>>): string {
  const dir = join(scratch, name);

  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), content);
  }

  return dir;
}

const installed = (root: string, name: string, version: string): Record<string, string> => ({
  [`${root}/package.json`]: JSON.stringify({ name, version, license: 'MIT' }),
  [`${root}/LICENSE`]: `licence of ${name} ${version}\n`,
});

const map = (...sources: string[]): string => JSON.stringify({ sources });

describe('third party notices', () => {
  test('lists every version the source maps name, and nothing else', () => {
    const dir = fixture('bundled', {
      ...installed('node_modules/a/node_modules/@s/b', '@s/b', '2.0.0'),
      ...installed('node_modules/@s/b', '@s/b', '1.0.0'),
      ...installed('node_modules/unused', 'unused', '1.0.0'),
      'dist/index.js': '',
      'dist/index.js.map': map(
        '../src/index.ts',
        '../node_modules/@s/b/dist/x.js',
        '../node_modules/a/node_modules/@s/b/x.js',
      ),
    });

    expect(bundledPackages(dir).map((p) => `${p.name}@${p.version}`)).toEqual([
      '@s/b@1.0.0',
      '@s/b@2.0.0',
    ]);

    expect(renderNotices(dir)).toContain('@s/b 2.0.0\nLicence: MIT\n\nlicence of @s/b 2.0.0\n');
  });

  test('is absent for a package that bundles nothing', () => {
    const dir = fixture('plain', { 'dist/index.js': '', 'dist/index.js.map': map('../src/a.ts') });

    expect(renderNotices(dir)).toBeUndefined();
  });

  test('refuses an output without a source map that bundles a dependency', () => {
    const dir = fixture('unmapped', { 'dist/index.cjs': '// ../node_modules/a/index.js\n' });

    expect(() => bundledPackages(dir)).toThrow('no source map');
  });
});
