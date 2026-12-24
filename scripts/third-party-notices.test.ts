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

  test('refuses a minified output without a source map', () => {
    const dir = fixture('unmapped', { 'dist/index.cjs': 'var a=1;module.exports=a;' });

    expect(() => bundledPackages(dir)).toThrow('has no source map');
  });

  test('refuses a named unmapped output whose source imports a dependency', () => {
    const dir = fixture('unmapped-named', {
      ...installed('node_modules/a', 'a', '1.0.0'),
      'node_modules/a/index.js': 'export const a = 1;\n',
      'src/disposable-domains/index.ts': "export { a } from 'a';\n",
      'dist/disposable-domains.js': 'const a=1;export{a};',
    });

    expect(() => bundledPackages(dir)).toThrow('bundles a dependency');
  });

  test('takes a named unmapped output whose source imports none', () => {
    const dir = fixture('unmapped-data', {
      'src/disposable-domains/index.ts': "export const list = 'a';\n",
      'dist/disposable-domains.js': 'export const list="a";',
    });

    expect(bundledPackages(dir)).toEqual([]);
  });

  test('refuses a package with no built JavaScript', () => {
    const unbuilt = fixture('unbuilt', { 'src/index.ts': '' });
    const typesOnly = fixture('types-only', { 'dist/index.d.ts': '' });

    expect(() => renderNotices(unbuilt)).toThrow('bun run build');
    expect(() => renderNotices(typesOnly)).toThrow('bun run build');
  });

  test('takes every licence file of a package, and its NOTICE', () => {
    const dir = fixture('several', {
      ...installed('node_modules/a', 'a', '1.0.0'),
      'node_modules/a/LICENSE-APACHE': 'apache text\n',
      'node_modules/a/NOTICE.txt': 'notice text\n',
      'node_modules/a/README.md': 'readme text\n',
      'dist/index.js': '',
      'dist/index.js.map': map('../node_modules/a/index.js'),
    });

    expect(bundledPackages(dir)[0]?.text).toBe('licence of a 1.0.0\n\napache text\n\nnotice text');
  });
});
