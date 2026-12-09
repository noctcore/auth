import { describe, expect, test } from 'bun:test';

import {
  entrySpecifiers,
  esmOnlySpecifiers,
  requirableSpecifiers,
  requireEsmOnlyEntries,
  type RequireRunner,
} from './check-consumer.js';
import { publishedPackages, type PackageManifest } from './package-tarballs.js';

const quiet = (): void => {};

describe('check-consumer ESM-only require check', () => {
  // Pins the workspace ES module only entry list while @noctcore/auth-nestjs has
  // no `require` condition. If @noctcore/auth-nestjs ever ships a `require`
  // condition again, update this expectation and relax the empty-list check in
  // requireEsmOnlyEntries in scripts/check-consumer.ts.
  test('finds the published ESM-only entry points in the workspace', () => {
    const manifests = publishedPackages().map(({ manifest }) => manifest);

    expect(esmOnlySpecifiers(manifests)).toEqual(['@noctcore/auth-nestjs']);
  });

  test('splits dual and ESM-only export entries cleanly', () => {
    const dual: PackageManifest = {
      name: '@example/dual',
      version: '1.0.0',
      exports: {
        '.': { import: './dist/index.js', require: './dist/index.cjs' },
        './sub': { types: './dist/sub.d.ts', default: './dist/sub.js' },
        './package.json': './package.json',
      },
    };

    const esm: PackageManifest = {
      name: '@example/esm',
      version: '1.0.0',
      exports: {
        '.': './dist/index.js',
        './package.json': './package.json',
      },
    };

    expect(entrySpecifiers(dual)).toEqual(['@example/dual', '@example/dual/sub']);
    expect(requirableSpecifiers(dual)).toEqual(['@example/dual']);
    expect(esmOnlySpecifiers([dual, esm])).toEqual(['@example/dual/sub', '@example/esm']);
  });

  test('fails closed when no ES module only entry point is passed', () => {
    const reported: string[] = [];

    const failIfRun: RequireRunner = () => {
      throw new Error('node must not run when the list is empty');
    };

    requireEsmOnlyEntries(
      '/tmp/fixture',
      [],
      (problem) => reported.push(problem),
      failIfRun,
      quiet,
    );

    expect(reported).toHaveLength(1);
    expect(reported[0]).toContain('no ES module only entry point');
  });

  test('logs when every ES module only entry loads from CommonJS', () => {
    const reported: string[] = [];
    const logged: string[] = [];
    const seen: string[] = [];

    const run: RequireRunner = (spec) => {
      seen.push(spec);

      return { status: 0, stdout: 'v22.14.0\n', stderr: '' };
    };

    requireEsmOnlyEntries(
      '/tmp/fixture',
      ['@noctcore/auth-nestjs'],
      (problem) => reported.push(problem),
      run,
      (line) => logged.push(line),
    );

    expect(seen).toEqual(['@noctcore/auth-nestjs']);
    expect(reported).toEqual([]);
    expect(logged).toEqual(['require @noctcore/auth-nestjs: loads from CommonJS on node v22.14.0']);
  });

  test('reports a non-zero exit or spawn error from CommonJS require', () => {
    const reported: string[] = [];

    const run: RequireRunner = (spec) =>
      spec === '@example/empty'
        ? { status: 3, stdout: '', stderr: '' }
        : { status: null, stdout: '', stderr: '', error: new Error('ETIMEDOUT') };

    requireEsmOnlyEntries(
      '/tmp/fixture',
      ['@example/empty', '@example/hung'],
      (problem) => reported.push(problem),
      run,
      quiet,
    );

    expect(reported).toHaveLength(2);
    expect(reported[0]).toContain('node exit 3');
    expect(reported[1]).toContain('ETIMEDOUT');
  });
});
