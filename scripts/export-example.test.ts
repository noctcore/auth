import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

import {
  exampleNames,
  kitFiles,
  manifestProblems,
  onLatest,
  onTarballs,
  outsideReferences,
  registryInstalls,
  tarballName,
} from './export-example.js';
import { publishedPackages } from './package-tarballs.js';
import { EXAMPLE_SCHEMAS, exampleDatabaseUrl, exampleSchema } from './run-example.js';

const ROOT = new URL('../', import.meta.url);
const packages = publishedPackages().map(({ manifest }) => manifest);
const version = packages.find((pkg) => pkg.name === '@noctcore/auth')?.version ?? '';

function readJsonc(path: URL): Record<string, unknown> {
  const parsed: { config?: unknown; error?: ts.Diagnostic } = ts.parseConfigFileTextToJson(
    path.pathname,
    readFileSync(path, 'utf8'),
  );

  if (parsed.error)
    throw new Error(
      `${path.pathname}: ${ts.flattenDiagnosticMessageText(parsed.error.messageText, ' ')}`,
    );

  return parsed.config as Record<string, unknown>;
}

function withFolder(files: Record<string, string>, run: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'export-example-'));

  try {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(join(dir, file, '..'), { recursive: true });
      writeFileSync(join(dir, file), text);
    }

    run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('every example works as a copy', () => {
  const base = readJsonc(new URL('tsconfig.base.json', ROOT))['compilerOptions'] as Record<
    string,
    unknown
  >;

  test('there are examples, and each has a schema in the monorepo', () => {
    expect(exampleNames().length).toBeGreaterThan(0);
    expect(Object.keys(EXAMPLE_SCHEMAS).sort()).toEqual(exampleNames());
  });

  for (const name of exampleNames()) {
    describe(name, () => {
      const folder = new URL(`examples/${name}/`, ROOT);
      const files = kitFiles(name);

      test('the copy gets its own manifest, tsconfig, env file, services and ignore file', () => {
        for (const file of [
          'package.json',
          'tsconfig.json',
          '.env.example',
          'docker-compose.yml',
          '.gitignore',
          '.devcontainer/devcontainer.json',
        ])
          expect(files).toContain(file);
      });

      test('no generated, installed or monorepo-only file is copied', () => {
        expect(
          files.filter((file) => /(?:^|\/)(?:generated|node_modules|\.next)\//u.test(file)),
        ).toEqual([]);

        expect(files).not.toContain('.env');
      });

      test('every @noctcore dependency is ^ the current version', () => {
        const manifest = JSON.parse(
          readFileSync(new URL('package.json', folder), 'utf8'),
        ) as Record<string, never>;

        expect(manifestProblems(manifest, packages)).toEqual([]);
      });

      test('no copied file points outside the example', () => {
        expect(outsideReferences(fileURLToPath(folder), files)).toEqual([]);
      });

      test('the tsconfig stands alone and keeps every option of tsconfig.base.json', () => {
        const tsconfig = readJsonc(new URL('tsconfig.json', folder));
        const options = tsconfig['compilerOptions'] as Record<string, unknown>;

        expect(tsconfig['extends']).toBeUndefined();

        for (const [option, value] of Object.entries(base))
          expect([option, options[option]]).toEqual([option, value]);
      });
    });
  }

  test('basic leaves out the store timing benchmark, which imports from packages/', () => {
    expect(kitFiles('basic')).not.toContain('tests/timing.ts');
    expect(kitFiles('basic')).toContain('tests/store-bench.ts');
  });
});

describe('manifestProblems', () => {
  test('flags workspace:*, an old range, an exact version and an unknown package', () => {
    expect(
      manifestProblems(
        {
          dependencies: {
            '@noctcore/auth': 'workspace:*',
            '@noctcore/auth-prisma': '^0.1.0',
            '@noctcore/nope': `^${version}`,
            pg: '8.0.0',
          },
          devDependencies: { '@noctcore/auth-redis': version },
        },
        packages,
      ),
    ).toEqual([
      `dependencies: @noctcore/auth is "workspace:*", expected "^${version}"`,
      `dependencies: @noctcore/auth-prisma is "^0.1.0", expected "^${version}"`,
      'dependencies: @noctcore/nope is not a published package',
      `devDependencies: @noctcore/auth-redis is "${version}", expected "^${version}"`,
    ]);
  });
});

describe('outsideReferences', () => {
  test('finds an extends, an import and a URL that leave the folder, and nothing that stays', () => {
    withFolder(
      {
        'tsconfig.json': '{ "extends": "../../tsconfig.base.json" }',
        'tests/timing.ts': "import { compare } from '../../../packages/auth/tests/timing/compare';",
        'next.config.ts': "const root = new URL('../../', import.meta.url);",
        'src/ok.ts':
          "import { a } from './a';\nimport { b } from '../tests/b';\nconst here = new URL('.', import.meta.url);",
        'README.md': "import x from '../../outside';",
      },
      (dir) => {
        expect(
          outsideReferences(dir, [
            'tsconfig.json',
            'tests/timing.ts',
            'next.config.ts',
            'src/ok.ts',
            'README.md',
          ]),
        ).toEqual([
          'tsconfig.json: ../../tsconfig.base.json',
          'tests/timing.ts: ../../../packages/auth/tests/timing/compare',
          'next.config.ts: ../../',
        ]);
      },
    );
  });
});

describe('outsideReferences, side-effect imports', () => {
  test('finds a bare import that leaves the folder, and leaves a bare package or inside one alone', () => {
    withFolder(
      {
        'src/a.ts': "import '../../../packages/auth/src/setup';",
        'src/b.ts': 'import "../../escape";',
        'src/c.ts': "import 'reflect-metadata';\nimport './polyfill';",
      },
      (dir) => {
        expect(outsideReferences(dir, ['src/a.ts', 'src/b.ts', 'src/c.ts'])).toEqual([
          'src/a.ts: ../../../packages/auth/src/setup',
          'src/b.ts: ../../escape',
        ]);
      },
    );
  });
});

describe('manifest rewrites', () => {
  const manifest = {
    name: 'kit',
    dependencies: { '@noctcore/auth': `^${version}`, pg: '8.23.1' },
    devDependencies: { vitest: '5.1.2' },
  };

  test('--tarballs points @noctcore dependencies and an override per package at the tarballs', () => {
    // An absolute folder on this system, written with forward slashes as npm takes it on Windows too.
    const tarballs = resolve('/t');
    const prefix = `file:${tarballs.replaceAll('\\', '/')}/`;
    const rewritten = onTarballs(manifest, packages, tarballs);
    const auth = packages.find((pkg) => pkg.name === '@noctcore/auth');

    expect(auth).toBeDefined();

    expect(rewritten.dependencies).toEqual({
      '@noctcore/auth': `${prefix}${tarballName(auth ?? { name: '', version: '' })}`,
      pg: '8.23.1',
    });

    expect(rewritten.devDependencies).toEqual({ vitest: '5.1.2' });

    expect(Object.keys(rewritten.overrides ?? {}).sort()).toEqual(
      packages.map((pkg) => pkg.name).sort(),
    );

    expect(Object.values(rewritten.overrides ?? {}).every((spec) => spec.startsWith(prefix))).toBe(
      true,
    );
  });

  test('--latest moves every dependency to latest', () => {
    expect(onLatest(manifest)).toMatchObject({
      dependencies: { '@noctcore/auth': 'latest', pg: 'latest' },
      devDependencies: { vitest: 'latest' },
    });
  });

  test('tarball names follow bun pm pack', () => {
    expect(tarballName({ name: '@noctcore/auth-prisma', version: '1.2.3' })).toBe(
      'noctcore-auth-prisma-1.2.3.tgz',
    );
  });
});

describe('registryInstalls', () => {
  test('names every @noctcore package not installed from a file: tarball, nested ones included', () => {
    expect(
      registryInstalls({
        packages: {
          '': {},
          'node_modules/@noctcore/auth': { resolved: 'file:../tarballs/noctcore-auth-0.14.0.tgz' },
          'node_modules/@noctcore/auth-prisma': {
            resolved: 'https://registry.npmjs.org/@noctcore/auth-prisma/-/auth-prisma-0.14.0.tgz',
          },
          'node_modules/x/node_modules/@noctcore/auth-redis': {},
          'node_modules/@noctcore/auth/node_modules/pg': {
            resolved: 'https://registry.npmjs.org/pg',
          },
        },
      }),
    ).toEqual([
      'node_modules/@noctcore/auth-prisma https://registry.npmjs.org/@noctcore/auth-prisma/-/auth-prisma-0.14.0.tgz',
      'node_modules/x/node_modules/@noctcore/auth-redis (no resolved field)',
    ]);
  });
});

describe('exampleDatabaseUrl', () => {
  test('gives each example its schema unless the URL names one', () => {
    expect(exampleDatabaseUrl('nestjs-drizzle', 'postgresql://u:p@h:1/db')).toBe(
      'postgresql://u:p@h:1/db?schema=example_nestjs_drizzle',
    );

    expect(exampleDatabaseUrl('nestjs-drizzle', 'postgresql://u:p@h:1/db?schema=mine')).toBe(
      'postgresql://u:p@h:1/db?schema=mine',
    );

    expect(exampleDatabaseUrl('basic', undefined)).toBe(
      'postgresql://auth:auth@localhost:5440/auth?schema=example',
    );

    expect(exampleSchema('new-kit')).toBe('example_new_kit');
  });
});

describe('examples workflow discovery', () => {
  test('reads kits from examples/kits.json without hard-coded kit lists and keeps the Playwright cache key in sync with ci.yml', () => {
    const examplesWorkflow = readFileSync(new URL('.github/workflows/examples.yml', ROOT), 'utf8');
    const ciWorkflow = readFileSync(new URL('.github/workflows/ci.yml', ROOT), 'utf8');

    const codeLines = examplesWorkflow
      .split(/\r?\n/u)
      .map((line) => line.replace(/#.*/u, ''))
      .join('\n');

    expect(codeLines).toContain('examples/kits.json');
    expect(codeLines).not.toMatch(/\bfor\s+\w+\s+in\b/u);

    for (const name of exampleNames()) {
      const escaped = name.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');

      expect(codeLines).not.toMatch(new RegExp(`examples/${escaped}/`, 'u'));
      expect(codeLines).not.toMatch(new RegExp(`kits/${escaped}\\b`, 'u'));
      expect(codeLines).not.toMatch(new RegExp(`kit_${escaped}\\b`, 'u'));
      expect(codeLines).not.toMatch(new RegExp(`name:\\s*${escaped}\\b`, 'u'));
    }

    const playwrightKey = (text: string) => /key:\s*(playwright-.+)/u.exec(text)?.[1];

    expect(playwrightKey(examplesWorkflow)).toBeDefined();
    expect(playwrightKey(examplesWorkflow)).toBe(playwrightKey(ciWorkflow));
  });
});
