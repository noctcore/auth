// The browser-sized `@noctcore/auth/password-policy` subpath export:
// bundles cleanly for a browser target, stays within its byte budget, and
// pulls in no Node built-ins or server modules (sessions, flows, crypto,
// stores, hashing, breach checks).
import { existsSync, readFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import * as rootEntry from '../../src/index';
import * as policyEntry from '../../src/password/policy';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

const PKG_DIR = fileURLToPath(new URL('../../', import.meta.url));
const SRC_ENTRY = join(PKG_DIR, 'src', 'password', 'policy.ts');
const DIST_ESM = join(PKG_DIR, 'dist', 'password-policy.js');
const PACKAGE_JSON = join(PKG_DIR, 'package.json');

/** Minified ESM byte budget for `@noctcore/auth/password-policy`. */
const MAX_MINIFIED_BYTES = 1024;

const BUILTINS = new Set(builtinModules);

/** Server module folders/files that the browser-sized subpath must never pull in. */
const SERVER_INPUT_PATTERN =
  /(?:^|\/)(?:crypto|session|flows|core|ports|http|throttle|tokens|plugins|testing|create-auth|password\/(?:argon2|breach|hasher|verify))(?:\.|\/|$)/u;

/** Identifiers that only belong to server modules, never the password policy check. */
const SERVER_CODE_MARKERS = [
  'node:',
  'createAuth',
  'SessionManager',
  'OneTimeTokens',
  'pwnedPasswords',
  'argon2',
];

async function bundleForBrowser(entryPoint: string): Promise<{
  bytes: number;
  code: string;
  inputs: string[];
  sources: string[];
  externals: string[];
}> {
  const { build } = await import('esbuild');
  const externals = new Set<string>();

  const result = await build({
    entryPoints: [entryPoint],
    absWorkingDir: PKG_DIR,
    bundle: true,
    write: false,
    minify: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    metafile: true,
    logLevel: 'silent',
    plugins: [
      {
        name: 'record-externals',
        setup(b) {
          b.onResolve({ filter: /^[^./]/ }, (args) => {
            if (args.kind === 'entry-point') return undefined;

            if (
              args.path.startsWith('node:') ||
              BUILTINS.has(args.path) ||
              !isAbsolute(args.path)
            ) {
              externals.add(args.path);

              return { path: args.path, external: true };
            }

            return undefined;
          });
        },
      },
    ],
  });

  const output = result.outputFiles[0];

  if (!output) throw new Error(`esbuild produced no output for ${entryPoint}`);

  const inputs = Object.keys(result.metafile.inputs).map((p) => p.replaceAll('\\', '/'));
  const sources = new Set<string>();

  for (const input of inputs) {
    sources.add(input);
    const mapPath = join(PKG_DIR, `${input}.map`);

    if (!existsSync(mapPath)) {
      // A built chunk without a source map cannot be checked for inputs outside
      // the subpath, so it fails here instead of passing unseen. Source files
      // (the source entry) have no map by nature.
      if (input.startsWith('dist/'))
        throw new Error(`built chunk ${input} has no source map ${mapPath}`);

      continue;
    }

    const map = JSON.parse(readFileSync(mapPath, 'utf8')) as { sources?: readonly string[] };

    for (const source of map.sources ?? []) {
      sources.add(source.replaceAll('\\', '/'));
    }
  }

  return {
    bytes: output.contents.byteLength,
    code: output.text,
    inputs,
    sources: [...sources].sort(),
    externals: [...externals].sort(),
  };
}

describe('@noctcore/auth/password-policy subpath', () => {
  it('re-exports the same password policy runtime symbols as the root entry', () => {
    expect(rootEntry.checkPasswordPolicy).toBe(policyEntry.checkPasswordPolicy);
    expect(rootEntry.DEFAULT_PASSWORD_POLICY).toBe(policyEntry.DEFAULT_PASSWORD_POLICY);
    expect(rootEntry.normalizePassword).toBe(policyEntry.normalizePassword);
  });

  it.skipIf(!hasLocalFilesAndSockets)(
    'declares ESM, CJS and type entry points in package.json',
    () => {
      const manifest = JSON.parse(readFileSync(PACKAGE_JSON, 'utf8')) as {
        exports?: Record<string, unknown>;
      };

      expect(manifest.exports?.['./password-policy']).toEqual({
        import: {
          types: './dist/password-policy.d.ts',
          default: './dist/password-policy.js',
        },
        require: {
          types: './dist/password-policy.d.cts',
          default: './dist/password-policy.cjs',
        },
      });
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'bundles the source entry under the byte budget with no Node or server imports',
    async () => {
      const bundle = await bundleForBrowser(SRC_ENTRY);

      expect(bundle.externals).toEqual([]);
      expect(bundle.inputs.filter((id) => SERVER_INPUT_PATTERN.test(id))).toEqual([]);
      expect(bundle.bytes).toBeLessThanOrEqual(MAX_MINIFIED_BYTES);

      for (const marker of SERVER_CODE_MARKERS) {
        expect(bundle.code).not.toContain(marker);
      }
    },
  );

  // `ci.yml` builds before testing, while `runtimes.yml` and unbuilt local runs
  // do not; skip explicitly when `dist/` is absent so the test reports skipped
  // rather than passed.
  it.skipIf(!hasLocalFilesAndSockets || !existsSync(DIST_ESM))(
    'bundles the built dist/password-policy.js under the byte budget with no Node or server code',
    async () => {
      const bundle = await bundleForBrowser(DIST_ESM);

      expect(bundle.externals).toEqual([]);
      expect(bundle.sources.some((id) => id.endsWith('src/password/policy.ts'))).toBe(true);
      expect(bundle.inputs.filter((id) => SERVER_INPUT_PATTERN.test(id))).toEqual([]);
      expect(bundle.sources.filter((id) => SERVER_INPUT_PATTERN.test(id))).toEqual([]);
      expect(bundle.bytes).toBeLessThanOrEqual(MAX_MINIFIED_BYTES);

      for (const marker of SERVER_CODE_MARKERS) {
        expect(bundle.code).not.toContain(marker);
      }
    },
  );
});
