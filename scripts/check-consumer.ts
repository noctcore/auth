/**
 * Checks the published packages the way a consumer meets them: installed from
 * the packed tarballs, outside the workspace links.
 *
 * `check-package-shape.ts` reads each manifest; this compiles real code against
 * what was packed, in two ways:
 *
 * 1. Type check. A scratch project installs all packages from their tarballs
 *    (plus the peers they declare) and imports every public entry point under
 *    `node16`, `nodenext` and `bundler` module resolution, with
 *    `skipLibCheck: false`, so a declaration file that does not compile, or that
 *    resolves to the wrong format, fails here and not in a consumer's editor.
 *    Under `node16` and `nodenext` the entry points are imported from both an ES
 *    module file (`.mts`) and a CommonJS file (`.cts`). Errors inside third
 *    party declaration files are not ours: they are listed as a count and do not
 *    fail the check.
 * 2. Edge bundle. Every entry point is bundled for a worker or browser target
 *    and must not import a Node built-in (`node:*`) or a native module, except
 *    the entries named in `node-only-entries.json`, each with a reason. A stale
 *    allowlist entry (one that no longer imports Node) fails too, so the list
 *    stays true. Peer dependencies are left external: they are the consumer's.
 *
 * Run it after `bun run build`; it needs network access for the install.
 *
 *   bun scripts/check-consumer.ts
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { build, type Plugin } from 'esbuild';
import { packPackage, publishedPackages, type PackageManifest } from './package-tarballs.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));

const NODE_ONLY = JSON.parse(
  readFileSync(new URL('./node-only-entries.json', import.meta.url), 'utf8'),
) as Readonly<Record<string, string>>;

const KNOWN_ERRORS = JSON.parse(
  readFileSync(new URL('./consumer-known-errors.json', import.meta.url), 'utf8'),
) as readonly {
  readonly modes: readonly string[];
  readonly file: string;
  readonly code: string;
  readonly reason: string;
}[];

const NATIVE_MODULES = ['@node-rs/argon2'];
const BUILTINS = new Set(builtinModules);

/** Resolution modes under test. `cjs` is whether a `.cts` file can import. */
const MODES = [
  { name: 'node16', module: 'node16', moduleResolution: 'node16', cjs: true },
  { name: 'nodenext', module: 'nodenext', moduleResolution: 'nodenext', cjs: true },
  { name: 'bundler', module: 'esnext', moduleResolution: 'bundler', cjs: false },
] as const;

const published = publishedPackages();
const workspaceNames = new Set(published.map(({ manifest }) => manifest.name));
const problems: string[] = [];

/** The public entry specifiers of a manifest: its `exports` keys, without package.json. */
function entrySpecifiers(manifest: PackageManifest): string[] {
  return Object.keys(manifest.exports ?? {})
    .filter((key) => key !== './package.json')
    .map((key) => (key === '.' ? manifest.name : `${manifest.name}${key.slice(1)}`));
}

/** Versions the workspace already tests with, by package name. */
function testedVersions(): Map<string, string> {
  const versions = new Map<string, string>();
  const root = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as PackageManifest;

  for (const manifest of [root, ...publishedPackages().map((p) => p.manifest)]) {
    for (const [name, version] of Object.entries(manifest.devDependencies ?? {})) {
      if (!versions.has(name)) versions.set(name, version);
    }
  }

  return versions;
}

/** The peers every package declares, each at the version the workspace tests. */
function fixtureDependencies(): Record<string, string> {
  const tested = testedVersions();

  const deps: Record<string, string> = {
    typescript: tested.get('typescript') ?? 'latest',
    '@types/node': tested.get('@types/node') ?? 'latest',
    // Types that the adapters' declarations name without a dependency on them.
    '@types/react': tested.get('@types/react') ?? 'latest',
    rxjs: tested.get('rxjs') ?? 'latest',
    'reflect-metadata': tested.get('reflect-metadata') ?? 'latest',
  };

  for (const { manifest } of published) {
    for (const [name, range] of Object.entries(manifest.peerDependencies ?? {})) {
      // The Prisma client's peer is installed at the version of the prisma CLI the workspace uses.
      const pinned =
        tested.get(name) ?? (name === '@prisma/client' ? tested.get('prisma') : undefined);

      deps[name] = pinned ?? range;
    }
  }

  return deps;
}

function importLines(specifiers: readonly string[], style: 'esm' | 'cjs'): string {
  return specifiers
    .map((spec, i) =>
      style === 'esm'
        ? `import * as entry${i} from '${spec}';\nexport { entry${i} };`
        : `import entry${i} = require('${spec}');\nexport { entry${i} };`,
    )
    .join('\n');
}

function installFixture(fixture: string, tarballs: ReadonlyMap<string, string>): boolean {
  const files = Object.fromEntries([...tarballs].map(([name, path]) => [name, `file:${path}`]));

  writeFileSync(
    join(fixture, 'package.json'),
    JSON.stringify(
      {
        name: 'consumer-fixture',
        private: true,
        type: 'module',
        dependencies: { ...fixtureDependencies(), ...files },
        // A package's own dependency on @noctcore/auth must resolve to the packed
        // tarball too, never to a version on the registry.
        overrides: files,
      },
      null,
      2,
    ),
  );

  const result = spawnSync(process.execPath, ['install', '--no-save'], {
    cwd: fixture,
    stdio: 'inherit',
  });

  return result.status === 0;
}

/** Runs tsc for one mode and returns the errors that are in our files. */
function typecheck(fixture: string, mode: (typeof MODES)[number]): void {
  const config = `tsconfig.${mode.name}.json`;

  writeFileSync(
    join(fixture, config),
    JSON.stringify(
      {
        compilerOptions: {
          module: mode.module,
          moduleResolution: mode.moduleResolution,
          target: 'ES2022',
          lib: ['ES2022', 'DOM'],
          types: ['node'],
          strict: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: mode.cjs ? ['src/consumer.mts', 'src/consumer.cts'] : ['src/consumer.mts'],
      },
      null,
      2,
    ),
  );

  const tsc = join(fixture, 'node_modules', 'typescript', 'bin', 'tsc');

  const result = spawnSync(process.execPath, [tsc, '-p', config, '--pretty', 'false'], {
    cwd: fixture,
    encoding: 'utf8',
  });

  const errors = `${result.stdout}${result.stderr}`
    .split('\n')
    .filter((line) => /error TS\d+/.test(line));

  // Declarations of @noctcore packages and the fixture's own files are ours;
  // anything else under node_modules belongs to a third party.
  const ours = errors.filter(
    (line) => !line.startsWith('node_modules/') || line.startsWith('node_modules/@noctcore/'),
  );

  const theirs = errors.length - ours.length;
  // Known errors are findings in our own declarations that wait for a source
  // change. Each is listed with its reason; one that stops occurring must go.
  const known = KNOWN_ERRORS.filter((entry) => entry.modes.includes(mode.name));

  const unexpected = ours.filter(
    (line) =>
      !known.some(
        (entry) => line.startsWith(`${entry.file}(`) && line.includes(`error ${entry.code}`),
      ),
  );

  for (const entry of known) {
    const hit = ours.some(
      (line) => line.startsWith(`${entry.file}(`) && line.includes(`error ${entry.code}`),
    );

    if (!hit) {
      problems.push(
        `${mode.name}: scripts/consumer-known-errors.json lists ${entry.code} in ${entry.file}, which no longer occurs: remove it`,
      );
    }
  }

  if (unexpected.length > 0) {
    problems.push(
      `${mode.name}: ${unexpected.length} type error(s)\n${unexpected.map((l) => `    ${l}`).join('\n')}`,
    );
  }

  console.log(
    `${mode.name}: ${unexpected.length === 0 ? 'ok' : 'FAILED'}` +
      (ours.length > unexpected.length ? ` (${ours.length - unexpected.length} known)` : '') +
      (theirs > 0 ? ` (${theirs} error(s) inside third-party declarations, ignored)` : ''),
  );
}

/** Bundles one entry for a worker target and returns the Node-only imports it reaches. */
async function nodeImports(fixture: string, specifier: string): Promise<string[]> {
  const found = new Set<string>();

  const detect: Plugin = {
    name: 'detect-node-imports',
    setup(b) {
      b.onResolve({ filter: /^[^./]/ }, (args) => {
        const name = args.path;

        const isNode =
          name.startsWith('node:') || BUILTINS.has(name) || NATIVE_MODULES.includes(name);

        if (isNode) {
          found.add(name);

          return { path: name, external: true };
        }

        // Our own packages are bundled; any other bare import is a peer or a
        // dependency the consumer installs, so it stays external.
        const own = [...workspaceNames].some((n) => name === n || name.startsWith(`${n}/`));

        return own ? undefined : { path: name, external: true };
      });
    },
  };

  await build({
    stdin: { contents: `export * from '${specifier}';`, resolveDir: fixture, loader: 'ts' },
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    conditions: ['workerd', 'worker', 'browser'],
    treeShaking: false,
    logLevel: 'silent',
    plugins: [detect],
  });

  return [...found].sort();
}

async function checkEdge(fixture: string, specifiers: readonly string[]): Promise<void> {
  const stale = new Set(Object.keys(NODE_ONLY));

  for (const spec of specifiers) {
    const imports = await nodeImports(fixture, spec).catch((error: unknown) => {
      problems.push(`edge bundle of ${spec} failed: ${String(error)}`);

      return undefined;
    });

    if (imports === undefined) continue;

    const allowed = Object.hasOwn(NODE_ONLY, spec);

    if (allowed && imports.length > 0) stale.delete(spec);

    if (!allowed && imports.length > 0) {
      problems.push(
        `${spec} imports ${imports.join(', ')}: an entry point that reaches a Node built-in or a native module ` +
          'must be listed in scripts/node-only-entries.json with a reason, or lose the import',
      );
    }

    console.log(`edge ${spec}: ${imports.length === 0 ? 'no Node imports' : imports.join(', ')}`);
  }

  for (const spec of stale) {
    if (!specifiers.includes(spec)) {
      problems.push(`scripts/node-only-entries.json names ${spec}, which is not an entry point`);
    } else {
      problems.push(
        `scripts/node-only-entries.json lists ${spec}, but it no longer imports a Node built-in or native module: remove it`,
      );
    }
  }
}

const scratch = mkdtempSync(join(tmpdir(), 'consumer-check-'));

try {
  const tarballs = new Map<string, string>();
  const tarballDir = join(scratch, 'tarballs');
  const fixture = join(scratch, 'fixture');

  mkdirSync(tarballDir);
  mkdirSync(join(fixture, 'src'), { recursive: true });

  for (const { dir, manifest } of published) {
    const tarball = packPackage(dir, tarballDir);

    if (tarball === undefined) throw new Error(`bun pm pack failed for ${manifest.name}`);

    tarballs.set(manifest.name, tarball);
  }

  if (!installFixture(fixture, tarballs)) throw new Error('installing the packed tarballs failed');

  // Read the entry points from what was installed, not from the source tree.
  const specifiers = published.flatMap(({ manifest }) => {
    const installed = JSON.parse(
      readFileSync(join(fixture, 'node_modules', manifest.name, 'package.json'), 'utf8'),
    ) as PackageManifest;

    return entrySpecifiers(installed);
  });

  writeFileSync(join(fixture, 'src', 'consumer.mts'), importLines(specifiers, 'esm'));
  writeFileSync(join(fixture, 'src', 'consumer.cts'), importLines(specifiers, 'cjs'));

  console.log(`\n=== type check of ${specifiers.length} entry point(s), skipLibCheck false`);

  for (const mode of MODES) typecheck(fixture, mode);

  console.log(`\n=== edge bundle of ${specifiers.length} entry point(s)`);
  await checkEdge(fixture, specifiers);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

if (problems.length > 0) {
  console.error(`\nconsumer check failed:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
  process.exit(1);
}

console.log('\nconsumer check ok');
