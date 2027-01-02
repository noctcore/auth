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
 *    module file (`.mts`) and a CommonJS file (`.cts`); `node16` imports from the
 *    `.cts` file only the entries that have a `require` condition, `nodenext`
 *    imports all of them, so the CommonJS-requires-ES-module path of an ES module
 *    only package is type checked too. Errors inside third
 *    party declaration files are not ours: they are listed as a count and do not
 *    fail the check.
 * 2. Plain Node load. Every entry point is imported under plain Node ESM (and
 *    required from CommonJS where it has a `require` condition), outside any
 *    bundler, with the peers installed. A deep import into a package without an
 *    `exports` map (`next/headers` with no extension) type checks and bundles
 *    but throws ERR_MODULE_NOT_FOUND here, which is how Vitest and plain scripts
 *    meet the adapter.
 * 3. Edge bundle. Every entry point is bundled for a worker or browser target
 *    and must not import a Node built-in (`node:*`) or a native module, except
 *    the entries named in `node-only-entries.json`, each with a reason. A stale
 *    allowlist entry (one that no longer imports Node) fails too, so the list
 *    stays true. Peer dependencies are left external: they are the consumer's.
 * 4. The testing entry point in production (attack A244). Under plain Node with
 *    `NODE_ENV=production`, `createAuth` must refuse to start once
 *    `@noctcore/auth/testing` was loaded: from the ES module build next to the
 *    CommonJS one, the other way round, and from a bundle that imports only a
 *    memory store (so a bundler that drops the entry module's own top-level
 *    code under `sideEffects: false` still leaves the record). A run without
 *    the import must not get that refusal, so the check cannot pass vacuously.
 *
 * The fixture is installed the way the repo installs: from the registry with
 * `--ignore-scripts` (no lifecycle script of a downloaded package runs), with
 * the repo's `bunfig.toml` copied in so the release-age cooldown applies, and
 * every peer and tool pinned to the exact version `bun.lock` records, so the
 * versions it type checks against are the versions the repo tests. What can
 * still float is the transitive tree below those pins (there is no lockfile for
 * the scratch project); a third-party declaration file is never judged, only
 * ours.
 *
 * Run it after `bun run build`. It needs network access for the install and
 * fails with a clear message when the registry is unreachable.
 *
 *   bun scripts/check-consumer.ts
 */
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { builtinModules } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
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
  readonly message: string;
  readonly count: number;
  readonly reason: string;
}[];

const NATIVE_MODULES = ['@node-rs/argon2'];
const BUILTINS = new Set(builtinModules);

/**
 * Resolution modes under test. `cjs` is which entry points a `.cts` file
 * imports: `requirable` (those with a `require` condition), `all` (also the ES
 * module only ones, which `nodenext` lets CommonJS require since TypeScript
 * 5.8, while `node16` reports TS1471 on `import x = require(...)` and TS1479
 * on `import ... from`), or `none` (no `.cts` file).
 */
const MODES = [
  { name: 'node16', module: 'node16', moduleResolution: 'node16', cjs: 'requirable' },
  { name: 'nodenext', module: 'nodenext', moduleResolution: 'nodenext', cjs: 'all' },
  { name: 'bundler', module: 'esnext', moduleResolution: 'bundler', cjs: 'none' },
] as const;

const published = publishedPackages();
const workspaceNames = new Set(published.map(({ manifest }) => manifest.name));
const problems: string[] = [];

/** The public entry specifiers of a manifest: its `exports` keys, without package.json. */
export function entrySpecifiers(manifest: PackageManifest): string[] {
  return Object.keys(manifest.exports ?? {})
    .filter((key) => key !== './package.json')
    .map((key) => (key === '.' ? manifest.name : `${manifest.name}${key.slice(1)}`));
}

/** The entry specifiers a CommonJS file can `require`: those whose export has a `require` condition. */
export function requirableSpecifiers(manifest: PackageManifest): string[] {
  return entrySpecifiers(manifest).filter((spec) => {
    const key = spec === manifest.name ? '.' : `.${spec.slice(manifest.name.length)}`;
    const target = manifest.exports?.[key];

    return typeof target === 'object' && target !== null && 'require' in target;
  });
}

/** The entry specifiers with no `require` condition, which CommonJS loads through Node's require(esm). */
export function esmOnlySpecifiers(manifests: readonly PackageManifest[]): string[] {
  const requirable = new Set(manifests.flatMap(requirableSpecifiers));

  return manifests.flatMap(entrySpecifiers).filter((spec) => !requirable.has(spec));
}

/** The exact version `bun.lock` records for a package at the top of the tree. */
function lockedVersion(lock: string, name: string): string {
  const key = `    "${name}": ["${name}@`;
  const start = lock.indexOf(key);

  if (start === -1) throw new Error(`bun.lock has no top-level entry for ${name}`);

  const from = start + key.length;

  return lock.slice(from, lock.indexOf('"', from));
}

/** The peers every package declares, plus the tools, each at the version bun.lock pins. */
function fixtureDependencies(): Record<string, string> {
  const lock = readFileSync(join(ROOT, 'bun.lock'), 'utf8');

  const names = new Set([
    'typescript',
    '@types/node',
    // Types that the adapters' declarations name without a dependency on them.
    '@types/react',
    'rxjs',
    'reflect-metadata',
  ]);

  for (const { manifest } of published) {
    for (const name of Object.keys(manifest.peerDependencies ?? {})) names.add(name);
  }

  return Object.fromEntries([...names].sort().map((name) => [name, lockedVersion(lock, name)]));
}

export interface RequireRun {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly error?: Error | undefined;
}

export type RequireRunner = (spec: string, cwd: string) => RequireRun;

const runNodeRequire: RequireRunner = (spec, cwd) => {
  // The running process is bun; the claim is about Node, so spawn node itself.
  const result = spawnSync(
    'node',
    [
      '-e',
      `const m = require(${JSON.stringify(spec)}); if (Object.keys(m).length === 0) process.exit(3); console.log(process.version);`,
    ],
    { cwd, encoding: 'utf8', timeout: CHILD_TIMEOUT_MS },
  );

  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error,
  };
};

/**
 * Requires every ES module only entry point (no `require` condition) from a
 * CommonJS script under the running Node, which must be able to require an ES
 * module (22.12 and later, the repo's floor). The type check proves the
 * declarations; this proves the package really loads that way, so a top-level
 * await or an unsupported syntax in the build fails here. Fails when `esmOnly`
 * is empty so this step cannot pass silently while an ES module only package is
 * published.
 */
export function requireEsmOnlyEntries(
  fixture: string,
  esmOnly: readonly string[],
  report: (problem: string) => void = (problem) => {
    problems.push(problem);
  },
  run: RequireRunner = runNodeRequire,
  log: (line: string) => void = console.log,
): void {
  // Strict while @noctcore/auth-nestjs publishes no `require` condition so this
  // step cannot pass vacuously. If @noctcore/auth-nestjs ever ships a `require`
  // condition again (leaving no ES module only package in the workspace), remove
  // this empty-list error and update the workspace pin in scripts/check-consumer.test.ts.
  if (esmOnly.length === 0) {
    report(
      'no ES module only entry point was found to require from CommonJS: expected at least one entry without a require condition',
    );

    return;
  }

  for (const spec of esmOnly) {
    const result = run(spec, fixture);

    if (result.status === 0) {
      log(`require ${spec}: loads from CommonJS on node ${result.stdout.trim()}`);
    } else {
      report(
        `require('${spec}') from CommonJS failed (node exit ${result.status}${result.error ? `, ${String(result.error)}` : ''}): ${`${result.stdout}${result.stderr}`.trim()}`,
      );
    }
  }
}

/**
 * `server-only` (a dependency of the Next.js adapter) throws unless the
 * `react-server` condition is set, which is how Next.js loads server code (this
 * repo's own rsc Vitest project sets it too; Vitest does not by default). Only
 * the adapter needs it; every other package loads under default conditions.
 */
const SERVER_CONDITION = ['--conditions=react-server'];

/** The Node flags to load one entry: the react-server condition for the Next.js adapter only. */
function conditionsFor(spec: string): string[] {
  return spec === '@noctcore/auth-nextjs' || spec.startsWith('@noctcore/auth-nextjs/')
    ? SERVER_CONDITION
    : [];
}

/** Longest a single Node child may run before the check treats it as hung. */
const CHILD_TIMEOUT_MS = 60_000;

/**
 * Loads every entry point under plain Node: `import()` from an ES module, and
 * `require()` for the entries that have a `require` condition. Nothing bundles
 * or rewrites a specifier here, so an extensionless deep import into a package
 * without an `exports` map fails the way it does in a Vitest run or a script.
 */
function loadEntriesUnderNode(
  fixture: string,
  specifiers: readonly string[],
  requirable: readonly string[],
): void {
  const attempts = [
    ...specifiers.map((spec) => ({
      label: `import ${spec}`,
      args: [
        ...conditionsFor(spec),
        '--input-type=module',
        '-e',
        `await import(${JSON.stringify(spec)}); console.log(process.version);`,
      ],
    })),
    ...requirable.map((spec) => ({
      label: `require ${spec}`,
      args: [
        ...conditionsFor(spec),
        '-e',
        `require(${JSON.stringify(spec)}); console.log(process.version);`,
      ],
    })),
  ];

  for (const { label, args } of attempts) {
    // The running process is bun; the claim is about Node, so spawn node itself.
    const result = spawnSync('node', args, {
      cwd: fixture,
      encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS,
    });

    if (result.status === 0) {
      console.log(`${label}: loads on node ${result.stdout.trim()}`);
    } else {
      problems.push(
        `${label} failed under plain Node (exit ${result.status}${result.error ? `, ${String(result.error)}` : ''}): ${`${result.stdout}${result.stderr}`.trim()}`,
      );
    }
  }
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

  // The repo's cooldown (minimumReleaseAge) applies to the scratch project too.
  copyFileSync(join(ROOT, 'bunfig.toml'), join(fixture, 'bunfig.toml'));

  const result = spawnSync(process.execPath, ['install', '--ignore-scripts', '--no-save'], {
    cwd: fixture,
    stdio: 'inherit',
  });

  return result.status === 0;
}

/**
 * Checks that every package that depends on `@noctcore/auth` resolves it to the
 * copy installed from the packed tarball (the fixture's top-level one), not to a
 * nested or registry copy: Node resolution from each package's real directory.
 * It first proves that each top-level installed package holds the files of its
 * packed tarball (unpacked beside the fixture), so the top-level copy that the
 * resolution is compared with is itself the tarball and not a registry copy.
 */
function checkAuthResolution(
  fixture: string,
  tarballs: ReadonlyMap<string, string>,
  unpackDir: string,
): void {
  const before = problems.length;

  for (const [name, tarball] of tarballs) {
    const target = join(unpackDir, name.replace(/\W/gu, '_'));

    mkdirSync(target, { recursive: true });

    const unpacked = spawnSync('tar', ['-xzf', tarball, '-C', target], { encoding: 'utf8' });

    if (unpacked.status !== 0) {
      problems.push(
        `could not unpack ${tarball} to compare it with the install: ${unpacked.stderr}`,
      );

      continue;
    }

    const root = join(target, 'package');
    const installed = join(fixture, 'node_modules', name);

    const differing = readdirSync(root, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => relative(root, join(entry.parentPath, entry.name)))
      .filter((file) => {
        const copy = join(installed, file);

        return !existsSync(copy) || !readFileSync(copy).equals(readFileSync(join(root, file)));
      });

    if (differing.length > 0) {
      problems.push(
        `${name} in the fixture differs from its packed tarball (${differing.slice(0, 3).join(', ')}): it was not installed from the tarball`,
      );
    }
  }

  const top = join(fixture, 'node_modules', '@noctcore', 'auth', 'package.json');

  if (!existsSync(top)) {
    problems.push('the fixture has no @noctcore/auth installed from its tarball');

    return;
  }

  const expected = realpathSync(top);
  let checked = 0;

  for (const { manifest } of published) {
    const needs = { ...manifest.dependencies, ...manifest.peerDependencies };

    if (manifest.name === '@noctcore/auth' || !('@noctcore/auth' in needs)) continue;

    checked += 1;

    let dir = realpathSync(join(fixture, 'node_modules', manifest.name));
    let found: string | undefined;

    while (found === undefined) {
      const candidate = join(dir, 'node_modules', '@noctcore', 'auth', 'package.json');

      if (existsSync(candidate)) found = realpathSync(candidate);
      else if (dirname(dir) === dir) break;
      else dir = dirname(dir);
    }

    if (found !== expected) {
      problems.push(
        `${manifest.name} resolves @noctcore/auth to ${found ?? 'nothing'}, not the packed tarball at ${expected}`,
      );
    }
  }

  if (checked === 0) problems.push('no package that depends on @noctcore/auth was checked');

  if (problems.length === before)
    console.log(
      'installs match the packed tarballs; @noctcore/auth resolves to its tarball copy for every adapter',
    );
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
        include:
          mode.cjs === 'none'
            ? ['src/consumer.mts']
            : ['src/consumer.mts', `src/consumer.${mode.cjs}.cts`],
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

  const output = `${result.stdout}${result.stderr}`;

  if (result.error !== undefined || result.status === null) {
    problems.push(`${mode.name}: tsc did not run to the end (${String(result.error ?? 'killed')})`);

    return;
  }

  const errors = output.split('\n').filter((line) => /error TS\d+:/u.test(line));

  if (result.status !== 0 && errors.length === 0) {
    problems.push(`${mode.name}: tsc exited ${result.status} without a diagnostic:\n${output}`);

    return;
  }

  // tsc exits 1 or 2 when it reports diagnostics (outputs skipped or generated);
  // any other status with diagnostics printed is a crash after partial output.
  if (errors.length > 0 && result.status !== 1 && result.status !== 2) {
    problems.push(
      `${mode.name}: tsc exited ${result.status} after printing ${errors.length} diagnostic(s), not 1 or 2:\n${output}`,
    );

    return;
  }

  // A path as written in a diagnostic, with the package manager's own layout
  // (node_modules/.bun/@noctcore+auth@.../node_modules/@noctcore/auth) folded
  // back to node_modules/@noctcore/auth.
  const normal = (line: string) =>
    line
      .replaceAll('\\', '/')
      .replace(
        /node_modules\/\.bun\/@noctcore\+[^/]+\/node_modules\/@noctcore\//gu,
        'node_modules/@noctcore/',
      );

  // Our declarations (@noctcore packages) and the fixture's own files are ours;
  // anything else belongs to a third party. A diagnostic with no file (a
  // configuration error) is ours too.
  const ours = errors.map(normal).filter((line) => {
    const file = /^(.*?)\(\d+,\d+\): error /u.exec(line)?.[1];

    return (
      file === undefined || file.startsWith('src/') || file.includes('node_modules/@noctcore/')
    );
  });

  const theirs = errors.length - ours.length;
  const known = KNOWN_ERRORS.filter((entry) => entry.modes.includes(mode.name));

  const matches = (entry: (typeof KNOWN_ERRORS)[number], line: string) =>
    line.startsWith(`${entry.file}(`) &&
    line.includes(`error ${entry.code}:`) &&
    line.includes(entry.message);

  // Known errors are findings in our own declarations that wait for a source
  // change. Each pins its code, a piece of its message and how often it occurs;
  // one more or one fewer fails, so a new error in the same file cannot hide.
  const unexpected = ours.filter((line) => !known.some((entry) => matches(entry, line)));

  for (const entry of known) {
    const seen = ours.filter((line) => matches(entry, line)).length;

    if (seen !== entry.count) {
      problems.push(
        `${mode.name}: scripts/consumer-known-errors.json expects ${entry.count} x ${entry.code} "${entry.message}" in ${entry.file}, found ${seen}: update or remove it`,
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

/** What `createAuth` says when the testing entry point is loaded under production. */
const TEST_HELPERS_REFUSAL =
  'createAuth refused to start: @noctcore/auth/testing is loaded in this process and NODE_ENV is production';

/** A script that calls `createAuth` with `auth` and prints what it threw, or `started`. */
const startLine = (auth: string) =>
  `try { ${auth}.createAuth({}); console.log('started'); } catch (error) { console.log(String(error?.message)); }`;

/** Runs `args` under plain Node in `fixture` with NODE_ENV=production; answers what it printed. */
function underProduction(fixture: string, args: readonly string[]): string {
  const result = spawnSync('node', args, {
    cwd: fixture,
    encoding: 'utf8',
    timeout: CHILD_TIMEOUT_MS,
    env: { ...process.env, NODE_ENV: 'production' },
  });

  return `${result.stdout}${result.stderr}${result.error ? String(result.error) : ''}`.trim();
}

async function checkTestHelpersRefused(fixture: string): Promise<void> {
  const bundle = await build({
    stdin: {
      contents: [
        "import { MemoryUserStore } from '@noctcore/auth/testing';",
        "import * as auth from '@noctcore/auth';",
        'new MemoryUserStore();',
        startLine('auth'),
      ].join('\n'),
      resolveDir: fixture,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'node',
    logLevel: 'silent',
  });

  writeFileSync(join(fixture, 'store-only-bundle.mjs'), bundle.outputFiles[0]?.text ?? '');

  const attempts = [
    {
      label: 'the ES module testing entry, then the CommonJS createAuth',
      args: [
        '--input-type=module',
        '-e',
        [
          "await import('@noctcore/auth/testing');",
          "const { createRequire } = await import('node:module');",
          "const auth = createRequire(`${process.cwd()}/`)('@noctcore/auth');",
          startLine('auth'),
        ].join(' '),
      ],
      refused: true,
    },
    {
      label: 'the CommonJS testing entry, then the ES module createAuth',
      args: [
        '-e',
        [
          "require('@noctcore/auth/testing');",
          `import('@noctcore/auth').then((auth) => { ${startLine('auth')} });`,
        ].join(' '),
      ],
      refused: true,
    },
    {
      label: 'a bundle that imports only a memory store',
      args: ['store-only-bundle.mjs'],
      refused: true,
    },
    {
      label: 'no testing import (the control)',
      args: [
        '--input-type=module',
        '-e',
        `const auth = await import('@noctcore/auth'); ${startLine('auth')}`,
      ],
      refused: false,
    },
  ];

  for (const { label, args, refused } of attempts) {
    const printed = underProduction(fixture, args);

    if (printed.includes(TEST_HELPERS_REFUSAL) === refused) {
      console.log(`${label}: ${refused ? 'refused' : 'not refused for the testing entry'}`);
    } else {
      problems.push(
        `${label}: createAuth under NODE_ENV=production ${refused ? 'did not refuse the loaded testing entry point' : 'refused a testing entry point nothing loaded'}: ${printed}`,
      );
    }
  }
}

async function main(): Promise<void> {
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

    if (!installFixture(fixture, tarballs)) {
      throw new Error(
        'installing the packed tarballs and their peers failed: check:consumer installs from the npm registry, so it needs network access (and the peers pinned in bun.lock must be older than the cooldown in bunfig.toml)',
      );
    }

    checkAuthResolution(fixture, tarballs, join(scratch, 'unpacked'));

    // Read the entry points from what was installed, not from the source tree.
    const installedManifests = published.map(
      ({ manifest }) =>
        JSON.parse(
          readFileSync(join(fixture, 'node_modules', manifest.name, 'package.json'), 'utf8'),
        ) as PackageManifest,
    );

    const specifiers = installedManifests.flatMap(entrySpecifiers);

    // node16 cannot require an ES module only entry (no `require` condition; TS1471 on
    // `import x = require(...)`, TS1479 on `import ... from`), so its `.cts` file imports
    // the requirable ones; nodenext imports every entry, which type checks the
    // CommonJS-requires-ESM path of an ES module only package.
    const requirable = installedManifests.flatMap(requirableSpecifiers);

    writeFileSync(join(fixture, 'src', 'consumer.mts'), importLines(specifiers, 'esm'));
    writeFileSync(join(fixture, 'src', 'consumer.requirable.cts'), importLines(requirable, 'cjs'));
    writeFileSync(join(fixture, 'src', 'consumer.all.cts'), importLines(specifiers, 'cjs'));

    console.log(`\n=== type check of ${specifiers.length} entry point(s), skipLibCheck false`);

    for (const mode of MODES) typecheck(fixture, mode);

    console.log('\n=== CommonJS require of the ES module only entry points');

    const esmOnly = esmOnlySpecifiers(installedManifests);

    requireEsmOnlyEntries(fixture, esmOnly);

    console.log('\n=== plain Node load of every entry point');
    loadEntriesUnderNode(fixture, specifiers, requirable);

    console.log(`\n=== edge bundle of ${specifiers.length} entry point(s)`);
    await checkEdge(fixture, specifiers);

    console.log('\n=== the testing entry point under NODE_ENV=production');
    await checkTestHelpersRefused(fixture);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  if (problems.length > 0) {
    console.error(`\nconsumer check failed:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
    process.exit(1);
  }

  console.log('\nconsumer check ok');
}

if (import.meta.main) await main();
