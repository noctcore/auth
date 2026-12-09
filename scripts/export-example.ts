/**
 * Copies an example out of the repository the way
 * `npx degit noctcore/auth/examples/<name>` does, so CI can install and test
 * the copy with no workspace around it.
 *
 * degit downloads GitHub's source tarball (the files git tracks, minus those
 * .gitattributes marks `export-ignore`) and copies the example's folder as it
 * is: nothing in it is rewritten. This script copies the same files from the
 * working tree (tracked or new, not ignored, not export-ignored), so an
 * uncommitted change is tested too, and refuses an example that a copy could
 * not install:
 *
 * - every `@noctcore/*` dependency must be `^<the package's current version>`.
 *   `workspace:*` installs nowhere outside the workspace, and an older range
 *   would give a copy the last release instead of the code it was written for;
 * - no copied file may point outside the example's folder (a relative import,
 *   a `new URL('..', import.meta.url)`, a tsconfig `extends`): the folder is
 *   all a copy gets.
 *
 * With `--tarballs <dir>` (the CI check) the `@noctcore/*` dependencies point
 * at the tarballs `--pack` wrote, and an npm `overrides` entry sends every
 * published package there too, so the packages' dependencies on each other
 * resolve to the code under test, not to the registry. With `--latest` (the
 * weekly drift check) every dependency is set to its newest published version.
 * Without either, the copy is byte for byte what degit gives.
 *
 *   bun run build && bun scripts/export-example.ts --pack <tarballs>
 *   bun scripts/export-example.ts <name> <dir> [--tarballs <tarballs> | --latest]
 *   bun scripts/export-example.ts --check-lock <dir>
 *   bun scripts/export-example.ts --check-published <dir>
 *
 * `--check-lock`, run after `npm install` in a tarball copy, fails unless
 * package-lock.json has at least one `@noctcore/*` entry (matched by install
 * path or `name`) and every one came from a `file:` tarball (no link entries
 * or aliases to other packages).
 *
 * `--check-published`, run after `npm install` from the npm registry in
 * `kit-smoke`, fails unless package-lock.json has at least one `@noctcore/*`
 * entry (matched by install path or `name`) and every one lives under
 * `node_modules/`, is not a link entry, names a published workspace package at
 * its exact current version, and resolved from an `https://` URL.
 *
 * <dir> must be outside the repository (so no parent package.json, lockfile or
 * tsconfig leaks in) and empty or missing.
 */
import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packPackage, publishedPackages, type PackageManifest } from './package-tarballs.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));

type Dependencies = Record<string, string>;

interface KitManifest {
  dependencies?: Dependencies;
  devDependencies?: Dependencies;
  overrides?: Dependencies;
  [key: string]: unknown;
}

/** The example folders under examples/. */
export function exampleNames(): string[] {
  return readdirSync(join(ROOT, 'examples'), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
}

function git(args: readonly string[], input?: string): string {
  const result = spawnSync('git', args, { cwd: ROOT, encoding: 'utf8', input });

  if (result.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${result.stderr}`);

  return result.stdout;
}

/**
 * The files a copy of the example gets, relative to its folder: tracked or new
 * and not ignored, present in the working tree, and not export-ignored.
 */
export function kitFiles(name: string): string[] {
  const folder = `examples/${name}/`;

  const candidates = git([
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    folder,
  ])
    .split('\0')
    .filter((file) => file !== '' && existsSync(join(ROOT, file)));

  // -z output is path, attribute, value triples, each NUL terminated.
  const attributes = git(
    ['check-attr', '-z', '--stdin', 'export-ignore'],
    candidates.join('\0'),
  ).split('\0');

  const ignored = new Set<string>();

  for (let i = 0; i + 2 < attributes.length; i += 3) {
    if (attributes[i + 2] === 'set') ignored.add(attributes[i] ?? '');
  }

  return [...new Set(candidates)]
    .filter((file) => !ignored.has(file))
    .map((file) => file.slice(folder.length))
    .sort();
}

/** Problems with the `@noctcore/*` dependency ranges, empty when every one is `^<current version>`. */
export function manifestProblems(
  manifest: KitManifest,
  packages: readonly PackageManifest[],
): string[] {
  const versions = new Map(packages.map((pkg) => [pkg.name, pkg.version]));
  const problems: string[] = [];

  for (const field of ['dependencies', 'devDependencies'] as const) {
    for (const [name, range] of Object.entries(manifest[field] ?? {})) {
      if (!name.startsWith('@noctcore/')) continue;

      const version = versions.get(name);

      if (version === undefined) problems.push(`${field}: ${name} is not a published package`);
      else if (range !== `^${version}`)
        problems.push(`${field}: ${name} is "${range}", expected "^${version}"`);
    }
  }

  return problems;
}

const SPECIFIER =
  /(?:\bfrom\s+|\bimport\s*\(\s*|\bimport\s*(?=["'])|\brequire\s*\(\s*|\bnew URL\(\s*|"extends"\s*:\s*)["'](\.{1,2}(?:\/[^"']*)?)["']/gu;

/** Each relative reference in a copied file that resolves outside the example's folder, as `file: specifier`. */
export function outsideReferences(kitRoot: string, files: readonly string[]): string[] {
  const found: string[] = [];

  for (const file of files) {
    if (!/\.(?:[cm]?[jt]sx?|json)$/u.test(file)) continue;

    const text = readFileSync(join(kitRoot, file), 'utf8');

    for (const match of text.matchAll(SPECIFIER)) {
      const specifier = match[1] ?? '';
      const target = relative(kitRoot, resolve(kitRoot, dirname(file), specifier));

      if (target.startsWith('..') || isAbsolute(target)) found.push(`${file}: ${specifier}`);
    }
  }

  return found;
}

/** The tarball `bun pm pack` writes for a package, e.g. noctcore-auth-prisma-0.14.0.tgz. */
export function tarballName(pkg: PackageManifest): string {
  return `${pkg.name.replace(/^@/u, '').replace('/', '-')}-${pkg.version}.tgz`;
}

/** The manifest with every `@noctcore/*` dependency, and an override per published package, on the tarballs. */
export function onTarballs(
  manifest: KitManifest,
  packages: readonly PackageManifest[],
  tarballs: string,
): KitManifest {
  const spec = new Map(
    packages.map((pkg) => [
      pkg.name,
      `file:${resolve(tarballs, tarballName(pkg)).replaceAll('\\', '/')}`,
    ]),
  );

  const swap = (deps: Dependencies = {}): Dependencies =>
    Object.fromEntries(
      Object.entries(deps).map(([name, range]) => [name, spec.get(name) ?? range]),
    );

  return {
    ...manifest,
    dependencies: swap(manifest.dependencies),
    devDependencies: swap(manifest.devDependencies),
    overrides: { ...manifest.overrides, ...Object.fromEntries(spec) },
  };
}

/** The manifest with every dependency on its newest published version. */
export function onLatest(manifest: KitManifest): KitManifest {
  const latest = (deps: Dependencies = {}): Dependencies =>
    Object.fromEntries(Object.keys(deps).map((name) => [name, 'latest']));

  return {
    ...manifest,
    dependencies: latest(manifest.dependencies),
    devDependencies: latest(manifest.devDependencies),
  };
}

const SCOPED_INSTALL_PATH = /(?:^|\/)node_modules\/(@noctcore\/[^/]+)$/u;

const NODE_MODULES_PATH =
  /^(?:node_modules\/(?:@[^/]+\/)?[^/]+\/)*node_modules\/(?:@[^/]+\/)?[^/]+$/u;

function isNodeModulesPath(path: string): boolean {
  if (!NODE_MODULES_PATH.test(path)) return false;

  return !path.split('/').some((segment) => segment === '.' || segment === '..');
}

function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

export interface LockfileEntry {
  readonly name?: string;
  readonly version?: string;
  readonly resolved?: string;
  readonly link?: boolean;
}

export interface Lockfile {
  readonly packages?: Record<string, LockfileEntry>;
}

interface ScopedLockEntry {
  readonly path: string;
  readonly pathName: string | undefined;
  readonly entryName: string | undefined;
  readonly entry: Record<string, unknown> | undefined;
  readonly label: string;
}

type LockfileRead =
  | { readonly ok: true; readonly path: string; readonly lockfile: unknown }
  | { readonly ok: false; readonly path: string; readonly error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function lockfilePackages(lockfile: unknown): Record<string, unknown> | undefined {
  if (!isRecord(lockfile)) return undefined;

  const pkgs = lockfile['packages'];

  return isRecord(pkgs) ? pkgs : undefined;
}

/**
 * Every non-root lockfile entry belonging to `@noctcore/*`, matched either by
 * its `node_modules/@noctcore/<name>` install path or by its `name` field (for
 * npm aliases such as `foo@npm:@noctcore/auth@x`).
 */
function scopedLockEntries(pkgs: Record<string, unknown>): ScopedLockEntry[] {
  const entries: ScopedLockEntry[] = [];

  for (const [path, raw] of Object.entries(pkgs)) {
    if (path === '') continue;

    const pathName = SCOPED_INSTALL_PATH.exec(path)?.[1];
    const entry = isRecord(raw) ? raw : undefined;
    const rawName = entry?.['name'];
    const entryName = typeof rawName === 'string' && rawName !== '' ? rawName : undefined;
    const isScopedName = entryName !== undefined && entryName.startsWith('@noctcore/');

    if (pathName === undefined && !isScopedName) continue;

    const label =
      entryName !== undefined && entryName !== pathName ? `${path} (${entryName})` : path;

    entries.push({ path, pathName, entryName, entry, label });
  }

  return entries;
}

function readLockfile(dir: string): LockfileRead {
  const lockfilePath = join(resolve(dir), 'package-lock.json');

  if (!existsSync(lockfilePath))
    return { ok: false, path: lockfilePath, error: `no ${lockfilePath}: run npm install first` };

  let text: string;

  try {
    text = readFileSync(lockfilePath, 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);

    return { ok: false, path: lockfilePath, error: `cannot read ${lockfilePath}: ${detail}` };
  }

  try {
    return { ok: true, path: lockfilePath, lockfile: JSON.parse(text) as unknown };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);

    return { ok: false, path: lockfilePath, error: `${lockfilePath} is not valid JSON: ${detail}` };
  }
}

/**
 * The `@noctcore/*` entries in an npm lockfile (top-level, nested, or aliased
 * via `name`) that did not come from a `file:` tarball, plus structural errors
 * when the lockfile has no `packages` map or no `@noctcore/*` entries at all.
 * Empty when every `@noctcore/*` package came from a tarball.
 */
export function registryInstalls(lockfile: unknown): string[] {
  const pkgs = lockfilePackages(lockfile);

  if (pkgs === undefined) return ['package-lock.json has no packages map'];

  const entries = scopedLockEntries(pkgs);

  if (entries.length === 0) return ['no @noctcore/* package found in package-lock.json'];

  const problems: string[] = [];

  for (const { path, pathName, entryName, entry, label } of entries) {
    if (entry === undefined) {
      problems.push(`${label} (invalid entry)`);
      continue;
    }

    const rawName = entry['name'];

    if (rawName !== undefined && (typeof rawName !== 'string' || rawName === '')) {
      problems.push(`${path} (invalid name field)`);
      continue;
    }

    const rawLink = entry['link'];

    if (rawLink !== undefined && typeof rawLink !== 'boolean') {
      problems.push(`${label} (non-boolean link field)`);
      continue;
    }

    const rawResolved = entry['resolved'];

    const resolved =
      typeof rawResolved === 'string' && rawResolved !== '' ? rawResolved : undefined;

    if (rawLink === true) {
      problems.push(`${label} ${resolved ?? '(link entry)'} (link)`);
      continue;
    }

    if (pathName !== undefined && entryName !== undefined && entryName !== pathName) {
      problems.push(`${path} aliased to ${entryName}`);
      continue;
    }

    if (resolved === undefined || !resolved.startsWith('file:')) {
      problems.push(`${label} ${resolved ?? '(no resolved field)'}`);
    }
  }

  return problems;
}

/**
 * Problems with a parsed `package-lock.json` against the published workspace
 * packages. Every `@noctcore/*` entry in the resolved tree (top-level, nested,
 * or aliased via `name`) must live under `node_modules/`, not be a `link`
 * entry, belong to a published workspace package, match that package's exact
 * version, and resolve from an `https://` registry URL. Fails closed when the
 * lockfile has no `packages` map, when `packages` is empty, or when no
 * `@noctcore/*` entries are present.
 */
export function publishedLockProblems(
  lockfile: unknown,
  packages: readonly PackageManifest[],
): string[] {
  const expected = new Map(packages.map((pkg) => [pkg.name, pkg.version]));

  if (expected.size === 0) return ['no published workspace packages to check against'];

  const pkgs = lockfilePackages(lockfile);

  if (pkgs === undefined) return ['package-lock.json has no packages map'];

  const entries = scopedLockEntries(pkgs);

  if (entries.length === 0) return ['no @noctcore/* package found in package-lock.json'];

  const problems: string[] = [];

  for (const { path, pathName, entryName, entry, label } of entries) {
    if (entry === undefined) {
      problems.push(`${label} is not an object`);
      continue;
    }

    const rawName = entry['name'];

    if (rawName !== undefined && (typeof rawName !== 'string' || rawName === '')) {
      problems.push(`${path} has an invalid name field`);
      continue;
    }

    const rawLink = entry['link'];

    if (rawLink !== undefined && typeof rawLink !== 'boolean') {
      problems.push(`${label} has a non-boolean link field`);
      continue;
    }

    const rawResolved = entry['resolved'];

    const resolved =
      typeof rawResolved === 'string' && rawResolved !== '' ? rawResolved : undefined;

    if (rawLink === true) {
      problems.push(
        `${label} is a link entry (${resolved ?? 'no resolved field'}), expected a published package`,
      );

      continue;
    }

    if (!isNodeModulesPath(path)) {
      problems.push(`${label} is outside node_modules, expected a published package`);
      continue;
    }

    if (pathName !== undefined && entryName !== undefined && entryName !== pathName) {
      problems.push(`${path} is aliased to ${entryName}`);
      continue;
    }

    const name = entryName ?? pathName ?? '';
    const want = expected.get(name);

    if (want === undefined) {
      problems.push(`${label} is not a published workspace package`);
      continue;
    }

    const rawVersion = entry['version'];

    const actualVersion =
      typeof rawVersion === 'string' && rawVersion !== '' ? rawVersion : '(no version)';

    if (rawVersion !== want) {
      problems.push(`${label} is ${actualVersion}, expected ${want}`);
      continue;
    }

    if (resolved === undefined || !isHttpsUrl(resolved)) {
      problems.push(
        `${label} resolved from ${resolved ?? '(no resolved field)'}, expected an https:// registry URL`,
      );
    }
  }

  return problems;
}

/**
 * Checks `<dir>/package-lock.json` against the published workspace packages,
 * failing closed on missing lockfile, broken JSON, or any problem reported by
 * `publishedLockProblems`.
 */
export function checkPublishedLock(
  dir: string,
  packages: readonly PackageManifest[] = publishedPackages().map(({ manifest }) => manifest),
): string[] {
  const read = readLockfile(dir);

  if (!read.ok) return [read.error];

  return publishedLockProblems(read.lockfile, packages);
}

function fail(message: string): never {
  process.stderr.write(`export-example: ${message}\n`);
  process.exit(1);
}

function pack(destination: string): void {
  mkdirSync(destination, { recursive: true });

  for (const { dir, manifest } of publishedPackages()) {
    if (!existsSync(join(dir, 'dist')))
      fail(`${manifest.name} has no dist/: run \`bun run build\` first`);

    const tarball = packPackage(dir, destination);

    if (tarball === undefined) fail(`packing ${manifest.name} failed`);

    process.stdout.write(`${tarball}\n`);
  }
}

function exportExample(
  name: string,
  destination: string,
  mode: { tarballs?: string; latest: boolean },
): void {
  const source = join(ROOT, 'examples', name);
  const target = resolve(destination);
  const fromRoot = relative(ROOT, target);

  if (!exampleNames().includes(name)) fail(`no example "${name}" (${exampleNames().join(', ')})`);
  if (!fromRoot.startsWith('..') && !isAbsolute(fromRoot))
    fail(`${target} is inside the repository; export outside it`);
  if (existsSync(target) && readdirSync(target).length > 0) fail(`${target} is not empty`);

  const packages = publishedPackages().map(({ manifest }) => manifest);
  const files = kitFiles(name);
  const manifestPath = join(source, 'package.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as KitManifest;

  const problems = [
    ...manifestProblems(manifest, packages).map((problem) => `package.json ${problem}`),
    ...outsideReferences(source, files).map(
      (reference) => `points outside the example: ${reference}`,
    ),
  ];

  if (problems.length > 0)
    fail(`examples/${name} would not work as a copy:\n  - ${problems.join('\n  - ')}`);

  for (const file of files) {
    mkdirSync(dirname(join(target, file)), { recursive: true });
    copyFileSync(join(source, file), join(target, file));
  }

  if (mode.tarballs !== undefined || mode.latest) {
    const tarballs = mode.tarballs;

    if (tarballs !== undefined) {
      const missing = packages.filter((pkg) => !existsSync(join(tarballs, tarballName(pkg))));

      if (missing.length > 0)
        fail(
          `no tarball for ${missing.map((pkg) => pkg.name).join(', ')} in ${tarballs}: run --pack`,
        );
    }

    const rewritten =
      tarballs === undefined ? onLatest(manifest) : onTarballs(manifest, packages, tarballs);

    writeFileSync(join(target, 'package.json'), `${JSON.stringify(rewritten, null, 2)}\n`);
  }

  process.stdout.write(`examples/${name} -> ${target} (${files.length} files)\n`);
}

function main(argv: readonly string[]): void {
  const [first = '', second = '', ...rest] = argv;

  if (first === '--pack' && second !== '' && rest.length === 0) {
    pack(resolve(second));

    return;
  }

  if (first === '--check-lock' && second !== '' && rest.length === 0) {
    const read = readLockfile(second);

    if (!read.ok) fail(read.error);

    const found = registryInstalls(read.lockfile);

    if (found.length > 0)
      fail(`@noctcore packages not installed from the tarballs:\n  - ${found.join('\n  - ')}`);

    process.stdout.write(`${read.path}: every @noctcore package came from a tarball\n`);

    return;
  }

  if (first === '--check-published' && second !== '' && rest.length === 0) {
    const packages = publishedPackages().map(({ manifest }) => manifest);
    const problems = checkPublishedLock(second, packages);

    if (problems.length > 0)
      fail(`published package check failed:\n  - ${problems.join('\n  - ')}`);

    process.stdout.write(
      `${join(resolve(second), 'package-lock.json')}: every @noctcore package matches the published workspace version\n`,
    );

    return;
  }

  const tarballsAt = rest.indexOf('--tarballs');
  const tarballs = tarballsAt === -1 ? undefined : rest[tarballsAt + 1];
  const latest = rest.includes('--latest');

  if (
    first === '' ||
    second === '' ||
    first.startsWith('--') ||
    (tarballsAt !== -1 && !tarballs) ||
    (latest && tarballs)
  ) {
    fail(
      'usage: bun scripts/export-example.ts --pack <tarballs>\n' +
        '       bun scripts/export-example.ts --check-lock <dir>\n' +
        '       bun scripts/export-example.ts --check-published <dir>\n' +
        '       bun scripts/export-example.ts <name> <dir> [--tarballs <tarballs> | --latest]',
    );
  }

  exportExample(first, second, {
    ...(tarballs === undefined ? {} : { tarballs: resolve(tarballs) }),
    latest,
  });
}

if (import.meta.main) main(process.argv.slice(2));
