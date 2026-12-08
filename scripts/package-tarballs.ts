/**
 * The published packages and their packed tarballs, shared by the scripts that
 * check what a consumer would install (`check-package-shape.ts`,
 * `check-consumer.ts`), so packing is done one way.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PACKAGES = fileURLToPath(new URL('../packages/', import.meta.url));

export interface PackageManifest {
  readonly name: string;
  readonly version: string;
  readonly private?: boolean;
  readonly exports?: Readonly<Record<string, unknown>>;
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
}

export interface PublishedPackage {
  readonly dir: string;
  readonly manifest: PackageManifest;
}

/** Every workspace package that is not private, sorted by folder name. */
export function publishedPackages(): readonly PublishedPackage[] {
  return readdirSync(PACKAGES)
    .sort()
    .map((dir) => ({
      dir: join(PACKAGES, dir),
      manifest: JSON.parse(
        readFileSync(join(PACKAGES, dir, 'package.json'), 'utf8'),
      ) as PackageManifest,
    }))
    .filter(({ manifest }) => manifest.private !== true);
}

/**
 * Packs one package with `bun pm pack` into `destination` and returns the
 * tarball path, or undefined when packing failed. process.execPath is the
 * running bun, so this works on macOS, Linux and Windows without a shell.
 */
export function packPackage(dir: string, destination: string): string | undefined {
  const before = new Set(readdirSync(destination));

  const packed = spawnSync(
    process.execPath,
    ['pm', 'pack', '--destination', destination, '--quiet'],
    { cwd: dir, stdio: ['ignore', 'ignore', 'inherit'] },
  );

  const tarball = readdirSync(destination).find((file) => !before.has(file));

  return packed.status === 0 && tarball !== undefined ? join(destination, tarball) : undefined;
}
