/**
 * Checks what each published package would look like on npm, from the packed
 * tarball rather than the source tree.
 *
 * Every package is a tsup build, ESM plus CommonJS with its own declarations
 * (`@noctcore/auth-nestjs` is ES module only, with no `require` condition), and
 * the manifest is what decides which file a consumer gets.
 * A manifest that pointed one `types` entry at both conditions handed CommonJS
 * TypeScript consumers ESM declarations for a `.cjs` file, and nothing in the
 * build or the tests noticed, because both only read the source.
 *
 * So for each package that is not private, this packs it with `bun pm pack` and
 * checks the result four ways:
 *
 * - the tarball carries a `LICENSE` with the same text as the root one;
 * - a package whose build bundles others carries their notices, up to date
 *   (`third-party-notices.ts`);
 * - publint: the manifest fields, `exports` ordering and the files they name;
 * - @arethetypeswrong/cli: which declarations each module resolution mode
 *   actually resolves, compared with the JavaScript it loads.
 *
 * Run it after `bun run build`; it exits non-zero if any check fails for any
 * package.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { packPackage, publishedPackages } from './package-tarballs.js';
import { NOTICES_FILE, renderNotices } from './third-party-notices.js';

// Line endings are normalised so a Windows checkout compares equal.
const normalise = (text: string): string => text.replaceAll('\r\n', '\n');

const rootLicense = normalise(readFileSync(new URL('../LICENSE', import.meta.url), 'utf8'));

if (rootLicense.trim() === '') throw new Error('the root LICENSE is empty');

/** The text of one file in the tarball, or undefined when it is not there. */
function packed(tarball: string, file: string): string | undefined {
  // A bare file name with `cwd`, because GNU tar reads `C:\...` as a remote host.
  const result = spawnSync('tar', ['-xzOf', basename(tarball), `package/${file}`], {
    cwd: dirname(tarball),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });

  return result.status === 0 ? normalise(result.stdout) : undefined;
}

function run(command: string, args: readonly string[], cwd: string): boolean {
  // process.execPath is the running bun, so `bun x <bin>` resolves the pinned
  // root devDependency on macOS, Linux and Windows alike, without a shell.
  const result = spawnSync(process.execPath, ['x', command, ...args], {
    cwd,
    stdio: 'inherit',
  });

  return result.status === 0;
}

const published = publishedPackages();

const scratch = mkdtempSync(join(tmpdir(), 'package-shape-'));
const failed: string[] = [];

try {
  for (const { dir, manifest } of published) {
    console.log(`\n=== ${manifest.name}`);
    const tarball = packPackage(dir, scratch);

    if (tarball === undefined) {
      failed.push(`${manifest.name} (bun pm pack failed)`);
      continue;
    }

    if (packed(tarball, 'LICENSE') !== rootLicense) {
      failed.push(`${manifest.name} (LICENSE missing from the tarball, or not the root text)`);
    }

    if (packed(tarball, NOTICES_FILE) !== renderNotices(dir)) {
      failed.push(
        `${manifest.name} (${NOTICES_FILE} does not match the bundled packages: run ` +
          '`bun run notices:update`, and list it in `files`)',
      );
    }

    const lintOk = run('publint', ['--strict'], dir);

    // `node16` skips the legacy `node10` resolution mode, which ignores
    // `exports` and so can never see lint-meta-rules' subpath entries. Every
    // supported consumer (Node 22, ESLint 9+ flat config) resolves through
    // `exports`, which `node16` and `bundler` both check.
    // A package whose `exports` carry no `require` condition is ES module only
    // on purpose (NestJS 12 is too), so a CommonJS `require` resolving to ESM
    // is its documented shape, not a finding. Every other rule still applies.
    const esmOnly = !JSON.stringify(manifest.exports ?? {}).includes('"require"');

    const typesOk = run(
      'attw',
      [
        tarball,
        '--profile',
        'node16',
        '--format',
        'table-flipped',
        ...(esmOnly ? ['--ignore-rules', 'cjs-resolves-to-esm'] : []),
      ],
      dir,
    );

    if (!lintOk) failed.push(`${manifest.name} (publint)`);
    if (!typesOk) failed.push(`${manifest.name} (attw)`);
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

if (failed.length > 0) {
  console.error(`\npackage shape check failed for:\n${failed.map((f) => `  - ${f}`).join('\n')}`);
  process.exit(1);
}

console.log(`\npackage shape ok: ${published.length} package(s)`);
