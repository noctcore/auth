/**
 * The `THIRD_PARTY_NOTICES` file of a published package whose build bundles
 * other packages: their licences require the notice to travel with the code.
 *
 * What is bundled is read from the built `dist`, not from the bundler config, so
 * a package that arrives through another dependency, or a second version of one,
 * is listed too. Each source map names the files its output was built from; the
 * version and licence text come from the installed copy of that file's package.
 *
 * `bun run notices:update` writes the files (after `bun run build`), and
 * `bun run check:package` fails when one is out of date or left out of a tarball.
 */
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { publishedPackages } from './package-tarballs.js';

export const NOTICES_FILE = 'THIRD_PARTY_NOTICES';

export interface BundledPackage {
  readonly name: string;
  readonly version: string;
  readonly license: string;
  readonly text: string;
}

const LICENSE_FILE = /^(licen[cs]e|copying)(\.|$)/iu;
// The comment esbuild puts before each module it copies into an unminified output.
const BUNDLED_MODULE_COMMENT = /^\s*\/\/ .*node_modules\//mu;

const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The folder of the installed package a file belongs to, if it is in `node_modules`. */
function packageRoot(file: string): string | undefined {
  const parts = file.split(sep);
  const at = parts.lastIndexOf('node_modules');

  if (at === -1) return undefined;

  const length = at + (parts[at + 1]?.startsWith('@') === true ? 3 : 2);

  return parts.slice(0, length).join(sep);
}

function readPackage(root: string): BundledPackage {
  const { name, version, license } = JSON.parse(
    readFileSync(join(root, 'package.json'), 'utf8'),
  ) as { name: string; version: string; license?: string };

  const file = readdirSync(root).find((entry) => LICENSE_FILE.test(entry));

  if (license === undefined || file === undefined) {
    throw new Error(`${name}@${version} is bundled but has no licence field or licence file`);
  }

  const text = readFileSync(join(root, file), 'utf8').replaceAll('\r\n', '\n').trim();

  return { name, version, license, text };
}

/** Every package with code in the built `dist` of the package in `dir`. */
export function bundledPackages(dir: string): readonly BundledPackage[] {
  const dist = join(dir, 'dist');
  const roots = new Set<string>();

  for (const entry of readdirSync(dist, { recursive: true, encoding: 'utf8' })) {
    if (!/\.[cm]?js$/u.test(entry)) continue;

    const output = join(dist, entry);

    if (!existsSync(`${output}.map`)) {
      // Without a map there is nothing to read, so such an output may not bundle.
      if (BUNDLED_MODULE_COMMENT.test(readFileSync(output, 'utf8'))) {
        throw new Error(`${output} bundles a dependency but has no source map`);
      }

      continue;
    }

    const { sources } = JSON.parse(readFileSync(`${output}.map`, 'utf8')) as { sources: string[] };

    for (const source of sources) {
      const root = packageRoot(resolve(dirname(output), source));

      if (root !== undefined) roots.add(root);
    }
  }

  // Keyed, because two installed copies of one version are one notice.
  const packages = new Map(
    [...roots].map(readPackage).map((found) => [`${found.name}@${found.version}`, found]),
  );

  return [...packages.values()].sort(
    (a, b) => order(a.name, b.name) || order(a.version, b.version),
  );
}

/** The notices file for the package in `dir`, or undefined when it bundles nothing. */
export function renderNotices(dir: string): string | undefined {
  const packages = bundledPackages(dir);

  if (packages.length === 0) return undefined;

  const sections = packages.map(
    ({ name, version, license, text }) =>
      `${'-'.repeat(78)}\n${name} ${version}\nLicence: ${license}\n\n${text}\n`,
  );

  return (
    'Third party notices\n\n' +
    'The built files of this package include code from the packages below, each\n' +
    'under its own licence.\n\n' +
    sections.join('\n')
  );
}

if (import.meta.main) {
  for (const { dir, manifest } of publishedPackages()) {
    const notices = renderNotices(dir);
    const file = join(dir, NOTICES_FILE);

    if (notices === undefined) {
      rmSync(file, { force: true });
    } else {
      writeFileSync(file, notices);
      console.log(`wrote ${NOTICES_FILE} for ${manifest.name}`);
    }
  }
}
