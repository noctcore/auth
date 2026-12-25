// Where packages/auth is on disk, for the tests that read its source (A211).
//
// Stryker runs the tests in a copy of the package, `.stryker-tmp/sandbox-*`,
// whose mutated files are instrumented and which has no adapter packages next
// to it. A test that reads the source as text or types has to read the real
// one, so the copy's two path segments are taken off.
import { fileURLToPath } from 'node:url';

/** The package directory, with a trailing separator. */
export const PACKAGE_DIR = fileURLToPath(new URL('../../', import.meta.url)).replace(
  /[\\/]\.stryker-tmp[\\/]sandbox-[^\\/]+(?=[\\/]$)/u,
  '',
);
