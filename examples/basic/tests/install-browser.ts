// Downloads the Chromium build this Playwright version drives. On a Linux CI
// runner it also installs the system libraries Chromium needs (through
// apt, which needs root there); a developer machine only gets the browser.
// The package scripts put node_modules/.bin on PATH, so `playwright` is the
// version this package installed, under npm, Bun or pnpm alike.
//
// Inside the repository, `run-example.ts all` runs the kits at once, and two
// installs can meet on apt's lock. CI installs the system libraries once before
// the kits start and sets NOCTCORE_PLAYWRIGHT_DEPS_INSTALLED=1, which makes every kit
// download the browser only. Without it, a failed attempt is retried a few times.
import { spawnSync } from 'node:child_process';

const withDeps =
  process.env['CI'] !== undefined &&
  process.platform === 'linux' &&
  process.env['NOCTCORE_PLAYWRIGHT_DEPS_INSTALLED'] !== '1';

const command = `playwright install ${withDeps ? '--with-deps ' : ''}chromium`;
const attempts = withDeps ? 5 : 1;
const pauseMs = 15_000;

let status = 1;

for (let attempt = 1; attempt <= attempts; attempt += 1) {
  status = spawnSync(command, { stdio: 'inherit', shell: true }).status ?? 1;

  if (status === 0 || attempt === attempts) break;

  console.log('install-browser: attempt failed, retrying', { attempt, pauseMs });
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, pauseMs);
}

process.exitCode = status;
