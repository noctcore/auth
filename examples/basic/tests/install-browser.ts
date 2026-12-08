// Downloads the Chromium build this Playwright version drives. On a Linux CI
// runner it also installs the system libraries Chromium needs (through
// apt, which needs root there); a developer machine only gets the browser.
// The package scripts put node_modules/.bin on PATH, so `playwright` is the
// version this package installed, under npm, Bun or pnpm alike.
import { spawnSync } from 'node:child_process';

const withDeps = process.env['CI'] !== undefined && process.platform === 'linux';
const command = `playwright install ${withDeps ? '--with-deps ' : ''}chromium`;

// A hosted runner can hold the apt lock while its own setup finishes, so a
// failed install is retried a few times before the run is failed.
const ATTEMPTS = 4;
const WAIT_MS = 20_000;

let status = 1;

for (let attempt = 1; attempt <= ATTEMPTS && status !== 0; attempt += 1) {
  if (attempt > 1) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, WAIT_MS);
  }

  status = spawnSync(command, { stdio: 'inherit', shell: true }).status ?? 1;
}

process.exitCode = status;
