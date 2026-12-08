// Downloads the Chromium build this Playwright version drives. On a Linux CI
// runner it also installs the system libraries Chromium needs (through
// apt, which needs root there); a developer machine only gets the browser.
// The package scripts put node_modules/.bin on PATH, so `playwright` is the
// version this package installed, under npm, Bun or pnpm alike.
import { spawnSync } from 'node:child_process';

const withDeps = process.env['CI'] !== undefined && process.platform === 'linux';
const command = `playwright install ${withDeps ? '--with-deps ' : ''}chromium`;

const result = spawnSync(command, { stdio: 'inherit', shell: true });

process.exitCode = result.status ?? 1;
