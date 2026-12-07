// Downloads the Chromium build this Playwright version drives. On a Linux CI
// runner it also installs the system libraries Chromium needs (through
// apt, which needs root there); a developer machine only gets the browser.
import { spawnSync } from 'node:child_process';

const withDeps = process.env['CI'] !== undefined && process.platform === 'linux';
const args = ['playwright', 'install', ...(withDeps ? ['--with-deps'] : []), 'chromium'];

const result = spawnSync('bunx', args, { stdio: 'inherit', shell: process.platform === 'win32' });

process.exitCode = result.status ?? 1;
