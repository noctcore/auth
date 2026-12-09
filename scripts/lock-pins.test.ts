import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { lockedPackages, lockPinProblems } from './lock-pins.js';

const lock = readFileSync(fileURLToPath(new URL('../bun.lock', import.meta.url)), 'utf8');

const entry = (name: string, version: string, key = name) =>
  `    "${key}": ["${name}@${version}", "", {}, "sha512-x"],\n`;

describe('bun.lock keeps one @types/node 22.x and one typescript-eslint version', () => {
  test('the real lockfile is clean', () => {
    expect(lockedPackages(lock).length).toBeGreaterThan(100);
    expect(lockPinProblems(lock)).toEqual([]);
  });

  test('a clean fixture passes', () => {
    const fixture =
      entry('@types/node', '22.20.7') +
      entry('typescript-eslint', '8.74.0') +
      entry('@typescript-eslint/types', '8.74.0');

    expect(lockPinProblems(fixture)).toEqual([]);
  });

  test('a second @types/node version fails', () => {
    const fixture =
      entry('@types/node', '22.20.7') +
      entry('@types/node', '26.1.0', 'bun-types/@types/node') +
      entry('typescript-eslint', '8.74.0');

    expect(lockPinProblems(fixture).join('\n')).toContain('@types/node resolves to 2');
  });

  test('a single @types/node outside 22.x fails', () => {
    const fixture = entry('@types/node', '26.1.0') + entry('typescript-eslint', '8.74.0');

    expect(lockPinProblems(fixture).join('\n')).toContain('not 22.x');
  });

  test('a split typescript-eslint stack fails', () => {
    const fixture =
      entry('@types/node', '22.20.7') +
      entry('typescript-eslint', '8.75.0') +
      entry('@typescript-eslint/types', '8.74.0');

    expect(lockPinProblems(fixture).join('\n')).toContain(
      'typescript-eslint packages resolve to 2',
    );
  });

  test('a lockfile with no typescript-eslint fails closed', () => {
    expect(lockPinProblems(entry('@types/node', '22.20.7')).join('\n')).toContain(
      'no typescript-eslint packages',
    );
  });
});
