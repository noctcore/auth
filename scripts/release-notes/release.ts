/**
 * The pieces of the release step that decide something, kept pure so the
 * tests can pin them: which version a publish produced, and the exact
 * `gh release create` call for it.
 */
import { isPrerelease, type ReleaseData } from './notes.js';

/**
 * The version the publish produced, when changesets/action's
 * `published-packages` output lists a package at `expected`. The version for
 * the release comes from the manifest; this only confirms a publish happened.
 */
export function publishedVersion(output: string, expected: string): string | null {
  let packages: unknown;

  try {
    packages = JSON.parse(output);
  } catch {
    return null;
  }

  if (!Array.isArray(packages)) return null;

  const match = packages.some(
    (entry: unknown) =>
      typeof entry === 'object' &&
      entry !== null &&
      (entry as { version?: unknown }).version === expected,
  );

  return match ? expected : null;
}

/**
 * `gh release create` arguments for the combined release of one version. A
 * prerelease (`1.0.0-rc.0`) is marked as one and never becomes the latest
 * release; a stable version does.
 */
export function releaseArgs(options: {
  readonly version: string;
  readonly commit: string;
  readonly notesFile: string;
}): string[] {
  const tag = `v${options.version}`;

  const args = [
    'release',
    'create',
    tag,
    '--target',
    options.commit,
    '--title',
    tag,
    '--notes-file',
    options.notesFile,
  ];

  if (isPrerelease(options.version)) args.push('--prerelease', '--latest=false');
  else args.push('--latest');

  return args;
}

/** 0.2.0 to 0.4.0 in one block: their per-package GitHub releases keep the full notes. */
export const SUMMARISED: NonNullable<ReleaseData['summarised']> = {
  from: '0.2.0',
  to: '0.4.0',
  text: [
    '0.2.0 was the first release: `@noctcore/auth`, the framework-free core (sessions, sign-up, sign-in, email verification, password reset and change, throttling and lockout, CSRF checks, the store, mail and audit contracts), with `@noctcore/auth-redis` and `@noctcore/auth-prisma`.',
    '0.3.0 added the NestJS module `@noctcore/auth-nestjs` and the tRPC adapter `@noctcore/auth-trpc`, and no flow awaits mail delivery any more.',
    '0.4.0 added the two-factor plugin `@noctcore/auth/two-factor` (TOTP with replay protection, recovery codes, trusted devices, step-up and enforcement) with its stores in `@noctcore/auth-redis` and `@noctcore/auth-prisma`.',
    `The per-package GitHub releases of these versions have the full notes.`,
  ].join('\n\n'),
};
