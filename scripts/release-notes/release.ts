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

export type Recovery =
  | { readonly action: 'create'; readonly commit: string }
  | { readonly action: 'noop' | 'fail'; readonly message: string };

/**
 * What a recovery run does when the release of `version` is missing. The
 * per-package tag that changesets/action pushes after a publish is the proof
 * the version went out, and its commit is the release target.
 *
 * - The tag exists: create the release on its commit.
 * - No tag, and a person asked for the recovery (`--recover`): fail, because
 *   the thing they expected to recover is not there.
 * - No tag, on an automatic recovery (every manual workflow run with nothing
 *   pending sets RELEASE_RECOVER): fail when the version is on npm (it was
 *   published but its tags are missing, which needs a person) or when npm
 *   could not be asked; do nothing when it is not on npm, since then there is
 *   nothing to recover.
 */
export function decideRecovery(input: {
  readonly version: string;
  readonly tagCommit: string | null;
  readonly explicit: boolean;
  readonly onNpm: () => Promise<boolean | null>;
}): Promise<Recovery> {
  const tag = `@noctcore/auth@${input.version}`;

  if (input.tagCommit !== null)
    return Promise.resolve({ action: 'create', commit: input.tagCommit });

  if (input.explicit)
    return Promise.resolve({
      action: 'fail',
      message: `asked to recover the release of ${input.version}, but there is no tag ${tag}; check that the publish run finished`,
    });

  return input.onNpm().then((onNpm): Recovery => {
    if (onNpm === false)
      return {
        action: 'noop',
        message: `${input.version} is not on npm and has no tag ${tag}: nothing to recover`,
      };

    return {
      action: 'fail',
      message:
        onNpm === true
          ? `${input.version} is on npm but there is no tag ${tag}: the publish run did not finish, so the tags and the release need a person`
          : `could not ask npm whether ${input.version} is published, and there is no tag ${tag}`,
    };
  });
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
