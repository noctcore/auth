/**
 * Reading password hashes imported from another system, behind the hasher
 * seam: `migratingHasher` verifies an old format with the first legacy
 * verifier that recognises it, and reports it as needing a rehash, so the
 * sign-in that proves the password stores Argon2id through the login's
 * compare-and-set rehash.
 *
 * Guide: Build, "Migrating an existing app".
 */
import { dummyHashFor, type RecognisingHasher } from '../password/hasher';
import { assertList } from '../shared/config-checks';
import { AuthConfigError } from '../shared/errors';

/**
 * Reads one family of imported hashes. Verify only: nothing in the package
 * writes an old format, every new hash comes from the current hasher.
 */
export interface LegacyHashVerifier {
  /** A short name for the format, such as `bcrypt`. */
  readonly name: string;
  /**
   * Whether `hash` is exactly a format this verifier reads, with parameters
   * inside its bounds. Strict: a value it is unsure of is not recognised.
   * Never throws.
   */
  recognises(hash: string): boolean;
  /**
   * Whether `password` matches `hash`. False for a wrong password and for a
   * value `recognises` refuses; never throws.
   */
  verify(hash: string, password: string): Promise<boolean>;
  /**
   * The longest password, in UTF-8 bytes, the format tells apart from
   * others. A longer one never verifies. Undefined when there is no limit.
   */
  readonly maxPasswordBytes?: number;
}

export interface MigratingHasherOptions {
  /** The hasher every new hash comes from, such as `argon2id()`. */
  readonly current: RecognisingHasher;
  /** The imported formats, tried in order; the first that recognises a stored value verifies it. */
  readonly legacy: readonly LegacyHashVerifier[];
}

function assertVerifier(name: string, value: unknown): asserts value is LegacyHashVerifier {
  const verifier = value as Partial<LegacyHashVerifier> | null;

  if (
    typeof verifier !== 'object' ||
    verifier === null ||
    typeof verifier.recognises !== 'function' ||
    typeof verifier.verify !== 'function'
  )
    throw new AuthConfigError(`${name} must be a verifier, such as bcryptVerifier()`);
}

function assertOptions(options: MigratingHasherOptions): void {
  const current = options.current as Partial<RecognisingHasher> | null | undefined;

  if (
    typeof current !== 'object' ||
    current === null ||
    typeof current.hash !== 'function' ||
    typeof current.verify !== 'function' ||
    typeof current.needsRehash !== 'function' ||
    typeof current.recognises !== 'function'
  ) {
    throw new AuthConfigError(
      'migratingHasher: current must be a hasher with recognises(), such as argon2id()',
    );
  }

  assertList('migratingHasher: legacy', options.legacy);

  if (!Array.isArray(options.legacy) || options.legacy.length === 0)
    throw new AuthConfigError('migratingHasher: legacy must name at least one verifier');

  options.legacy.forEach((verifier, index) =>
    assertVerifier(`migratingHasher: legacy[${index}]`, verifier),
  );
}

/** A verifier's answer, with anything it throws taken as "not this format". */
function recognised(verifier: LegacyHashVerifier, stored: string): boolean {
  try {
    return verifier.recognises(stored) === true;
  } catch {
    return false;
  }
}

/**
 * A hasher that writes with `current` and also reads imported hashes.
 *
 * - `hash` is `current.hash`: every new password, reset and rehash is in the
 *   current format.
 * - `verify` uses `current` for its own hashes, otherwise the first legacy
 *   verifier that recognises the stored value. A value nothing recognises is
 *   refused after the same work as a real check: one `current` verify
 *   against its dummy hash, as for an account with no password.
 * - `needsRehash` is true for every legacy hash, so the sign-in that proves
 *   the password rewrites it with `current`, as a compare-and-set on the old
 *   value; a failed write keeps the old hash and is logged.
 *
 * Guide: Build, "Migrating an existing app".
 */
export function migratingHasher(options: MigratingHasherOptions): RecognisingHasher {
  if (typeof options !== 'object' || options === null)
    throw new AuthConfigError('migratingHasher: options are required');

  assertOptions(options);

  const current = options.current;
  const legacy = [...options.legacy];
  const legacyFor = (stored: string) => legacy.find((verifier) => recognised(verifier, stored));

  const ownHash = (stored: unknown): stored is string =>
    typeof stored === 'string' && current.recognises(stored);

  const hasher: RecognisingHasher = {
    hash: (password) => current.hash(password),
    recognises: (stored) =>
      ownHash(stored) || (typeof stored === 'string' && legacyFor(stored) !== undefined),
    async verify(stored, password) {
      if (ownHash(stored)) return current.verify(stored, password);

      const verifier = typeof stored === 'string' ? legacyFor(stored) : undefined;

      try {
        if (verifier) return (await verifier.verify(stored, password)) === true;

        // No format matches exactly: refuse, after the work of a real check.
        // The dummy is the one login uses for an unknown address (cached per
        // hasher, and this hasher's `hash` is `current.hash`), so the first
        // use in a process costs no extra hash.
        await current.verify(await dummyHashFor(hasher), password);
      } catch {
        // The contract: a hash that cannot be used is a refusal, never a throw.
      }

      return false;
    },
    needsRehash: (stored) => !ownHash(stored) || current.needsRehash(stored),
  };

  return hasher;
}
