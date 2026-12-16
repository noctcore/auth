/**
 * Reading password hashes imported from another system, behind the hasher
 * seam: `migratingHasher` verifies an old format with the first legacy
 * verifier that recognises it, and reports it as needing a rehash, so the
 * sign-in that proves the password stores Argon2id through the login's
 * compare-and-set rehash.
 *
 * Guide: Build, "Migrating an existing app".
 */
import { VerifyQueue } from './verify-queue';
import { dummyHashFor, type PasswordHasher, type RecognisingHasher } from '../password/hasher';
import { assertCount, assertList } from '../shared/config-checks';
import { AuthConfigError } from '../shared/errors';

/** The app's logger, as `createAuth` hands it to the hasher (`PasswordHasher.useLogger`). */
export type HasherLogger = Parameters<NonNullable<PasswordHasher['useLogger']>>[0];

/** Runs `work` once the bound on legacy verifies at once has a place for it. */
export type BoundWork = <T>(work: () => Promise<T>) => Promise<T>;

/** Whether `verifier` holds the JavaScript thread while it verifies `stored`; a verifier that cannot say is taken as yes. */
function onJavaScriptThread(verifier: LegacyHashVerifier, stored: string): boolean {
  try {
    return verifier.runsOnJavaScript?.(stored) !== false;
  } catch {
    return true;
  }
}

const unbound: BoundWork = (work) => work();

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
   *
   * `bound` is given by `migratingHasher`. A verifier that computes on the
   * JavaScript thread only some of the time (scrypt, when the native one
   * fails) runs that part as `bound(() => work)`, which waits for a place
   * under the bound on verifies at once; a verifier whose
   * `runsOnJavaScript` is true is already inside a place, and `bound` just
   * calls `work`.
   */
  verify(hash: string, password: string, bound?: BoundWork): Promise<boolean>;
  /**
   * Whether verifying `hash` computes on the JavaScript thread (bcrypt, the
   * scrypt fallback), so `migratingHasher` holds it under its bound on
   * verifies at once. False for a verify that runs natively (Web Crypto
   * PBKDF2, `node:crypto` scrypt): it never takes a place. Absent means
   * true. Never throws.
   */
  runsOnJavaScript?(hash: string): boolean;
  /**
   * The longest password, in UTF-8 bytes, the format tells apart from
   * others. A longer one never verifies. Undefined when there is no limit.
   */
  readonly maxPasswordBytes?: number;
  /**
   * Optional. Takes the app's logger, passed on by `migratingHasher` from
   * `createAuth`, for what `verify`'s answer cannot carry (a count the
   * runtime refuses). The line never holds a password, a hash or a user id.
   */
  useLogger?(logger: HasherLogger): void;
}

export interface MigratingHasherOptions {
  /** The hasher every new hash comes from, such as `argon2id()`. */
  readonly current: RecognisingHasher;
  /** The imported formats, tried in order; the first that recognises a stored value verifies it. */
  readonly legacy: readonly LegacyHashVerifier[];
  /**
   * Legacy verifies that run at once in this process, among those that
   * compute on the JavaScript thread (bcrypt, the scrypt fallback); the rest
   * wait their turn, so a burst of sign-ins on imported accounts cannot hold
   * every other request. Default 2. Hashes of `current`, and verifies that
   * run natively (PBKDF2 on Web Crypto, scrypt on `node:crypto`), are never
   * held.
   */
  readonly maxConcurrentVerifies?: number;
  /**
   * Legacy verifies that may wait for a slot at once. A sign-in that would
   * wait past it is answered `rate_limited` before its attempt is counted.
   * Default 32.
   */
  readonly maxQueuedVerifies?: number;
  /**
   * Legacy verifies of one stored hash (one account), running or waiting, at
   * once. A sign-in past it is answered `rate_limited` before its attempt is
   * counted, so a flood against one account cannot fill the wait. Default 2.
   */
  readonly maxVerifiesPerAccount?: number;
}

const DEFAULT_MAX_CONCURRENT = 2;
const DEFAULT_MAX_QUEUED = 32;
const DEFAULT_MAX_PER_ACCOUNT = 2;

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
  assertCount('migratingHasher: maxConcurrentVerifies', options.maxConcurrentVerifies);
  assertCount('migratingHasher: maxQueuedVerifies', options.maxQueuedVerifies);
  assertCount('migratingHasher: maxVerifiesPerAccount', options.maxVerifiesPerAccount);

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
 * - At most `maxConcurrentVerifies` legacy verifies that compute on the
 *   JavaScript thread (bcrypt, the scrypt fallback) run at once; verifies
 *   that run natively (Web Crypto PBKDF2, `node:crypto` scrypt) skip the
 *   bound. The rest wait in lines per stored hash, served in turn. Login takes a place with
 *   `admit` before it counts the attempt, and answers `rate_limited` when
 *   there is none: `maxQueuedVerifies` already waiting, or
 *   `maxVerifiesPerAccount` for this hash. Other callers of `verify` (a
 *   signed-in user's password check) wait for a slot however long it takes.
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

  const queue = new VerifyQueue({
    active: options.maxConcurrentVerifies ?? DEFAULT_MAX_CONCURRENT,
    queued: options.maxQueuedVerifies ?? DEFAULT_MAX_QUEUED,
    perHash: options.maxVerifiesPerAccount ?? DEFAULT_MAX_PER_ACCOUNT,
  });

  const hasher: RecognisingHasher = {
    hash: (password) => current.hash(password),
    recognises: (stored) =>
      ownHash(stored) || (typeof stored === 'string' && legacyFor(stored) !== undefined),
    async verify(stored, password) {
      if (ownHash(stored)) return current.verify(stored, password);

      const verifier = typeof stored === 'string' ? legacyFor(stored) : undefined;

      try {
        if (verifier) {
          // Native work (Web Crypto PBKDF2, `node:crypto` scrypt) never waits;
          // it asks for a place only for a part that runs in JavaScript.
          if (!onJavaScriptThread(verifier, stored))
            return (
              (await verifier.verify(stored, password, (work) => queue.run(stored, work))) === true
            );

          return (
            (await queue.run(stored, () => verifier.verify(stored, password, unbound))) === true
          );
        }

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
    admit(stored, admitOptions) {
      if (typeof stored !== 'string' || ownHash(stored)) return undefined;

      const verifier = legacyFor(stored);

      if (!verifier || !onJavaScriptThread(verifier, stored)) return undefined;

      const place = queue.admit(stored, admitOptions?.trusted === true);

      if (!place) return null;

      return {
        async verify(password) {
          try {
            return (await place.run(() => verifier.verify(stored, password, unbound))) === true;
          } catch {
            // The contract: a hash that cannot be used is a refusal, never a throw.
            return false;
          }
        },
        cancel: () => place.cancel(),
      };
    },
    useLogger(logger) {
      for (const part of [current, ...legacy]) {
        try {
          part.useLogger?.(logger);
        } catch {
          // A part that cannot take the logger still verifies.
        }
      }
    },
  };

  return hasher;
}
