/**
 * The password hashing contract. The default implementation is Argon2id
 * (`@noctcore/auth/argon2`); anything that meets this interface can replace it.
 *
 * Flows hand the hasher the NFC-normalised password, so implementations never
 * normalise themselves.
 *
 * Guide: Learn, "Passwords".
 */
import type { Logger } from '../ports/logger';

export interface PasswordHasher {
  /**
   * Salted per call: two hashes of the same password differ. The flows rely
   * on it to recognise a write of theirs whose answer was lost, by the hash
   * it wrote (password-write.ts, core/created-with.ts). `plainHasher` in
   * `@noctcore/auth/testing` is unsalted; it is for tests only, and
   * `checkProduction` flags it.
   */
  hash(password: string): Promise<string>;
  /** False for a wrong password AND for a stored hash it cannot parse; never throws for either. */
  verify(hash: string, password: string): Promise<boolean>;
  /**
   * Whether a hash that just verified was made with other parameters than the
   * hasher's current ones. Login rehashes when this is true, so raising the
   * cost later upgrades every active account without a migration.
   */
  needsRehash(hash: string): boolean;
  /**
   * Optional. A place for one verify of `hash` under a bound the hasher keeps
   * on verifies at once, taken before the work starts: null when there is no
   * place (login then answers `rate_limited` before it counts the attempt),
   * undefined when the hash is not bounded. Never throws. `migratingHasher`
   * has it for its legacy formats that compute on the JavaScript thread.
   * `trusted` is true when the sign-in presents a valid trusted-device cookie
   * for the account: the hasher may then give it a place from a reserve
   * beyond its bounds (`migratingHasher`: one per stored hash, four in all), so a flood that fills them does not refuse the owner while that reserve lasts.
   */
  admit?(
    hash: string,
    options?: { readonly trusted?: boolean },
  ): VerifyAdmission | null | undefined;
  /**
   * Optional. `createAuth` calls it once with the app's logger, when the app
   * gave it one (never with the default silent logger), for a hasher
   * with something to report that its answer cannot carry (a PBKDF2 count the
   * runtime refuses). The line never holds a password, a hash or a user id.
   */
  useLogger?(logger: Logger): void;
}

/** A place one verify holds under a hasher's bound (`PasswordHasher.admit`). */
export interface VerifyAdmission {
  /** Whether `password` matches the hash the place was taken for. Call it once. */
  verify(password: string): Promise<boolean>;
  /** Gives the place back unused. Does nothing once `verify` was called. */
  cancel(): void;
}

/**
 * A hasher that can also tell its own hashes from anything else, which
 * `migratingHasher` (`@noctcore/auth/legacy-hashes`) needs from its current
 * hasher. `argon2id()` is one.
 */
export interface RecognisingHasher extends PasswordHasher {
  /** Whether `hash` is exactly this hasher's format (any parameters). Never throws. */
  recognises(hash: string): boolean;
}

const dummyHashes = new WeakMap<PasswordHasher, Promise<string>>();

/**
 * A hash of a random throwaway value made by THIS hasher with its current
 * parameters. Login verifies against it when the email is unknown (or the
 * account has no password), so that branch pays exactly the cost of a real
 * verify and response time does not reveal whether the account exists.
 *
 * Computed once per hasher and cached. Because it comes from the hasher itself,
 * it can never drift from the configured parameters.
 */
export function dummyHashFor(hasher: PasswordHasher): Promise<string> {
  let cached = dummyHashes.get(hasher);

  if (!cached) {
    const bytes = new Uint8Array(24);

    globalThis.crypto.getRandomValues(bytes);
    cached = hasher.hash(Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''));
    // A failed computation must not be cached forever.
    cached.catch(() => dummyHashes.delete(hasher));
    dummyHashes.set(hasher, cached);
  }

  return cached;
}
