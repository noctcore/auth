import { argon2id } from '@noctcore/auth/argon2';
import { migratingHasher, pbkdf2Verifier } from '@noctcore/auth/legacy-hashes';

/**
 * Argon2id for every new hash, and the old app's format for the hashes it
 * left behind. The old app here is a Django one, which stored
 * `pbkdf2_sha256$<iterations>$<salt>$<hash>`; swap in the verifier for your
 * own format (bcryptVerifier, scryptVerifier, hmacPepperVerifier) or list
 * several.
 *
 * `hash` is Argon2id only. `needsRehash` is true for every old hash, so the
 * next correct sign-in rewrites it as a compare-and-set on the old value.
 */
export const hasher = migratingHasher({
  current: argon2id(),
  legacy: [pbkdf2Verifier()],
});
