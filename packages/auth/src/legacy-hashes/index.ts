/**
 * `@noctcore/auth/legacy-hashes`: verifiers for password hashes imported from
 * another system (bcrypt, scrypt, PBKDF2, and an HMAC-peppered form of any of
 * them), and `migratingHasher`, which puts them behind the hasher seam so the
 * next sign-in rewrites each one as Argon2id. Verify only: nothing here
 * writes an old format.
 *
 * Its own entry point, so an app that never imported hashes does not carry
 * the Blowfish tables or the scrypt code.
 *
 * Guide: Build, "Migrating an existing app".
 */
export { bcryptVerifier, BCRYPT_MAX_PASSWORD_BYTES, type BcryptVerifierOptions } from './bcrypt';
export { hmacPepperVerifier, type HmacPepperVerifierOptions } from './hmac-pepper';
export { pbkdf2Verifier, type Pbkdf2VerifierOptions } from './pbkdf2';
export { scryptVerifier, type ScryptColonHexFormat, type ScryptVerifierOptions } from './scrypt';
export {
  migratingHasher,
  type BoundWork,
  type LegacyHashVerifier,
  type MigratingHasherOptions,
} from './verifier';
export type { RecognisingHasher } from '../password/hasher';
