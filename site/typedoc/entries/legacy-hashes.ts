/**
 * Verifiers for password hashes imported from another system (bcrypt, scrypt,
 * PBKDF2, an HMAC-peppered form), and `migratingHasher`, which reads them
 * behind the hasher seam until the next sign-in rewrites each as Argon2id.
 * Verify only.
 *
 * @module @noctcore/auth/legacy-hashes
 */
export * from '../../../packages/auth/src/legacy-hashes';
