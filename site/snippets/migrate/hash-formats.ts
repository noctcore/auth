import { argon2id } from '@noctcore/auth/argon2';
import {
  bcryptVerifier,
  hmacPepperVerifier,
  migratingHasher,
  pbkdf2Verifier,
  scryptVerifier,
} from '@noctcore/auth/legacy-hashes';

// One hasher per source format. Each writes Argon2id and reads the old format
// until the user's next sign-in rewrites it. Pass the one that matches your
// export as `password.hasher`; list several verifiers if your table mixes formats.

/** bcrypt: `$2a$`, `$2b$` or `$2y$`, as PHP's `password_hash` and the bcrypt libraries write it. */
export const fromBcrypt = migratingHasher({ current: argon2id(), legacy: [bcryptVerifier()] });

/** PBKDF2 with SHA-256 or SHA-512: Django's `pbkdf2_sha256$`, passlib's and PHC `$pbkdf2-sha256$`. */
export const fromPbkdf2 = migratingHasher({ current: argon2id(), legacy: [pbkdf2Verifier()] });

/** scrypt: passlib's PHC `$scrypt$ln=...` and Django's `scrypt$`. */
export const fromScrypt = migratingHasher({ current: argon2id(), legacy: [scryptVerifier()] });

/**
 * Better Auth's scrypt: `<salt hex>:<key hex>`, with the parameters in its
 * code rather than in the string (N 16384, r 16, p 1, a 64-byte key, the salt's
 * hex text as the salt, the password in NFKC).
 */
export const fromBetterAuth = migratingHasher({
  current: argon2id(),
  legacy: [
    scryptVerifier({
      colonHex: { cost: 16_384, blockSize: 16, parallelism: 1, keyLength: 64, salt: 'text', nfkc: true },
    }),
  ],
});

/**
 * An app that peppered: it stored bcrypt over the hex HMAC-SHA-256 of the
 * password under a key kept outside the database. Read the old key from your
 * secret store, never from the repository.
 */
export function fromPepperedBcrypt(oldPepper: string) {
  return migratingHasher({
    current: argon2id(),
    legacy: [
      hmacPepperVerifier({
        key: oldPepper,
        hash: 'SHA-256',
        encoding: 'hex',
        inner: bcryptVerifier(),
      }),
    ],
  });
}

/** A table with several formats: each stored value goes to the first verifier that reads it. */
export const fromMixedTable = migratingHasher({
  current: argon2id(),
  legacy: [bcryptVerifier(), pbkdf2Verifier(), scryptVerifier()],
});
