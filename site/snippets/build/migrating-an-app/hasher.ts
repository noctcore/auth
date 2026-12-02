import { pbkdf2, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import type { PasswordHasher } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';

const pbkdf2Async = promisify(pbkdf2);

/**
 * The old app stored `pbkdf2$<iterations>$<salt hex>$<hash hex>`: PBKDF2 with
 * SHA-256 and a 32-byte output. Replace this with the format your own app
 * wrote; the shape of the function stays the same.
 */
const OLD_FORMAT = /^pbkdf2\$([1-9]\d{0,6})\$([0-9a-f]{16,128})\$([0-9a-f]{64})$/u;

async function verifyOld(stored: string, password: string): Promise<boolean> {
  const match = OLD_FORMAT.exec(stored);

  // A stored value that is no format of ours is a refusal, never a throw.
  if (!match) return false;

  const [, iterations, salt, expected] = match as unknown as [string, string, string, string];

  try {
    const derived = await pbkdf2Async(
      password,
      Buffer.from(salt, 'hex'),
      Number(iterations),
      32,
      'sha256',
    );

    // Equal lengths by the pattern above, and a constant-time compare.
    return timingSafeEqual(derived, Buffer.from(expected, 'hex'));
  } catch {
    // The contract: verify never throws, for a wrong password or a row it cannot use.
    // Return false without logging: the error could quote the stored value.
    return false;
  }
}

const argon = argon2id();

/**
 * The package's Argon2id hasher that also reads the old format. `hash` is
 * Argon2id only, so every new password, reset and rehash leaves the old
 * format. `needsRehash` is true for any hash that is not Argon2id with the current
 * parameters, an old one included, so the next correct sign-in
 * rewrites it as a compare-and-set on the old value.
 */
export const migratingHasher: PasswordHasher = {
  hash: (password) => argon.hash(password),
  verify: (stored, password) =>
    stored.startsWith('pbkdf2$') ? verifyOld(stored, password) : argon.verify(stored, password),
  // True for anything that is not an Argon2id hash with the current parameters.
  needsRehash: (stored) => argon.needsRehash(stored),
};
