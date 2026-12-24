/**
 * A sign-up whose insert throws may still have written the account (the
 * connection dropped after the commit). This finds the account it wrote, for
 * the sign-up flow and the invitations plugin alike.
 */
import { secretsEqual } from '../crypto/hash';
import type { NormalizedEmail } from '../shared/email';

/** What `createdWith` reads: the core, or a plugin's context (its exact-match `findCredentialByEmail`). */
interface AccountReader<T> {
  findCredentialByEmail(
    email: NormalizedEmail,
  ): Promise<{ readonly id: string; readonly passwordHash: string | null } | null>;
  readonly users: { findById(id: string): Promise<T | null> };
}

/**
 * After a sign-up's `create` threw: the account it wrote, if it did. The
 * address is read again, and an account holding `passwordHash` is the one
 * the create wrote: the `PasswordHasher` contract salts every hash, so no
 * other write left the same one there (the unsalted test-only `plainHasher`,
 * which `checkProduction` flags, does not keep that promise); it is read again by id, so no hook sees the hash. Null when the
 * address holds no account, another account, or a read fails: the caller
 * throws the create's error then.
 */
export async function createdWith<T>(
  core: AccountReader<T>,
  email: NormalizedEmail,
  passwordHash: string,
): Promise<T | null> {
  try {
    const found = await core.findCredentialByEmail(email);

    if (!found || found.passwordHash === null || !secretsEqual(found.passwordHash, passwordHash))
      return null;

    return await core.users.findById(found.id);
  } catch {
    return null;
  }
}
