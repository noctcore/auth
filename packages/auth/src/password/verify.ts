/**
 * Checks a password against a stored hash at a cost that does not depend on
 * whether there is a hash at all.
 *
 * An account without a password (or no account) and an oversized input are
 * still sent through the hasher, against a dummy hash, so how long a refusal
 * takes says nothing about the account.
 *
 * `admission`, from `admitPasswordVerify` on the same values, runs the check
 * in the place it holds. The caller cancels it after (a no-op once used), so
 * a place the dummy path left unused goes back.
 */
import { dummyHashFor, type PasswordHasher, type VerifyAdmission } from './hasher';
import { checkPasswordPolicy, normalizePassword, type PasswordPolicy } from './policy';

export async function verifyPasswordHash(
  hasher: PasswordHasher,
  policy: PasswordPolicy,
  passwordHash: string | null | undefined,
  password: string,
  admission?: VerifyAdmission,
): Promise<boolean> {
  // An oversized input is never a valid password; verify an empty one so the
  // hasher's cost stays bounded and the timing stays the same.
  const tooLong = checkPasswordPolicy(password, policy) === 'too_long';
  const normalized = tooLong ? '' : normalizePassword(password);

  if (!passwordHash || tooLong) {
    // Pay the same verify cost as a real account, and discard the result,
    // so even a preimage of the dummy hash can never authenticate.
    const dummyHash = await dummyHashFor(hasher);

    await hasher.verify(dummyHash, normalized);

    return false;
  }

  return admission ? admission.verify(normalized) : hasher.verify(passwordHash, normalized);
}

/**
 * A place for the check `verifyPasswordHash` would run on these values,
 * under the hasher's bound on verifies at once (`PasswordHasher.admit`):
 * null when there is none, undefined when the check is not bounded (no hash,
 * an oversized input, which go to the dummy hash, a hasher without the bound
 * or one whose `admit` throws). `trusted`: the sign-in presents a valid
 * trusted-device cookie for the account.
 */
export function admitPasswordVerify(
  hasher: PasswordHasher,
  policy: PasswordPolicy,
  passwordHash: string | null | undefined,
  password: string,
  trusted = false,
): VerifyAdmission | null | undefined {
  if (!passwordHash || typeof hasher.admit !== 'function') return undefined;
  if (checkPasswordPolicy(password, policy) === 'too_long') return undefined;

  try {
    const admission = hasher.admit(passwordHash, { trusted });

    return admission === null || typeof admission?.verify === 'function' ? admission : undefined;
  } catch {
    return undefined;
  }
}
