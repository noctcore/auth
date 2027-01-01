/**
 * Writing a new password hash, for a reset and a change alike.
 *
 * The reset links and tickets (and an email change started under the old
 * password) are voided BEFORE the write, so a crash, a store error or a
 * refused write can never leave one of them alive to set the password again:
 * the worst a failure leaves is the old password and no link, and the user
 * asks again.
 *
 * After the write, `closeAfterWrite` voids them once more, so a link a reset
 * request minted while the write ran does not outlive it either, and then
 * ends every session. Both always run: a sweep that fails (it is tried twice)
 * never stops the sessions from ending, since the revocation epoch is what
 * fences an intruder's sessions out. The first failure is handed back, and
 * the flow tells the owner about the write that did happen (the audit event,
 * the "password changed" mail) before it throws it. When the sweep failed
 * twice, a link minted during the write may stay live until it expires.
 *
 * The steps that only tidy up (lifting the lockout, marking the address
 * verified) are logged when they fail instead of failing the flow: a flow
 * that answered "failed" for a password that did change would send the user
 * round again with a link that is already spent. Each of them fails closed (a
 * lock that stays, an address left unverified).
 */
import { PASSWORD_PURPOSES } from './settings';
import type { AuthCore } from '../core/auth-core';
import type { RevocationReason } from '../core/hooks';
import type { AuthUser } from '../ports/stores';
import type { NormalizedEmail } from '../shared/email';
import { secretsEqual } from '../crypto/hash';
import { describeError } from '../shared/describe-error';

/** The guard of a write: the hash read before and the address, and who may write over a newer hash. */
export interface GuardedWrite {
  readonly expected: string | null;
  readonly email: NormalizedEmail;
  /**
   * Whether the one retry may write over `hash`, the hash found at the same
   * address after a refusal. Left out (a reset, which proved the mailbox the
   * account still names), it may. A password change passes a check that the
   * password it proved still verifies against `hash` (a sign-in rehashed the
   * same password), so an old proof never overwrites a password the owner
   * set meanwhile.
   */
  readonly retryOver?: (hash: string) => Promise<boolean>;
}

/**
 * Voids every password purpose, then writes the hash. False when the store
 * refused the write. With `options` the write is a compare-and-set on the
 * hash read before (null for no password) and on the address: a reset passes
 * the hash it read before redeeming its link and the address the link was
 * mailed to, so a password removed meanwhile, or an address moved meanwhile
 * (an email revert, on an account with no password too), is not overwritten
 * and the reset fails as a refused write. A refused write is tried once more
 * when the account still has that address and still has a password, only a
 * different hash (a sign-in rehashed it, or another password write landed):
 * the reset proved the mailbox the account still names, and refusing it would
 * only send the user round again for a race they cannot see.
 *
 * A write that throws may still have committed (the connection dropped after
 * the commit), so the account is read again. When it holds this hash, the
 * write landed (the `PasswordHasher` contract salts every hash, so no other
 * write left the same one; the unsalted test-only `plainHasher`, which
 * `checkProduction` flags, does not keep that promise)
 * and the answer is true: the flow goes on as after any write, closing,
 * auditing and mailing the owner. Otherwise, or when that read fails too, the
 * sessions are ended as after any write (`closeAfterWrite`, which never
 * throws) before the write's error is rethrown: ending them when the write did
 * not land costs a sign-in, while keeping them when it did would keep an
 * intruder in. A sweep that throws before the write leaves nothing written,
 * and is rethrown as it is.
 */
export async function writePasswordHash<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  hash: string,
  reason: RevocationReason,
  options?: GuardedWrite,
): Promise<boolean> {
  await core.tokens.revokeAll(userId, PASSWORD_PURPOSES);

  try {
    if (!options) return await core.users.setPasswordHash(userId, hash);

    const guard = { expected: options.expected, email: options.email };

    if (await core.users.setPasswordHash(userId, hash, guard)) return true;

    // Tried again only over a different hash at the same address: a refusal
    // for any other reason (the password removed, the address moved, the row
    // closed) would only be refused again.
    const now = await core.users.findCredentialById(userId);

    const rehashed =
      now !== null &&
      now.passwordHash !== null &&
      now.email === options.email &&
      (options.expected === null || !secretsEqual(now.passwordHash, options.expected));

    return (
      rehashed &&
      (await (options.retryOver?.(now.passwordHash) ?? true)) &&
      (await core.users.setPasswordHash(userId, hash, {
        expected: now.passwordHash,
        email: options.email,
      }))
    );
  } catch (error) {
    if (await landed(core, userId, hash)) return true;

    const closed = await closeAfterWrite(core, userId, reason);

    // The write's error is the one thrown; this one would be lost with it,
    // and it means sessions may still be alive while the hash may be new.
    if (closed.failed)
      core.logger.error('Closing after a password write that threw failed', {
        userId,
        error: describeError(closed.error),
      });

    throw error;
  }
}

/** Whether the account holds `hash` now; false when the read fails. */
async function landed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  hash: string,
): Promise<boolean> {
  try {
    const now = await core.users.findCredentialById(userId);

    return now !== null && now.passwordHash !== null && secretsEqual(now.passwordHash, hash);
  } catch {
    return false;
  }
}

/**
 * What closing after a write left to rethrow: nothing, or its first failure.
 * `revokeFailed` says whether ending the sessions itself threw (the store, or
 * a `secureAccount` hook), apart from a sweep of the password tokens that
 * failed while the sessions did end.
 */
export type CloseResult =
  | { readonly failed: false; readonly revokeFailed: false }
  | { readonly failed: true; readonly error: unknown; readonly revokeFailed: boolean };

/**
 * After a written hash: voids the password tokens again (tried twice), then
 * ends every session whatever the sweep did. Never throws; the first failure
 * comes back for the flow to throw once the owner has been told.
 */
export async function closeAfterWrite<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  reason: RevocationReason,
): Promise<CloseResult> {
  let failure: { readonly error: unknown } | null = null;

  try {
    await sweepTwice(core, userId);
  } catch (error) {
    failure = { error };
  }

  try {
    await core.revokeAllSessions(userId, reason);
  } catch (error) {
    return { failed: true, error: (failure ?? { error }).error, revokeFailed: true };
  }

  return failure
    ? { failed: true, error: failure.error, revokeFailed: false }
    : { failed: false, revokeFailed: false };
}

async function sweepTwice<U extends AuthUser, A>(core: AuthCore<U, A>, userId: string) {
  try {
    await core.tokens.revokeAll(userId, PASSWORD_PURPOSES);
  } catch (error) {
    core.logger.warn('Voiding the password tokens after a write failed, trying again', {
      userId,
      error: describeError(error),
    });

    await core.tokens.revokeAll(userId, PASSWORD_PURPOSES);
  }
}

/** Runs a step that follows a written password; a failure is logged with the user id, never thrown. */
export async function afterPasswordWrite<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  step: string,
  userId: string,
  run: () => Promise<unknown>,
): Promise<void> {
  try {
    await run();
  } catch (error) {
    core.logger.error('Step after a password write failed', {
      step,
      userId,
      error: describeError(error),
    });
  }
}
