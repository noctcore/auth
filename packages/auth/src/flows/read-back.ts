/**
 * A store write that throws may still have committed: the connection can
 * drop after the commit, before the answer. A flow whose follow-up steps
 * (a mail, an audit event, the revocation) must not be skipped for a write
 * that landed reads the account again and decides from what it holds.
 */
import type { AuthCore } from '../core/auth-core';
import type { AuthUser } from '../ports/stores';
import { describeError } from '../shared/describe-error';

/**
 * Settles a write that threw `error`. Returns when the account, read again,
 * passes `landed`: the write committed and the flow goes on as if the store
 * had answered. Throws `error` when it does not.
 *
 * When the read fails too (or `landed` throws on what it read), nobody knows
 * whether the write committed: `unknown` runs, then `endSessions` ends every
 * session of the account, since keeping them after a write that did land
 * could keep an intruder in, and `error` is thrown. A failure to end the
 * sessions is logged, not thrown: the write's error is the one the caller
 * sees.
 */
export async function settleThrownWrite<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  error: unknown,
  step: {
    readonly landed: (user: U | null) => boolean;
    /** Revokes every session of the account (`core.revokeAllSessions` with the flow's reason). */
    readonly endSessions: () => Promise<void>;
    readonly unknown?: () => void;
  },
): Promise<void> {
  let landed: boolean;

  try {
    landed = step.landed(await core.users.findById(userId));
  } catch {
    step.unknown?.();

    try {
      await step.endSessions();
    } catch (revocation) {
      core.logger.error('Ending the sessions after a write that threw failed', {
        userId,
        error: describeError(revocation),
      });
    }

    throw error;
  }

  if (!landed) throw error;
}
