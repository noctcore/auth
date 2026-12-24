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
 * had answered.
 *
 * Otherwise `endSessions` ends every session of the account and `error` is
 * thrown. A write that did not pass `landed` may still commit after the read
 * (a statement still running when the call timed out), and keeping the
 * sessions after a write that lands could keep an intruder in; ending them
 * when it never lands costs a sign-in. `notSeen` runs first, told whether the
 * read failed (or `landed` threw on what it read): what it hands back is
 * started then and awaited only after the sessions ended, so a step that
 * hangs (an audit sink on a store that is down) never keeps them alive. A
 * failure to end the sessions is logged, not thrown: the write's error is the
 * one the caller sees.
 */
export async function settleThrownWrite<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  error: unknown,
  step: {
    readonly landed: (user: U | null) => boolean;
    /** Revokes every session of the account (`core.revokeAllSessions` with the flow's reason). */
    readonly endSessions: () => Promise<void>;
    /** Must not reject: what it returns is awaited after `endSessions`, its result ignored. */
    readonly notSeen?: (readFailed: boolean) => Promise<void> | undefined;
  },
): Promise<void> {
  let landed: boolean | null;

  try {
    landed = step.landed(await core.users.findById(userId));
  } catch {
    landed = null;
  }

  if (landed === true) return;

  const pending = step.notSeen?.(landed === null);

  try {
    await step.endSessions();
  } catch (revocation) {
    core.logger.error('Ending the sessions after a write that threw failed', {
      userId,
      error: describeError(revocation),
    });
  } finally {
    await pending;
  }

  throw error;
}
