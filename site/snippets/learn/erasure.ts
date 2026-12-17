import { AccountStepError, type AuthEvent, type RequestMeta } from '@noctcore/auth';
import type { AppAuth } from '../build/account-deletion/auth';

/**
 * Support erases an account. The call closes it first and deletes its row
 * last: a throw leaves a closed account with nothing that lets anyone in,
 * and calling again finishes the erasure.
 */
export async function eraseAccount(
  auth: AppAuth,
  userId: string,
  actor: string,
  meta: RequestMeta,
) {
  try {
    return await auth.accounts.delete({ userId, actor, meta });
  } catch (error) {
    // A store failed between two steps: put a retry on your queue.
    if (error instanceof AccountStepError) return { result: 'retry', failed: error.failedSteps };

    throw error;
  }
}

/**
 * Pseudonymise the audit trail: the deleted user's id becomes the keyed
 * hash `account.deleted` carries, so the rows still line up per account.
 */
export function pseudonymised(row: AuthEvent, deleted: AuthEvent): AuthEvent {
  const pseudonym = deleted.data?.['pseudonym'];

  return row.userId === deleted.userId && typeof pseudonym === 'string'
    ? { ...row, userId: pseudonym }
    : row;
}
