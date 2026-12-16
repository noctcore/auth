import { AccountStepError, type RequestMeta } from '@noctcore/auth';
import type { AppAuth } from './auth';

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

/**
 * POST /admin/users/:userId/disable { reason }. Your admin check runs first:
 * `auth.accounts` trusts its caller.
 */
export async function disableUser(
  auth: AppAuth,
  adminId: string,
  userId: string,
  reason: string,
  meta: RequestMeta,
): Promise<Reply> {
  try {
    const { result } = await auth.accounts.disable({ userId, reason, actor: adminId, meta });

    if (result === 'missing') return { status: 404, body: null };

    // `disabled`, or `already` (the first reason is kept).
    return { status: 200, body: { result } };
  } catch (error) {
    // The account is closed, but a step after the state failed: repeat the
    // call (or let a job do it) until it returns without throwing.
    if (error instanceof AccountStepError)
      return { status: 503, body: { retry: true, failed: error.failedSteps } };

    throw error;
  }
}

/** POST /admin/users/:userId/enable. Nothing comes back: the user signs in again. */
export async function enableUser(
  auth: AppAuth,
  adminId: string,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  const { result } = await auth.accounts.enable({ userId, actor: adminId, meta });

  return result === 'missing' ? { status: 404, body: null } : { status: 200, body: { result } };
}

/** GET /admin/users/:userId/status: for a support page, never for the user. */
export async function userStatus(auth: AppAuth, userId: string): Promise<Reply> {
  return { status: 200, body: await auth.accounts.status(userId) };
}
