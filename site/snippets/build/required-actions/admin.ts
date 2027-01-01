import type { RequestMeta } from '@noctcore/auth';
import type { AppAuth } from './auth';

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

/**
 * POST /admin/users/:userId/require-password-change. Your admin check runs
 * first: `auth.accounts` trusts its caller.
 */
export async function requirePasswordChange(
  auth: AppAuth,
  adminId: string,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  const { result } = await auth.accounts.requireAction({
    userId,
    action: 'change-password',
    actor: adminId,
    meta,
  });

  if (result === 'missing') return { status: 404, body: null };

  // The account has no password (it signs in through a provider only), so
  // no flow could clear the action: nothing was written.
  if (result === 'no_password') return { status: 409, body: { result } };

  // `required`, or `already` when it was pending before.
  return { status: 200, body: { result } };
}

/** GET /admin/users/:userId/actions: for a support page. */
export async function pendingActions(auth: AppAuth, userId: string): Promise<Reply> {
  return { status: 200, body: { pending: await auth.accounts.pendingActions(userId) } };
}
