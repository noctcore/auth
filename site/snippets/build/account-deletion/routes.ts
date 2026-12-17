import { AccountStepError, type RequestMeta, type StoredSession } from '@noctcore/auth';
import type { AppAuth } from './auth';

type Session = StoredSession<Record<string, never>>;

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

/**
 * POST /account/delete { secondFactor? }, from the user's own session. A
 * session older than `session.freshAuthAge` answers `fresh_auth_required`:
 * ask for the password (`auth.reauthenticate`) and try again.
 */
export async function requestDeletion(
  auth: AppAuth,
  session: Session,
  secondFactor: string | undefined,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.accounts.requestDeletion({
    session,
    ...(secondFactor ? { secondFactor } : {}),
    meta,
  });

  if (!result.ok) return { status: 403, body: { code: result.code } };

  // Signed out everywhere. `deleteAt` is null when there is no grace period.
  return { status: 200, body: { deleteAt: result.value.deleteAt } };
}

/** GET /account/keep: the page reads the token from the fragment and asks. Spends nothing. */
export async function inspectCancel(auth: AppAuth, token: string, meta: RequestMeta) {
  const result = await auth.accounts.inspectDeletionCancel({ token, meta });

  return result.ok
    ? { status: 200, body: { deleteAt: result.value.deleteAt } }
    : { status: 400, body: { code: result.code } };
}

/** POST /account/keep { token }: the button on that page. Only a POST spends the link. */
export async function cancelDeletion(auth: AppAuth, token: string, meta: RequestMeta) {
  const result = await auth.accounts.cancelDeletion({ token, meta });

  // The account is open again: the user signs in with the password they had.
  return result.ok ? { status: 200, body: null } : { status: 400, body: { code: result.code } };
}

/**
 * DELETE /admin/users/:userId. Your admin check runs first: `auth.accounts`
 * trusts its caller. `scopes` carries support's decision for each scope the
 * user is the last admin of.
 */
export async function deleteUser(
  auth: AppAuth,
  adminId: string,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  try {
    const deleted = await auth.accounts.delete({ userId, actor: adminId, meta });

    if (deleted.result === 'missing') return { status: 404, body: null };

    // Pick an heir or delete the scope, then call again with `scopes`.
    if (deleted.result === 'last_admin') return { status: 409, body: { scopes: deleted.scopes } };

    return { status: 200, body: null };
  } catch (error) {
    // The account is closed and signed out, but a step failed before its row
    // was deleted: repeat the call until it returns.
    if (error instanceof AccountStepError)
      return { status: 503, body: { retry: true, failed: error.failedSteps } };

    throw error;
  }
}
