import type { AccountExport, RequestMeta, StoredSession } from '@noctcore/auth';
import type { AppAuth } from './auth';

type Session = StoredSession<Record<string, never>>;

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

/**
 * Where the file goes: your object storage, private, and a signed link to it
 * that works for a few minutes. Never answer the document inline: a page
 * another script can read would hand it over too.
 */
export interface ExportDelivery {
  put(userId: string, file: AccountExport): Promise<{ readonly url: string }>;
}

/**
 * POST /account/export { secondFactor? }, from the user's own session. A
 * session older than `session.freshAuthAge` answers `fresh_auth_required`:
 * ask for the password (`auth.reauthenticate`) and try again. An account
 * with a second factor needs a step-up in the session or a code. The owner's
 * exports are rate limited (`rate_limited`, with `retryAfterSeconds`).
 */
export async function exportOwnData(
  auth: AppAuth,
  session: Session,
  secondFactor: string | undefined,
  meta: RequestMeta,
  delivery: ExportDelivery,
): Promise<Reply> {
  const result = await auth.accounts.exportOwnData({
    session,
    ...(secondFactor ? { secondFactor } : {}),
    meta,
  });

  if (!result.ok)
    return { status: result.code === 'rate_limited' ? 429 : 403, body: { code: result.code } };

  return { status: 200, body: await delivery.put(session.userId, result.value) };
}

/**
 * Support answers an access request for a user. An admin call: run your own
 * admin check before it, throttle the route (the call has no rate limit),
 * and name the agent for the audit row.
 */
export async function exportForSupport(
  auth: AppAuth,
  userId: string,
  agentId: string,
  meta: RequestMeta,
  delivery: ExportDelivery,
): Promise<Reply> {
  const result = await auth.accounts.exportData({ userId, actor: agentId, meta });

  if (result.result === 'missing') return { status: 404, body: { code: 'missing' } };

  return { status: 200, body: await delivery.put(userId, result.data) };
}
