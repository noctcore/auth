import { toPublicError, type RequestMeta, type StoredSession } from '@noctcore/auth';
import { members, type AppAuth } from '../membership/auth';

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

type Session = StoredSession<Record<string, never>>;

/** Your staff live in a scope of their own; these roles may use the support page. */
const STAFF_SCOPE = 'staff';
const SUPPORT_ROLES: ReadonlySet<string> = new Set(['support', 'owner']);

/**
 * Your role check, on every support route: `auth.admin` trusts its caller.
 * The role is read from the store on each call, so a demoted agent loses the
 * page at once. Actions that end sessions or send mail also need a fresh
 * sign-in of the agent, so a stolen support session left open cannot use them.
 */
async function supportAgent(
  auth: AppAuth,
  session: Session,
  options: { readonly fresh: boolean },
): Promise<Reply | null> {
  const member = await members.findMember(STAFF_SCOPE, session.userId);

  if (!member || !SUPPORT_ROLES.has(member.role)) return { status: 403, body: null };

  if (options.fresh) {
    const fresh = auth.requireFreshAuth(session);

    if (!fresh.ok) return { status: 401, body: toPublicError(fresh) };
  }

  return null;
}

/** GET /support/users/:userId/sessions */
export async function listUserSessions(
  auth: AppAuth,
  session: Session,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  const refused = await supportAgent(auth, session, { fresh: false });

  if (refused) return refused;

  // Handles only, never store keys: safe to send to the support page.
  const sessions = await auth.admin.sessions.list({ userId, actor: session.userId, meta });

  return { status: 200, body: { sessions } };
}

/** DELETE /support/users/:userId/sessions/:handle */
export async function endUserSession(
  auth: AppAuth,
  session: Session,
  userId: string,
  handle: string,
  meta: RequestMeta,
): Promise<Reply> {
  const refused = await supportAgent(auth, session, { fresh: true });

  if (refused) return refused;

  const { revoked } = await auth.admin.sessions.revoke({
    userId,
    handle,
    actor: session.userId,
    meta,
  });

  return { status: revoked ? 204 : 404, body: null };
}

/** DELETE /support/users/:userId/sessions: signs the user out everywhere. */
export async function endAllUserSessions(
  auth: AppAuth,
  session: Session,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  const refused = await supportAgent(auth, session, { fresh: true });

  if (refused) return refused;

  await auth.admin.sessions.revokeAll({ userId, actor: session.userId, meta });

  return { status: 204, body: null };
}

/** POST /support/users/:userId/password-reset: mails the user's own address. */
export async function sendUserReset(
  auth: AppAuth,
  session: Session,
  userId: string,
  meta: RequestMeta,
): Promise<Reply> {
  const refused = await supportAgent(auth, session, { fresh: true });

  if (refused) return refused;

  // `{ sent }`, and the reason when nothing went out. Never the link.
  const outcome = await auth.admin.sendPasswordReset({ userId, actor: session.userId, meta });

  return { status: 200, body: outcome };
}
