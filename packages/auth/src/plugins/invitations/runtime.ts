/**
 * What the invitation flows share: the runtime, throttling, the inviter's
 * permission check, and the audit row of a refusal.
 */
import type { AttemptRule, InvitationRequest, InvitationsSettings } from './options';
import type { PluginContext } from '../../core/plugin-context';
import type { AuthEventType } from '../../ports/audit';
import type { InvitationStore, StoredInvitation } from '../../ports/invitations';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { DISABLED_REASON } from '../../core/hooks';
import { sha256Hex } from '../../crypto/hash';
import { KEYED_HASH_PURPOSE } from '../../crypto/purposes';
import { describeError } from '../../shared/describe-error';
import { fail, type AuthErrorCode, type AuthFailure } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly store: InvitationStore;
  readonly settings: InvitationsSettings;
}

/**
 * The stored form of an invitation token: its SHA-256, under no key, like the
 * reset and verification links. The token is 256 random bits, so a leaked
 * table cannot be searched without one, and rotating the server secret leaves
 * every pending invitation working.
 */
export function tokenHash(token: string): string {
  return sha256Hex(token);
}

/** The keyed-hash purpose of the per-address throttle key, so no raw address is a counter key. */
const ADDRESS_PURPOSE = KEYED_HASH_PURPOSE.invitationAddress;

/** An invitation as the flows hand it out: never its hash. */
export interface InvitationView {
  readonly id: string;
  readonly scope: string;
  readonly email: string;
  readonly inviterId: string;
  readonly payload: Readonly<Record<string, string>>;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export function view(invitation: StoredInvitation): InvitationView {
  return {
    id: invitation.id,
    scope: invitation.scope,
    email: invitation.email,
    inviterId: invitation.inviterId,
    payload: invitation.payload,
    createdAt: new Date(invitation.createdAt),
    expiresAt: new Date(invitation.expiresAt),
  };
}

/** One hit on a window; a `rate_limited` failure (and one audit row per window) when over it. */
export async function limit(
  r: Runtime,
  door: 'ip' | 'inviter' | 'address',
  subject: string,
  rule: AttemptRule,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const key = door === 'address' ? r.core.keyedHash(ADDRESS_PURPOSE, subject) : subject;
  const hit = await r.core.throttle.hit(`invitation-${door}:${key}`, rule);

  if (hit.allowed) return null;

  if (hit.firstRefusal)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `invitation-${door}` }, meta);

  return fail('rate_limited', `rate_limited:invitation-${door}`, {
    retryAfterSeconds: hit.retryAfterSeconds,
  });
}

/** The app's permission check. Throwing refuses; the error is logged without the request. */
export async function allowed(r: Runtime, request: InvitationRequest): Promise<boolean> {
  try {
    return (await r.settings.authorize(request)) === true;
  } catch (error) {
    r.core.logger.error('Invitation permission check failed', {
      action: request.action,
      error: describeError(error),
    });

    return false;
  }
}

/** Writes the audit row of a refusal and returns the failure. */
export async function refused(
  r: Runtime,
  code: AuthErrorCode,
  reason: string,
  userId: string | null,
  meta: RequestMeta,
  type: AuthEventType = 'invitation.refused',
): Promise<AuthFailure> {
  await r.core.emit({ type, ...(userId === null ? {} : { userId }), reason }, meta);

  return fail(code, reason);
}

/**
 * The acting session, checked by `requireActingSession`: null when it is
 * live and its account open, else the `session_expired` refusal (reason
 * `session_not_live` or `disabled_account`), or `action_required` for an
 * account that owes an action (`auth.accounts.requireAction`). `create`, `list` and `revoke`
 * call it before any throttle count or store write; `accept` calls it after
 * its per-IP count and the token and domain checks (a refused token writes
 * its audit row first), before it reads the account or spends anything. So a
 * revoked session, or one of a disabled account that its revocation missed,
 * creates, revokes and accepts nothing. A request that read the account as
 * open before the disabled state was written is not stopped here.
 */
export async function deadActor<A>(
  r: Runtime,
  session: StoredSession<A>,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const acting = await r.core.requireActingSession(session);

  if (acting.ok) return null;

  // A live session that owes an action is not signed out: its refusal stays.
  if (acting.code === 'action_required')
    return refused(r, acting.code, acting.reason, session.userId, meta);

  // The plugin's own reason for a session that is not live, kept as it was.
  const reason = acting.reason === DISABLED_REASON ? DISABLED_REASON : 'session_not_live';

  return refused(r, 'session_expired', reason, session.userId, meta);
}
