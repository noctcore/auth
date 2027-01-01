/**
 * Checking a request's session: the token is valid and unexpired, every
 * `onSessionValidate` hook accepts it, every `sessionStanding` hook adds its
 * standing for this request, the account's pending actions are read from the
 * user store, and (for high-privilege actions) its last credential proof is
 * recent enough.
 */
import type { FlowSettings } from './settings';
import { actionsRefusal, type AuthCore } from '../core/auth-core';
import {
  DELETED_REASON,
  DISABLED_REASON,
  firstRefusal,
  refuse,
  type Refusal,
  type SessionStanding,
  type TwoFactorStanding,
  type ValidatedSession,
} from '../core/hooks';
import type { Clock } from '../ports/clock';
import type { AuthUser, StoredSession } from '../ports/stores';
import { fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

export async function validateRequest<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { token: string | null | undefined; meta?: RequestMeta; touch?: boolean },
): Promise<AuthResult<ValidatedSession<A>>> {
  const result = await core.sessions.validate(input.token, { touch: input.touch ?? true });

  // `session_expired` is also a result code: its audit reason is spelled apart.
  if (!result.ok)
    return fail(
      'session_expired',
      result.reason === 'expired' ? 'session_past_expiry' : `session_${result.reason}`,
    );

  // `auth.accounts.disable` and an erasure end the sessions through the
  // epoch; this read ends one a failed revocation left behind, and one whose
  // user is gone (a sign-in that raced the erasure, or an epoch row deleted
  // with the user row). Only with the disabled state in the user store: one
  // read per request (`findAccountState`), or two in parallel without it.
  // The same read brings the pending actions, read live on every request so
  // an action required while the session is live confines it now.
  const { closed, pendingActions } = await core.accountStanding(result.session.userId);

  if (closed !== null)
    return revokeRefused(
      core,
      result.session,
      refuse(closed === 'deleted' ? DELETED_REASON : DISABLED_REASON, 'session_expired'),
      input.meta,
    );

  const owed = pendingActions.length > 0 ? { pendingActions } : null;

  // Without hooks, nothing to copy: this runs on every request.
  if (core.hooks.onSessionValidate.length === 0 && core.hooks.sessionStanding.length === 0)
    return ok(owed ? { ...result.session, ...owed } : result.session);

  // The hooks get a frozen view: none can change the session a later hook
  // checks (its user, its id) or the one this answers with. A session no view
  // can be made of is ended, as a hook's refusal would end it.
  const view = core.readOnlySession(result.session, 'validate');

  if (!view.ok)
    return revokeRefused(core, result.session, refuse(view.reason, 'session_expired'), input.meta);

  const refusal = await firstRefusal(core.hooks.onSessionValidate, {
    session: view.value,
    meta: input.meta,
  });

  if (refusal) return revokeRefused(core, result.session, refusal, input.meta);

  const standing = await standingOf(core, view.value, input.meta);

  return ok(standing || owed ? { ...result.session, ...standing, ...owed } : result.session);
}

/** Ends a session validation refused, with its audit row and the revocation hooks. */
async function revokeRefused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  session: StoredSession<A>,
  refusal: Refusal,
  meta: RequestMeta | undefined,
): Promise<AuthFailure> {
  const ids = await core.sessions.revoke(session.userId, [session.id]);

  await core.emit(
    { type: 'session.revoked', userId: session.userId, reason: refusal.reason },
    meta,
  );

  await core.notifyRevoked(session.userId, ids, refusal.reason);

  return fail(
    refusal.code === 'invalid_credentials' ? 'session_expired' : refusal.code,
    refusal.reason,
  );
}

/**
 * Whether the response to a request should clear its session cookie, given
 * what `validateRequest` answered for the token: true when the token was
 * refused for good, false when it was accepted or refused only because
 * another request may still be adopting it from the app's own store
 * (`adoptLegacySessions`), so the next request can find the adopted session.
 * The adapters clear the cookie through this one check so they cannot drift.
 */
export function clearsSessionCookie(result: AuthResult<unknown>): boolean {
  return !result.ok && result.reason !== 'session_adopting';
}

/** Restrictiveness of each two-factor state: a later hook can tighten it, never loosen it. */
const TWO_FACTOR_RANK: Readonly<Record<TwoFactorStanding['state'], number>> = {
  grace: 1,
  'enrollment-only': 2,
};

/** Every `sessionStanding` hook's `twoFactor`, merged; null when none added anything. */
async function standingOf<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  session: StoredSession<A>,
  meta: RequestMeta | undefined,
): Promise<Pick<SessionStanding, 'twoFactor'> | null> {
  let twoFactor: TwoFactorStanding | undefined;

  for (const hook of core.hooks.sessionStanding) {
    const next = (await hook({ session, meta }))?.twoFactor;

    if (next && (!twoFactor || TWO_FACTOR_RANK[next.state] > TWO_FACTOR_RANK[twoFactor.state]))
      twoFactor = next;
  }

  return twoFactor ? { twoFactor } : null;
}

/**
 * Refuses when the session's last credential proof is older than
 * `freshAuthAge`. A session whose `pendingActions` (the standing
 * `validateRequest` attached) lists an action is refused with
 * `action_required` first, unless `options.action` is one of them: a route
 * that serves that action passes its name, and no other check passes.
 */
export function requireFreshAuth<A>(
  core: { readonly clock: Clock },
  settings: FlowSettings,
  session: StoredSession<A> & Pick<SessionStanding, 'pendingActions'>,
  options?: { readonly action?: string },
): AuthResult<void> {
  const owed = actionsRefusal(pendingOf(session), options?.action);

  if (owed) return owed;

  return core.clock.now() - session.authenticatedAt <= settings.freshAuthAgeMs
    ? ok()
    : fail('fresh_auth_required', 'stale_authentication');
}

/** The pending actions a validated session carries; none for a value that is not a list. */
function pendingOf(session: Pick<SessionStanding, 'pendingActions'>): readonly string[] {
  const listed: unknown = session.pendingActions;

  return Array.isArray(listed) ? (listed as readonly string[]) : [];
}
