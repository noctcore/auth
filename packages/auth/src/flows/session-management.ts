/**
 * A signed-in user's sessions: listing them, revoking one, every other one, or
 * all of them, and signing out.
 *
 * Session management is a high-privilege action (the auth guide's advice):
 * revoking another device's session, or every other session, needs a fresh
 * credential proof by default, so a stolen session cannot keep signing the
 * owner out. An app may turn either check off (`session.requireFreshAuth`);
 * the door then still needs a live session of the same user. Signing out of
 * the current device, or everywhere including it, needs none.
 * Signing out of other devices or everywhere also voids a pending email change.
 * A session whose account owes an action (`auth.accounts.requireAction`) may
 * end only itself (`logout`, revoking its own handle) or every session
 * (`revokeAll`); revoking another device or every other one answers
 * `action_required`. `list` reads the session as it is handed in.
 *
 * A client only ever sees a session's public handle (`AuthCore.sessionHandle`),
 * never its store key: the list shows handles and revoke takes one.
 */
import { requireFreshAuth } from './session-validation';
import { PURPOSE, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import type { IssuedSession } from '../core/plugin-context';
import { createBlankSessionCookie, type CookieSpec } from '../http/cookie';
import type { AuthUser, StoredSession } from '../ports/stores';
import { fail, ok, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/**
 * What signing out of other devices, or of all of them, voids: a pending email
 * change, so one started from a session the owner just ended dies with it.
 */
const SIGN_OUT_PURPOSES: readonly string[] = [PURPOSE.emailChange];

export interface SessionSummary {
  /**
   * The session's public handle: an HMAC of its store key under a key derived
   * from the server secret. Pass it to `sessions.revoke`. Never the store key.
   */
  readonly handle: string;
  readonly current: boolean;
  readonly createdAt: number;
  readonly lastActiveAt: number;
  readonly expiresAt: number;
  readonly ip: string;
  readonly userAgent: string;
}

export async function listSessions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  session: StoredSession<A>,
): Promise<SessionSummary[]> {
  const active = await core.sessions.listActive(session.userId);

  return active
    .sort((a, b) => b.lastActiveAt - a.lastActiveAt)
    .map((s) => ({
      handle: core.sessionHandle(s.id),
      current: s.id === session.id,
      createdAt: s.createdAt,
      lastActiveAt: s.lastActiveAt,
      expiresAt: s.expiresAt,
      ip: s.ip,
      userAgent: s.userAgent,
    }));
}

/**
 * What `sessions.revoke` answers: the store id of the session it ended (the
 * id `onSessionsRevoked` reports), or `revoked: false` with no id.
 */
export type RevokeSessionOutcome =
  { readonly revoked: true; readonly sessionId: string } | { readonly revoked: false };

/**
 * Revokes the caller's session that `handle` names. Another device's session
 * needs fresh authentication unless `session.requireFreshAuth.revokeSession`
 * is false. A handle that names none of the caller's live sessions (garbage,
 * stale, or another user's) answers `{ revoked: false }`, the same as a
 * session that is already gone, so revoke cannot be used to learn whether a
 * handle belongs to anyone.
 */
export async function revokeSession<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { session: StoredSession<A>; handle: string; meta: RequestMeta },
): Promise<AuthResult<RevokeSessionOutcome>> {
  const userId = input.session.userId;

  // Another device's session is high privilege: liveness and freshness are
  // read from the live copy of the caller's session, not from the object
  // passed in. The check comes before any lookup, so a refused session gets
  // the same refusal for every handle that is not its own.
  if (!core.matchesSessionHandle(input.session.id, input.handle)) {
    const live = settings.requireFreshAuth.revokeSession
      ? await core.requireFreshLiveSession(input.session)
      : await core.requireLiveSession(input.session);

    if (!live.ok) return live;

    // A session whose account owes an action ends only itself.
    const owed = await core.refusePendingActions(live.value.userId);

    if (owed) return owed;
  }

  // Only the caller's own sessions are searched: a handle is never resolved
  // across users, so another user's handle finds nothing here.
  // A handle listed before a secret rotation still names its session while
  // the previous secret is configured; the next list shows the current one.
  const target = (await core.sessions.listActive(userId)).find((s) =>
    core.matchesSessionHandle(s.id, input.handle),
  );

  const ids = target ? await core.sessions.revoke(userId, [target.id]) : [];

  if (ids.length > 0) {
    await core.emit({ type: 'session.revoked', userId, reason: 'revoke-one' }, input.meta);

    await core.notifyRevoked(userId, ids, 'revoke-one');
  }

  const [sessionId] = ids;

  return ok(sessionId === undefined ? { revoked: false } : { revoked: true, sessionId });
}

/**
 * Signs out every other device: revokes all sessions and re-issues the
 * caller's. Needs fresh authentication unless
 * `session.requireFreshAuth.revokeOtherSessions` is false.
 */
export async function revokeOtherSessions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { session: StoredSession<A>; meta: RequestMeta },
): Promise<AuthResult<IssuedSession<A>>> {
  const live = await core.confirmLiveSession(input.session);

  if (!live) return fail('session_expired', 'session_not_active');

  const owed = await core.refusePendingActions(live.userId);

  if (owed) return owed;

  // High privilege, like revoking one device: a stolen session must not be
  // able to sign the owner out everywhere. Freshness is read from the live
  // copy, not from the object the caller passed in.
  if (settings.requireFreshAuth.revokeOtherSessions) {
    const fresh = requireFreshAuth(core, settings, live);

    if (!fresh.ok) return fresh;
  }

  const user = await core.users.findById(live.userId);

  if (!user) return fail('session_expired', 'user_missing');

  await core.revokeAllSessions(user.id, 'revoke-others');
  await core.tokens.revokeAll(user.id, SIGN_OUT_PURPOSES);

  return core.issueSession(user, {
    via: 'revoke-others',
    meta: input.meta,
    inherit: live,
    authenticatedAt: live.authenticatedAt,
  });
}

/**
 * Signs out everywhere, this device included. Throws when a `secureAccount`
 * hook fails, after every session is revoked and the tokens are voided; the
 * answer then carries no blank cookie, but the cookie names a session that is
 * already gone: the next request validates it as ended, and the adapters
 * clear it then.
 */
export async function revokeAllSessions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { session: StoredSession<A>; meta: RequestMeta },
): Promise<{ cookie: CookieSpec }> {
  // A `secureAccount` hook that fails makes the revocation throw once the
  // sessions are gone; the tokens are voided all the same.
  try {
    await core.revokeAllSessions(input.session.userId, 'revoke-all');
  } finally {
    await core.tokens.revokeAll(input.session.userId, SIGN_OUT_PURPOSES);
  }

  return { cookie: createBlankSessionCookie(core.cookie, input.meta.origin) };
}

/**
 * Ends the session the token names. Returns the blank cookie, even for an
 * unknown token.
 *
 * Fails closed: when the store cannot delete the session, the user's epoch is
 * bumped instead, so the token stops validating, and so does every other
 * session of the user (`SessionManager.endToken`). The `logout` event then
 * carries `fenced: true`, a `sessions.revoked` event follows, and
 * `onSessionsRevoked` hears every session the fence ended. Only when the epoch
 * write fails as well does this throw, with the session still live; the
 * adapters clear the cookies all the same.
 */
export async function logout<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { token: string | null | undefined; meta: RequestMeta },
): Promise<{ cookie: CookieSpec }> {
  const ending = await core.sessions.endToken(input.token);

  if (ending) {
    const { userId } = ending.session;

    if (ending.fenced) {
      await core.emit({ type: 'logout', userId, data: { fenced: true } }, input.meta);
      await core.emit({ type: 'sessions.revoked', userId, reason: 'logout' }, input.meta);
    } else {
      await core.emit({ type: 'logout', userId }, input.meta);
    }

    await core.notifyRevoked(userId, ending.ended, 'logout');
  }

  return { cookie: createBlankSessionCookie(core.cookie, input.meta.origin) };
}
