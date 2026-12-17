/**
 * Support tools for another user's sessions: `auth.admin.sessions.list`,
 * `revoke` and `revokeAll`. Admin calls: they trust the caller, so run your
 * own role check first and never expose them on a user-facing route. Each
 * takes an `actor` (your support user's id, or a named system actor) and
 * writes it into its audit row as `data.actor`.
 *
 * - `list` answers the user's live sessions by public handle, never a store
 *   key, in the shape `sessions.list` answers (`current` is always false: no
 *   session of the user is the caller's).
 * - `revoke` marks the one session the handle names as ended (in the
 *   counter store, until the later of the session's expiry and
 *   `ENDED_MARK_MIN_MS` from now), then deletes it. A touch
 *   writes only to a row that still exists, so the session is never written
 *   back, and a re-issue of it already under way that mints after the mark
 *   is rolled back by `issueSession`, so no replacement outlives the call.
 * - `revokeAll` ends every session through the epoch fence: the epoch moves
 *   first, so a sign-in that read the account before the call mints a session
 *   that never validates, and the device cookies of the lockout bypass are
 *   void with it. It voids a pending email change too, as the user's own
 *   "sign out everywhere" does.
 *
 * Both revocations report to `onSessionsRevoked` with reason `admin`. They do
 * not run `secureAccount`: support ending sessions is not the owner taking
 * the account back, so provider links stay.
 *
 * Guide: Build, "Support tools".
 */
import { PURPOSE } from './settings';
import type { SessionSummary } from './session-management';
import type { AuthCore } from '../core/auth-core';
import { ADMIN_REVOCATION } from '../core/hooks';
import type { AuthUser } from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import type { RequestMeta } from '../shared/meta';

/** What `revokeAll` voids besides the sessions: a pending email change, as signing out everywhere does. */
const SIGN_OUT_PURPOSES: readonly string[] = [PURPOSE.emailChange];

export interface AdminSessionsListInput {
  /** The user whose sessions to list. */
  readonly userId: string;
  /** Who is asking (your support user's id, or a named system actor), for the audit row. */
  readonly actor: string;
  readonly meta?: RequestMeta;
}

export interface AdminSessionRevokeInput {
  /** The user the session belongs to. */
  readonly userId: string;
  /** The session's public handle, from `admin.sessions.list`. */
  readonly handle: string;
  /** Who is ending it, for the audit row. */
  readonly actor: string;
  readonly meta?: RequestMeta;
}

export interface AdminSessionsRevokeAllInput {
  readonly userId: string;
  /** Who is ending them, for the audit row. */
  readonly actor: string;
  readonly meta?: RequestMeta;
}

/**
 * The user's live sessions, newest activity first, each named by its public
 * handle. Writes `admin.sessions_listed` with `data.actor` and `data.count`.
 */
export async function adminListSessions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: AdminSessionsListInput,
): Promise<SessionSummary[]> {
  assertAdminText('admin.sessions.list', 'userId', input.userId, true);
  assertAdminText('admin.sessions.list', 'actor', input.actor, true);

  const { userId, actor } = input;
  const active = await core.sessions.listActive(userId);

  // Built field by field: the store key (`id`) and the attributes never
  // reach the answer, only the public handle does.
  const summaries = active
    .sort((a, b) => b.lastActiveAt - a.lastActiveAt)
    .map((s): SessionSummary => ({
      handle: core.sessionHandle(s.id),
      current: false,
      createdAt: s.createdAt,
      lastActiveAt: s.lastActiveAt,
      expiresAt: s.expiresAt,
      ip: s.ip,
      userAgent: s.userAgent,
    }));

  await core.emit(
    { type: 'admin.sessions_listed', userId, data: { actor, count: summaries.length } },
    input.meta,
  );

  return summaries;
}

/**
 * Ends the user's session that `handle` names. Answers `{ revoked: false }`
 * for a handle that names none of the user's live sessions (garbage, stale,
 * another user's, or one already ended), and writes nothing then. A revoke
 * writes `session.revoked` (reason `admin`, `data.actor`) and reports the
 * session to `onSessionsRevoked`.
 */
export async function adminRevokeSession<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: AdminSessionRevokeInput,
): Promise<{ readonly revoked: boolean }> {
  assertAdminText('admin.sessions.revoke', 'userId', input.userId, true);
  assertAdminText('admin.sessions.revoke', 'handle', input.handle, true);
  assertAdminText('admin.sessions.revoke', 'actor', input.actor, true);

  const { userId, actor } = input;

  // Only this user's sessions are searched, so a handle is never resolved
  // across users.
  const target = (await core.sessions.listActive(userId)).find((s) =>
    core.matchesSessionHandle(s.id, input.handle),
  );

  if (!target) return { revoked: false };

  // Marked before the delete: a re-issue of this session already under way
  // (a step-up, signing out other devices, a device-code approval) that mints
  // after the mark is rolled back by `issueSession`, so its replacement does
  // not outlive this revocation.
  await core.throttle.markSessionEnded(target.id, target.expiresAt);

  const ids = await core.sessions.revoke(userId, [target.id]);

  if (ids.length === 0) return { revoked: false };

  await core.emit(
    { type: 'session.revoked', userId, reason: ADMIN_REVOCATION, data: { actor } },
    input.meta,
  );

  await core.notifyRevoked(userId, ids, ADMIN_REVOCATION);

  return { revoked: true };
}

/**
 * Ends every session of the user through the epoch fence, and a pending
 * email change. Answers how many sessions the walk removed (`revoked`); the
 * epoch has ended every other one already, so 0 does not mean one was left
 * live. Writes `sessions.revoked` (reason `admin`, `data.actor`) and reports
 * the removed sessions to `onSessionsRevoked`, then voids the email change.
 * A session store failure throws with no row written and no hook told; when
 * it came after the epoch moved, the sessions are ended all the same. The
 * email change is voided either way. Safe to call again.
 */
export async function adminRevokeAllSessions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: AdminSessionsRevokeAllInput,
): Promise<{ readonly revoked: number }> {
  assertAdminText('admin.sessions.revokeAll', 'userId', input.userId, true);
  assertAdminText('admin.sessions.revokeAll', 'actor', input.actor, true);

  const { userId, actor } = input;

  try {
    const ids = await core.sessions.revokeAll(userId);

    // Neither throws: a failing audit sink and a failing hook are logged.
    await core.emit(
      { type: 'sessions.revoked', userId, reason: ADMIN_REVOCATION, data: { actor } },
      input.meta,
    );

    await core.notifyRevoked(userId, ids, ADMIN_REVOCATION);

    return { revoked: ids.length };
  } finally {
    await core.tokens.revokeAll(userId, SIGN_OUT_PURPOSES);
  }
}
