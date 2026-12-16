/**
 * The owner's side after creation: list their keys, revoke one or all. Each
 * needs a live session of the owner, read from the store, so a key can never
 * list or revoke keys. None of them reads the disabled state, on purpose: they
 * grant nothing, so a session of a disabled account its revocation missed may
 * still list its keys and revoke them (`disable` revokes them all anyway). Revoking deletes the key: the next request with it is
 * refused like an unknown key. `revokeAllForUser` is the app's own door (an
 * admin, a support tool, a user being disabled), with no session, and
 * `revokeLeaked` the door for a secret scanner's report of a leaked key.
 */
import { parseKey } from './format';
import { ACCOUNT_DISABLED_REVOCATION } from '../../core/hooks';
import {
  liveSession,
  refused,
  secretMatches,
  view,
  type ApiKeyView,
  type Runtime,
} from './runtime';
import type { StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { isStorableText } from '../../shared/text';

export interface RevokeApiKeyInput<A> {
  readonly session: StoredSession<A>;
  /** The key's id (from `create` or `list`). */
  readonly id: string;
  readonly meta: RequestMeta;
}

/** The owner's keys, newest first, expired ones included until revoked. */
export async function listApiKeys<A>(
  r: Runtime,
  input: { readonly session: StoredSession<A>; readonly meta: RequestMeta },
): Promise<AuthResult<ApiKeyView[]>> {
  const live = await liveSession(r, input.session);

  if (!live) return refused(r, 'session_expired', 'session_not_active', null, input.meta);

  const keys = await r.store.listByUser(live.userId);

  return ok(keys.sort((a, b) => b.createdAt - a.createdAt).map((key) => view(r, key)));
}

/** Revokes one of the owner's keys. A key id that names no key of theirs answers `{ revoked: false }`. */
export async function revokeApiKey<A>(
  r: Runtime,
  input: RevokeApiKeyInput<A>,
): Promise<AuthResult<{ revoked: boolean }>> {
  const live = await liveSession(r, input.session);

  if (!live) return refused(r, 'session_expired', 'session_not_active', null, input.meta);

  const id: unknown = input.id;
  // An id a database could not hold names no key, and never reaches the store.
  const revoked = isStorableText(id) && (await r.store.revoke(live.userId, id));

  if (revoked)
    await r.core.emit(
      { type: 'api_key.revoked', userId: live.userId, data: { key: id, count: 1 } },
      input.meta,
    );

  return ok({ revoked });
}

/** Revokes every key of the session's owner. */
export async function revokeAllApiKeys<A>(
  r: Runtime,
  input: { readonly session: StoredSession<A>; readonly meta: RequestMeta },
): Promise<AuthResult<{ revoked: number }>> {
  const live = await liveSession(r, input.session);

  if (!live) return refused(r, 'session_expired', 'session_not_active', null, input.meta);

  return ok(await revokeAllForUser(r, { userId: live.userId, meta: input.meta }));
}

/**
 * Revokes every key of a user, for the app's own doors and for the
 * `revokeWithSessions` reasons. Run it only after your own checks.
 */
export async function revokeAllForUser(
  r: Runtime,
  input: { readonly userId: string; readonly meta?: RequestMeta },
): Promise<{ revoked: number }> {
  const removed = await r.store.revokeAll(input.userId);

  // Only the two fields: a plain JavaScript caller's own `reason` never
  // reaches the audit row.
  await recordRevokedAll(
    r,
    { userId: input.userId, ...(input.meta === undefined ? {} : { meta: input.meta }) },
    removed.length,
  );

  return { revoked: removed.length };
}

/**
 * The audit row of a revoke of every key of a user, when any went. The
 * reason is set when the sessions went too: `sessions_` and their reason.
 */
async function recordRevokedAll(
  r: Runtime,
  input: {
    readonly userId: string;
    readonly reason?: `sessions_${string}`;
    readonly meta?: RequestMeta;
  },
  count: number,
): Promise<void> {
  if (count === 0) return;

  await r.core.emit(
    {
      type: 'api_key.revoked',
      userId: input.userId,
      ...(input.reason === undefined ? {} : { reason: input.reason }),
      data: { count },
    },
    input.meta,
  );
}

/**
 * Revokes every key of a user whose account the owner is taking back, for a
 * reason in `revokeWithSessions` (a `secureAccount` hook). It runs before
 * the sessions are revoked and again after, so a key made in between goes
 * too. The store is asked twice; a second failure writes an audit row and
 * throws, so the flow fails instead of reporting a recovery that left a key.
 */
export async function revokeWhileSecuring(
  r: Runtime,
  userId: string,
  reason: string,
): Promise<void> {
  const removed = await revokeOrRecord(r, userId, reason);

  if (removed === null) throw new Error('apiKeys: keys not revoked while securing the account');

  await recordRevokedAll(r, { userId, reason: `sessions_${reason}` }, removed.length);
}

/**
 * Revokes every key of an account `auth.accounts.disable` closed (the
 * `onAccountDisabled` hook), whatever `revokeWithSessions` lists: a key is a
 * credential the account holds. The store is asked twice; a second failure
 * writes an audit row and throws, so `disable` reports its `hooks` step for
 * the caller to repeat.
 */
export async function revokeForDisabled(r: Runtime, userId: string): Promise<void> {
  const removed = await revokeOrRecord(r, userId, ACCOUNT_DISABLED_REVOCATION);

  if (removed === null) throw new Error('apiKeys: keys not revoked for the disabled account');

  await recordRevokedAll(
    r,
    { userId, reason: `sessions_${ACCOUNT_DISABLED_REVOCATION}` },
    removed.length,
  );
}

/**
 * Revokes every key of a user whose sessions were reported revoked for a
 * reason in `revokeWithSessions` (the `onSessionsRevoked` hook), whatever the
 * reason; after `revokeWhileSecuring` took the keys it finds none. The core
 * logs and swallows a failing hook, so a key store outage here would leave
 * the keys alive in silence: the store is
 * asked twice, and a second failure writes an audit row and an error naming
 * the user, for the app to run `revokeAllForUser` again. Only the store call
 * is retried, so a failing audit write never hides a revoke that happened.
 */
export async function revokeWithSessions(
  r: Runtime,
  userId: string,
  reason: string,
): Promise<void> {
  const removed = await revokeOrRecord(r, userId, reason);

  if (removed !== null)
    await recordRevokedAll(r, { userId, reason: `sessions_${reason}` }, removed.length);
}

/**
 * The store's revoke of every key of the user, asked twice. After a second
 * failure: an error log and an audit row naming the user, and null.
 */
async function revokeOrRecord(
  r: Runtime,
  userId: string,
  reason: string,
): Promise<readonly string[] | null> {
  try {
    return await r.store.revokeAll(userId);
  } catch {
    try {
      return await r.store.revokeAll(userId);
    } catch (error) {
      r.core.logger.error('apiKeys: keys not revoked with the sessions; run revokeAllForUser', {
        userId,
        reason,
        error: describeError(error),
      });

      await r.core.emit(
        {
          type: 'api_key.refused',
          userId,
          reason: 'revoke_with_sessions_failed',
          data: { sessions: reason },
        },
        undefined,
      );

      return null;
    }
  }
}

/**
 * Revokes the key a secret scanner found in public, for the alert endpoint
 * you register with the scanner (after checking the report's signature).
 * The whole key is checked, not just its id: ids are public, so anyone can
 * publish an id with a made-up secret, and that report revokes nothing.
 * An expired key, or one whose owner is gone, is revoked all the same.
 */
export async function revokeLeaked(
  r: Runtime,
  input: { readonly token: string; readonly meta?: RequestMeta },
): Promise<{ revoked: boolean }> {
  const token: unknown = input.token;
  const parsed = typeof token === 'string' ? parseKey(r.pattern, token.trim()) : null;

  if (!parsed) return { revoked: false };

  const stored = await r.store.find(parsed.id);

  if (!stored || !secretMatches(parsed.secret, stored)) return { revoked: false };

  const revoked = await r.store.revoke(stored.userId, stored.id);

  if (revoked)
    await r.core.emit(
      {
        type: 'api_key.revoked',
        userId: stored.userId,
        reason: 'leaked',
        data: { key: stored.id, count: 1 },
      },
      input.meta,
    );

  return { revoked };
}
