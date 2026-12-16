/**
 * What the API key flows share: the runtime, the key view, throttling, the
 * app's checks (run so that a throw refuses), and the audit row of a refusal.
 * Nothing here ever sees a secret, except `secretHash`, which only hashes it.
 */
import type { ApiKeysSettings, AttemptRule } from './options';
import type { PluginContext } from '../../core/plugin-context';
import { hexDigestsEqual, sha256Hex } from '../../crypto/hash';
import type { AuthEventType } from '../../ports/audit';
import type { ApiKeyStore, StoredApiKey } from '../../ports/api-keys';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import { fail, type AuthErrorCode, type AuthFailure } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly store: ApiKeyStore;
  readonly settings: ApiKeysSettings;
  /** The anchored pattern of a key with the configured prefix. */
  readonly pattern: RegExp;
  /** Every key `verify` accepted, so `requireScope` takes no hand-built one. */
  readonly verified: WeakSet<object>;
}

/** The stored form of a secret: its SHA-256, under no key, so it survives a rotation of the server secret. */
export function secretHash(secret: string): string {
  return sha256Hex(secret);
}

/** Compared against when no key has the id, so an unknown id costs what a wrong secret does. */
const DUMMY_HASH = secretHash('');

/**
 * Whether `secret` is the stored key's, compared in constant time. With no
 * stored key it is compared against a dummy digest, so the work is the same.
 */
export function secretMatches(secret: string, stored: StoredApiKey | null): boolean {
  const matches = hexDigestsEqual(secretHash(secret), stored?.hash ?? DUMMY_HASH);

  return stored !== null && matches;
}

/** An API key as the flows hand it out: never its hash, never its secret. */
export interface ApiKeyView {
  /** The public key id. Pass it to `revoke`. */
  readonly id: string;
  /** The key's public start, `<prefix>_<id>`, to show beside its name so the owner can tell keys apart. */
  readonly prefix: string;
  readonly name: string;
  readonly scopes: readonly string[];
  readonly createdAt: Date;
  /** Null only for a key created under `allowNonExpiring`. */
  readonly expiresAt: Date | null;
  /** At most `lastUsedInterval` stale; null before the first use. */
  readonly lastUsedAt: Date | null;
}

export function view(r: Runtime, key: StoredApiKey): ApiKeyView {
  return {
    id: key.id,
    prefix: `${r.settings.prefix}_${key.id}`,
    name: key.name,
    scopes: [...key.scopes],
    createdAt: new Date(key.createdAt),
    expiresAt: key.expiresAt === null ? null : new Date(key.expiresAt),
    lastUsedAt: key.lastUsedAt === null ? null : new Date(key.lastUsedAt),
  };
}

/** The stored scopes the allowlist still holds: a scope the app removed works on no key. */
export function liveScopes(r: Runtime, scopes: readonly string[]): string[] {
  return scopes.filter((scope) => r.settings.scopes.has(scope));
}

/** One hit on a window; a `rate_limited` failure (and one audit row per window) when over it. */
export async function limit(
  r: Runtime,
  door: string,
  subject: string,
  rule: AttemptRule,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const hit = await r.core.throttle.hit(`api-key-${door}:${subject}`, rule);

  if (hit.allowed) return null;

  if (hit.firstRefusal)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `api-key-${door}` }, meta);

  return fail('rate_limited', `rate_limited:api-key-${door}`, {
    retryAfterSeconds: hit.retryAfterSeconds,
  });
}

/**
 * Runs one of the app's checks (`permits`, `isActive`): true only for a
 * literal `true`. A throw refuses, and is logged with `what` and the error,
 * never with the request.
 */
export async function allowed(
  r: Runtime,
  what: string,
  check: () => boolean | Promise<boolean>,
): Promise<boolean> {
  try {
    return (await check()) === true;
  } catch (error) {
    r.core.logger.error('API key check failed', { check: what, error: describeError(error) });

    return false;
  }
}

/** Whether the app lets this user act with every one of `scopes`, as they stand now. */
export async function ownerPermits(
  r: Runtime,
  user: AuthUser,
  scopes: readonly string[],
): Promise<boolean> {
  for (const scope of scopes)
    if (!(await allowed(r, 'permission', () => r.settings.permits({ user, scope })))) return false;

  return true;
}

/**
 * The session as the store holds it now, when it is live and still the same
 * user's; null otherwise, so a key (which has no session) or a hand-built
 * session object can never act as one. For the owner's flows that only take
 * keys away or list them (`list`, `revoke`, `revokeAll`): they act for a
 * disabled account too. Creating a key reads the session through
 * `requireActingSession` instead.
 */
export async function liveSession<A>(
  r: Runtime,
  session: StoredSession<A>,
): Promise<StoredSession<A> | null> {
  if (unnamedSession(session)) return null;

  const live = await r.core.sessions.findActive(session.id);

  return live && live.userId === session.userId ? (live as StoredSession<A>) : null;
}

/** Writes the audit row of a refusal and returns the failure. */
export async function refused(
  r: Runtime,
  code: AuthErrorCode,
  reason: string,
  userId: string | null,
  meta: RequestMeta | undefined,
  type: AuthEventType = 'api_key.refused',
): Promise<AuthFailure> {
  await r.core.emit({ type, ...(userId === null ? {} : { userId }), reason }, meta);

  return fail(code, reason);
}
