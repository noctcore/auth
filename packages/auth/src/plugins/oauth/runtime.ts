/**
 * What the OAuth flows share: the runtime, throttling, the audit row of a
 * refusal, and the context handed to providers.
 */
import { loopbackOriginsOf } from './base-url';
import { createHttp } from './http';
import type { OAuthSettings } from './options';
import type { OAuthProvider, ProviderContext } from './provider';
import { DISABLED_REASON } from '../../core/hooks';
import type { PluginContext } from '../../core/plugin-context';
import { KEYED_HASH_PURPOSE, TOKEN_PURPOSE } from '../../crypto/purposes';
import type { AuthEvent, AuthEventType } from '../../ports/audit';
import type { ProviderAccountStore } from '../../ports/provider-accounts';
import type { AuthUser, StoredSession } from '../../ports/stores';
import {
  fail,
  ok,
  type AuthErrorCode,
  type AuthFailure,
  type AuthResult,
} from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly store: ProviderAccountStore;
  /** The flows' states: the core's tokens, or tokens of their own over `stateStore`. */
  readonly states: Context['tokens'];
  readonly settings: OAuthSettings;
}

/**
 * The token store purpose of a flow's state: every row the plugin writes to a
 * token store has it, and no other row does.
 */
export const OAUTH_STATE_PURPOSE = TOKEN_PURPOSE.oauthState;
/** The keyed-hash purpose of the per-account throttle key, so no provider subject is a counter key. */
const ACCOUNT_PURPOSE = KEYED_HASH_PURPOSE.oauthAccount;

/** The setting each door counts against. */
const RULES = {
  'authorize-ip': 'perIp',
  'callback-ip': 'perIp',
  account: 'perAccount',
  refresh: 'perRefresh',
} as const;

export type LimitDoor = keyof typeof RULES;

/** The keyed hash a provider account's counter keys are built on, so no provider subject is a counter key. */
export function providerAccountKey(r: Runtime, provider: string, subject: string): string {
  return r.core.keyedHash(ACCOUNT_PURPOSE, `${provider}:${subject}`);
}

/** A door's `rate_limited` failure. */
const rateLimited = (door: LimitDoor, retryAfterSeconds: number): AuthFailure =>
  fail('rate_limited', `rate_limited:oauth-${door}`, { retryAfterSeconds });

/**
 * One hit on a window; a `rate_limited` failure (and one audit row per window)
 * when over it. `key` is the IP key, or `providerAccountKey` for the account
 * and refresh doors.
 */
export async function limit(
  r: Runtime,
  door: LimitDoor,
  key: string,
  meta: RequestMeta | undefined,
): Promise<AuthFailure | null> {
  const hit = await r.core.throttle.hit(`oauth-${door}:${key}`, r.settings[RULES[door]]);

  if (hit.allowed) return null;

  if (hit.firstRefusal)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `oauth-${door}` }, meta);

  return rateLimited(door, hit.retryAfterSeconds);
}

/**
 * The door's `rate_limited` failure while its window is full (the next hit
 * would be refused), without counting a hit or writing an audit row; null
 * while it has room.
 */
export async function limitSpent(
  r: Runtime,
  door: LimitDoor,
  key: string,
): Promise<AuthFailure | null> {
  const window = await r.core.throttle.peek(`oauth-${door}:${key}`, r.settings[RULES[door]]);

  return window.allowed ? null : rateLimited(door, window.retryAfterSeconds);
}

/** Writes the audit row of a refusal (with `data`, when given) and returns the failure. */
export async function refused(
  r: Runtime,
  code: AuthErrorCode,
  reason: string,
  meta: RequestMeta | undefined,
  userId?: string,
  type: AuthEventType = 'oauth.failed',
  data?: AuthEvent['data'],
): Promise<AuthFailure> {
  await r.core.emit(
    { type, ...(userId === undefined ? {} : { userId }), reason, ...(data ? { data } : {}) },
    meta,
  );

  return fail(code, reason);
}

/**
 * The live session a session-bound call (a link, an unlink, the provider
 * tokens) acts on, read by `requireActingSession` before it writes or hands
 * out anything (with `fresh`, fresh authentication too). A session of an
 * account the app disabled is refused with `session_expired` and an audit
 * row of `type`; the other refusals write none.
 */
export async function actingSession<A>(
  r: Runtime,
  session: StoredSession<A>,
  meta: RequestMeta | undefined,
  options: { readonly fresh: boolean; readonly type?: AuthEventType },
): Promise<AuthResult<StoredSession<A>>> {
  const acting = await r.core.requireActingSession(session, { fresh: options.fresh });

  if (acting.ok) return ok(acting.value as StoredSession<A>);
  if (acting.reason !== DISABLED_REASON) return acting;

  return refused(r, acting.code, acting.reason, meta, session.userId, options.type);
}

/**
 * The context handed to `provider`: the plugin's HTTP client, which may also
 * call plain http on the loopback origins of the base URLs the provider was
 * configured with (none for every provider but a built-in one pointed at a
 * local stand-in), and the core's clock.
 */
export function providerContext(r: Runtime, provider: OAuthProvider): ProviderContext {
  const http = createHttp({
    ...r.settings.httpSettings,
    loopbackOrigins: loopbackOriginsOf(provider),
  });

  return { http, now: () => r.core.clock.now() };
}
