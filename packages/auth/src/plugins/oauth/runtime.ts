/**
 * What the OAuth flows share: the runtime, throttling, the audit row of a
 * refusal, and the context handed to providers.
 */
import type { OAuthSettings } from './options';
import type { ProviderContext } from './provider';
import type { PluginContext } from '../../core/plugin-context';
import { KEYED_HASH_PURPOSE, TOKEN_PURPOSE } from '../../crypto/purposes';
import type { AuthEventType } from '../../ports/audit';
import type { ProviderAccountStore } from '../../ports/provider-accounts';
import type { AuthUser } from '../../ports/stores';
import { fail, type AuthErrorCode, type AuthFailure } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly store: ProviderAccountStore;
  readonly settings: OAuthSettings;
}

/** The token store purpose of a flow's state. */
export const STATE_PURPOSE = TOKEN_PURPOSE.oauthState;
/** The keyed-hash purpose of the per-account throttle key, so no provider subject is a counter key. */
const ACCOUNT_PURPOSE = KEYED_HASH_PURPOSE.oauthAccount;

export type LimitDoor = 'authorize-ip' | 'callback-ip' | 'account';

/** One hit on a window; a `rate_limited` failure (and one audit row per window) when over it. */
export async function limit(
  r: Runtime,
  door: LimitDoor,
  subject: string,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const rule = door === 'account' ? r.settings.perAccount : r.settings.perIp;
  const key = door === 'account' ? r.core.keyedHash(ACCOUNT_PURPOSE, subject) : subject;
  const hit = await r.core.throttle.hit(`oauth-${door}:${key}`, rule);

  if (hit.allowed) return null;

  if (hit.firstRefusal)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `oauth-${door}` }, meta);

  return fail('rate_limited', `rate_limited:oauth-${door}`, {
    retryAfterSeconds: hit.retryAfterSeconds,
  });
}

/** Writes the audit row of a refusal and returns the failure. */
export async function refused(
  r: Runtime,
  code: AuthErrorCode,
  reason: string,
  meta: RequestMeta | undefined,
  userId?: string,
  type: AuthEventType = 'oauth.failed',
): Promise<AuthFailure> {
  await r.core.emit({ type, ...(userId === undefined ? {} : { userId }), reason }, meta);

  return fail(code, reason);
}

export function providerContext(r: Runtime): ProviderContext {
  return { http: r.settings.http, now: () => r.core.clock.now() };
}
