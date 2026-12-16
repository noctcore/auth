/**
 * What the device-code flows share: the runtime, throttling, the audit row
 * of a refusal, and the view of a login the approval screen shows. Nothing
 * here ever sees a credential.
 */
import type { AttemptRule, DeviceCodeSettings } from './options';
import type { Duration } from '../../shared/duration';
import type { DeviceLogins, PendingLogin } from '../../ports/device-logins';
import type { PluginContext } from '../../core/plugin-context';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { fail, type AuthErrorCode, type AuthFailure } from '../../shared/errors';
import { sameIp } from '../../shared/ip-canonical';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';
import type { GrantFlows } from '../api-keys/grants';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly settings: DeviceCodeSettings;
  readonly logins: DeviceLogins;
  /** The api-key credential: the API keys plugin's grant flows and the key's life. Null for sessions. */
  readonly keys: KeyCredential | null;
}

export interface KeyCredential {
  readonly grants: GrantFlows;
  readonly expiresIn: Duration;
}

/** A login as the approval screen shows it. Nothing in it is a secret. */
export interface DeviceLoginView {
  /** The client that started the login, from your `clients`. */
  readonly client: { readonly id: string; readonly name: string };
  /** The name the device gave itself at start: claimed by the device, not proved. */
  readonly deviceName: string;
  /** The scopes asked for at start; the approval grants exactly these. */
  readonly scopes: readonly string[];
  /** Where the login was started: the address, its user agent and the rough location `locate` gave. */
  readonly startedFrom: {
    readonly ip: string;
    readonly userAgent: string;
    readonly location: string | null;
  };
  /**
   * Whether the login was started from the address this request comes from,
   * in any spelling of it (`::ffff:203.0.113.9` is `203.0.113.9`).
   * False is common (a CLI on a remote server), and also what a login an
   * attacker started and sent you looks like: say so on the screen.
   */
  readonly sameAddress: boolean;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export function loginView(r: Runtime, login: PendingLogin, meta: RequestMeta): DeviceLoginView {
  return {
    client: { id: login.clientId, name: r.settings.clients.get(login.clientId) ?? login.clientId },
    deviceName: login.deviceName,
    scopes: [...login.scopes],
    startedFrom: { ip: login.ip, userAgent: login.userAgent, location: login.location },
    sameAddress: sameIp(login.ip, meta.ip),
    createdAt: new Date(login.createdAt),
    expiresAt: new Date(login.expiresAt),
  };
}

/** One hit on a window; a `rate_limited` failure (and one audit row per window) when over it. */
export async function limit(
  r: Runtime,
  door: string,
  subject: string,
  rule: AttemptRule,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const hit = await r.core.throttle.hit(`device-${door}:${subject}`, rule);

  if (hit.allowed) return null;

  if (hit.firstRefusal)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `device-${door}` }, meta);

  return fail('rate_limited', `rate_limited:device-${door}`, {
    retryAfterSeconds: hit.retryAfterSeconds,
  });
}

/**
 * The session as the store holds it now, when it is live and still the same
 * user's; null otherwise. A hand-built session object never approves.
 */
export async function liveSession<A>(
  r: Runtime,
  session: StoredSession<A> | null | undefined,
): Promise<StoredSession<A> | null> {
  if (!session || unnamedSession(session)) return null;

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
): Promise<AuthFailure> {
  await r.core.emit(
    {
      type: 'device_code.refused',
      ...(userId === null ? {} : { userId }),
      reason,
    },
    meta,
  );

  return fail(code, reason);
}
