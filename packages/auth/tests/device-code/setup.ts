// Shared setup for the device-code tests: an app with the plugin on
// in-memory stores, its credential an API key (with the API keys plugin) or
// a session, the two-factor plugin when asked, and helpers that play the CLI
// (start, poll after waiting the interval) and the browser (lookup, approve,
// deny).
import type { RequestMeta, StoredSession } from '../../src';
import { apiKeys, type ApiKeysOptions } from '../../src/plugins/api-keys';
import {
  deviceCode,
  type DeviceCodeOptions,
  type StartDeviceLoginInput,
} from '../../src/plugins/device-code';
import { MemoryApiKeyStore, MemoryTokenStore } from '../../src/testing';
import { recordingLogger } from '../api-keys/setup';
import { meta, setup } from '../flows/setup';
import { twoFactorApp } from '../two-factor/setup';

export { meta, PASSWORD } from '../flows/setup';

export const CLIENT = 'acme-cli';
export const VERIFY = 'https://app.example/device';
export const CLI_IP = '198.51.100.20';
export const BROWSER_IP = '203.0.113.7';

type Session = StoredSession<Record<string, never>>;
type Role = 'admin' | 'member' | 'viewer';
type Overrides = NonNullable<Parameters<typeof setup>[0]>;

const RIGHTS: Record<Role, readonly string[]> = {
  admin: ['repo:read', 'repo:write', 'admin'],
  member: ['repo:read', 'repo:write'],
  viewer: ['repo:read'],
};

export interface DeviceAppOptions {
  /** The credential the CLI receives. Default `api-key`. */
  readonly credential?: 'api-key' | 'session';
  readonly plugin?: Partial<DeviceCodeOptions>;
  readonly keys?: Partial<ApiKeysOptions>;
  readonly overrides?: Overrides;
  /** Install the two-factor plugin too, with these options. */
  readonly twoFactor?: Parameters<typeof twoFactorApp>[0];
}

/** The CLI's request meta: another address and user agent than the browser's. */
export function cliMeta(ip = CLI_IP): RequestMeta {
  return { ip, userAgent: 'acme-cli/1.0' };
}

export function deviceApp(options: DeviceAppOptions = {}) {
  const kind = options.credential ?? 'api-key';
  const keyStore = new MemoryApiKeyStore();
  const store = new MemoryTokenStore();
  const roles = new Map<string, Role>();
  const { logger, lines } = recordingLogger();

  const keys = apiKeys({
    store: keyStore,
    prefix: 'acme',
    scopes: ['repo:read', 'repo:write', 'admin'],
    permits: ({ user, scope }) => RIGHTS[roles.get(user.id) ?? 'member'].includes(scope),
    isActive: 'no-disabled-accounts',
    ...options.keys,
  });

  const device = deviceCode({
    store,
    verificationUri: VERIFY,
    clients: { [CLIENT]: { name: 'Acme CLI' }, 'other-cli': { name: 'Other CLI' } },
    ...(kind === 'api-key'
      ? {
          scopes: ['repo:read', 'repo:write', 'admin'],
          credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
        }
      : { credential: { kind: 'session' } }),
    locate: (ip) => (ip === CLI_IP ? 'Lisbon, Portugal' : null),
    ...options.plugin,
  } as DeviceCodeOptions);

  const plugins = kind === 'api-key' ? [keys, device] : [device];
  const overrides: Overrides = { logger, ...options.overrides };
  const extra = overrides.plugins ?? [];

  const env = options.twoFactor
    ? twoFactorApp(options.twoFactor, { ...overrides, plugins: [...plugins, ...extra] })
    : { ...setup({ ...overrides, plugins: [...plugins, ...extra] }), enrolled: undefined };

  const auth = env.auth as typeof env.auth & {
    deviceCode: ReturnType<NonNullable<typeof device.flows>>;
    apiKeys: ReturnType<NonNullable<typeof keys.flows>>;
  };

  let count = 0;

  /** A signed-in user (a fresh session) with a role. */
  async function user(role: Role = 'member', email?: string) {
    count++;

    const address = email ?? `user${count}@example.com`;
    const { token, session } = await env.signedInUser(address, BROWSER_IP);

    roles.set(session.userId, role);

    return { token, session: session as Session, userId: session.userId, email: address };
  }

  /** The CLI starts a login. */
  async function start(input: Partial<StartDeviceLoginInput> = {}) {
    const started = await auth.deviceCode.start({
      clientId: CLIENT,
      deviceName: 'build-box',
      scopes: kind === 'api-key' ? ['repo:read'] : [],
      meta: cliMeta(),
      ...input,
    });

    if (!started.ok) throw new Error(`start failed: ${started.reason}`);

    return started.value;
  }

  /** The browser approves, with the confirmation. */
  function approve(
    owner: { session: Session },
    userCode: string,
    extra: { secondFactor?: string; ip?: string } = {},
  ) {
    return auth.deviceCode.approve({
      session: owner.session,
      userCode,
      startedOnMyDevice: true,
      ...(extra.secondFactor === undefined ? {} : { secondFactor: extra.secondFactor }),
      meta: meta(extra.ip ?? BROWSER_IP),
    });
  }

  /** The CLI polls now. */
  function pollNow(deviceCode: string, clientId = CLIENT) {
    return auth.deviceCode.poll({ clientId, deviceCode, meta: cliMeta() });
  }

  /** The CLI waits the interval (5 seconds unless changed), then polls. */
  function poll(deviceCode: string, waitMs = 5_000, clientId = CLIENT) {
    env.clock.advance(waitMs);

    return pollNow(deviceCode, clientId);
  }

  return {
    ...env,
    auth,
    kind,
    keys,
    keyStore,
    store,
    roles,
    logger,
    lines,
    user,
    start,
    approve,
    poll,
    pollNow,
  };
}

export type DeviceApp = ReturnType<typeof deviceApp>;
