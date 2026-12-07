// Shared setup for the API key tests: an app with the plugin on in-memory
// stores (and the two-factor plugin when asked), a role per user that
// `permits` reads, a recording logger, and helpers to create and present keys.
import { vi, type Mock } from 'vitest';
import type { AuthUser, Logger, StoredSession } from '../../src';
import {
  apiKeys,
  type ApiKeyPermission,
  type ApiKeysOptions,
  type CreateApiKeyInput,
} from '../../src/plugins/api-keys';
import { MemoryApiKeyStore } from '../../src/testing';
import { meta, setup } from '../flows/setup';
import { twoFactorApp } from '../two-factor/setup';

export { meta, PASSWORD } from '../flows/setup';

export const PREFIX = 'acme';
export const SCOPES = ['repo:read', 'repo:write', 'admin'] as const;

type Session = StoredSession<Record<string, never>>;
type Role = 'admin' | 'member' | 'viewer';

/** What each role may do; `permits` answers from it. */
const RIGHTS: Record<Role, readonly string[]> = {
  admin: ['repo:read', 'repo:write', 'admin'],
  member: ['repo:read', 'repo:write'],
  viewer: ['repo:read'],
};

/** A logger that keeps every line, to grep for secrets. */
export function recordingLogger() {
  const lines: { level: string; message: string; details: unknown }[] = [];

  const log =
    (level: string) =>
    (message: string, details?: Record<string, unknown>): void => {
      lines.push({ level, message, details });
    };

  const logger: Logger = { warn: log('warn'), error: log('error') };

  return { logger, lines };
}

export function bearer(token: string): { authorization: string } {
  return { authorization: `Bearer ${token}` };
}

type Overrides = NonNullable<Parameters<typeof setup>[0]>;

interface AppOptions {
  readonly plugin?: Partial<ApiKeysOptions>;
  readonly overrides?: Overrides;
}

/**
 * An app with the API keys plugin. Every signed-in user starts as `member`;
 * `roles` changes that, and `permits` reads it on every call.
 */
export function apiKeyApp(options: AppOptions = {}) {
  return build(options, (overrides) => setup(overrides));
}

/** `apiKeyApp` with the two-factor plugin installed too. */
export function apiKeyTwoFactorApp(
  options: AppOptions & { readonly twoFactor?: Parameters<typeof twoFactorApp>[0] } = {},
) {
  return build(options, (overrides) => twoFactorApp(options.twoFactor ?? {}, overrides));
}

function build<E extends ReturnType<typeof setup>>(
  options: AppOptions,
  makeEnv: (overrides: Overrides) => E,
) {
  const store = new MemoryApiKeyStore();
  const roles = new Map<string, Role>();
  const { logger, lines } = recordingLogger();

  const permits: Mock<(permission: ApiKeyPermission) => boolean> = vi.fn(({ user, scope }) =>
    RIGHTS[roles.get(user.id) ?? 'member'].includes(scope),
  );

  const plugged = apiKeys({
    store,
    prefix: PREFIX,
    scopes: SCOPES,
    permits,
    isActive: 'no-disabled-accounts',
    ...options.plugin,
  });

  const overrides = { logger, ...options.overrides };
  const env = makeEnv({ ...overrides, plugins: [plugged, ...(overrides.plugins ?? [])] });

  const auth = env.auth as E['auth'] & {
    apiKeys: ReturnType<NonNullable<typeof plugged.flows>>;
  };

  let count = 0;

  /** A signed-in user (a fresh session) with a role. */
  async function user(role: Role = 'member', email?: string) {
    count++;

    const address = email ?? `user${count}@example.com`;
    const { token, session } = await env.signedInUser(address);

    roles.set(session.userId, role);

    return { token, session: session as Session, userId: session.userId, email: address };
  }

  /** Creates a key for `owner` and returns the whole token and the result. */
  async function key(
    owner: { session: Session },
    input: Partial<Omit<CreateApiKeyInput<Record<string, never>>, 'session'>> = {},
  ) {
    const created = await auth.apiKeys.create({
      session: owner.session,
      name: 'CI deploy',
      scopes: ['repo:read'],
      expiresIn: '30d',
      meta: meta(),
      ...input,
    });

    if (!created.ok) throw new Error(`create failed: ${created.reason}`);

    return created.value;
  }

  /** Verifies `token` from the Authorization header. */
  function verify(token: string, ip?: string) {
    return auth.apiKeys.verify({ headers: bearer(token), meta: meta(ip) });
  }

  return { ...env, auth, store, roles, permits, logger, lines, user, key, verify };
}

export type ApiKeyApp = ReturnType<typeof apiKeyApp>;

/** A user handed to `permits` in direct tests. */
export const someUser = (id = 'user-1'): AuthUser => ({
  id,
  email: 'ada@example.com',
  emailVerified: true,
});
