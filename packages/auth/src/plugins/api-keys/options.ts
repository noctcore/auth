import type { RevocationReason } from '../../core/hooks';
import type { ApiKeyStore } from '../../ports/api-keys';
import type { AuthUser } from '../../ports/stores';
import { assertCount, assertStringList, configMilliseconds } from '../../shared/config-checks';
import type { Duration } from '../../shared/duration';
import { AuthConfigError } from '../../shared/errors';

/** What `permits` decides on. */
export interface ApiKeyPermission {
  /** The key's owner, read from the user store on this request. */
  readonly user: AuthUser;
  /** One scope from the allowlist. */
  readonly scope: string;
}

export interface AttemptRule {
  readonly limit: number;
  readonly window: Duration;
}

/** The value `allowNonExpiring` must hold to let keys live forever. */
export const NON_EXPIRING_OPT_IN = 'keys-never-expire';

/**
 * The value `isActive` takes in an app that never disables an account: every
 * user the store finds may use keys. Spelled out, so an app that disables
 * users (through a hook refusal the plugin cannot see) does not get it by
 * leaving the option out.
 */
export const NO_DISABLED_ACCOUNTS = 'no-disabled-accounts';

export interface ApiKeysOptions {
  /** The keys. `@noctcore/auth-prisma` ships one (`PrismaApiKeyStore`). */
  readonly store: ApiKeyStore;
  /**
   * The public prefix of every key: a short lowercase name for your app's
   * keys (`acme` gives `acme_<key id>_<secret>`), 2 to 12 letters and digits,
   * starting with a letter. Pick one no other product uses, and register the
   * pattern with secret scanners (Build, "API keys").
   */
  readonly prefix: string;
  /**
   * The allowlist: every scope a key may hold, defined by your app (`repo:read`,
   * `deploy`). Creation refuses any other, and a scope you remove later stops
   * working on every key that holds it. Each scope is 1 to 64 characters of
   * lowercase letters, digits and `: . _ -`.
   */
  readonly scopes: readonly string[];
  /**
   * Your permission check, run with the key's owner as they stand now: may
   * this user act with this scope? Asked for each scope at creation (a key
   * can never hold more than its owner may do) and on every `requireScope`,
   * so an owner demoted after creation loses what the key could do with
   * them. Required, so a key never outranks its owner. Throwing refuses.
   */
  readonly permits: (permission: ApiKeyPermission) => boolean | Promise<boolean>;
  /**
   * Whether the owner may use keys at all, asked on every verification after
   * the secret matched. Return false for a user your app disabled: every key
   * of theirs stops at once. A deleted (or soft-deleted) user is refused
   * before this, since the user store no longer finds them. Required: an app
   * that disables accounts does it in its own hooks, which the plugin cannot
   * see, so pass the same check here, or `'no-disabled-accounts'` when your
   * app never disables one. Throwing refuses.
   */
  readonly isActive: ((user: AuthUser) => boolean | Promise<boolean>) | typeof NO_DISABLED_ACCOUNTS;
  /** The longest expiry a key may be given. Default 365 days. */
  readonly maxTtl?: Duration;
  /**
   * Set to `'keys-never-expire'` to allow `expiresIn: 'never'` at creation.
   * Off by default: a key without an expiry stays valid until someone
   * revokes it, so a leaked one never stops working on its own. The plugin
   * logs a warning at startup while it is on.
   */
  readonly allowNonExpiring?: typeof NON_EXPIRING_OPT_IN;
  /**
   * Revocation reasons (`onSessionsRevoked`) that also revoke every key of
   * the user. Default `['email-reverted', 'password-reset',
   * 'oauth-link-raced']`: a revert or a reset is the owner taking the account
   * back, and a provider link taken back after a race is an intruder's
   * signal, so keys made meanwhile die with their sessions. The cost: a
   * forgotten-password reset ends every key, CI ones included. To keep keys
   * through a reset, pass the list without `'password-reset'`. A raced link
   * is also what the owner's own linking racing their own sign-out
   * everywhere looks like, and it revokes every key then too. Add
   * `'revoke-all'` to make "sign out everywhere" revoke keys too. Any other
   * reason (a sign-out, a step-up, a session evicted) leaves keys alone. A reason
   * the core does not know is accepted (your app may add its own) and
   * logged as a warning at startup, so a typo does not go unnoticed.
   */
  readonly revokeWithSessions?: readonly RevocationReason[];
  /** How stale `lastUsedAt` may get before a request writes it again. Default 5 minutes. */
  readonly lastUsedInterval?: Duration;
  /** Failed verifications per client IP. Default 20 per 5 minutes. */
  readonly perIp?: AttemptRule;
  /** Failed verifications per key id, known or not. Default 10 per 15 minutes. */
  readonly perKey?: AttemptRule;
  /** Keys one user may create. Default 10 per hour. */
  readonly perUser?: AttemptRule;
  /** Keys one user may hold at once, expired ones included until revoked. Default 50. */
  readonly maxPerUser?: number;
  /**
   * How long a creation grant (`authorizeCreation`) can be redeemed. Default
   * 10 minutes, at most 15, the longest a device code lives.
   */
  readonly grantTtl?: Duration;
}

export interface ApiKeysSettings {
  readonly prefix: string;
  readonly scopes: ReadonlySet<string>;
  readonly permits: ApiKeysOptions['permits'];
  readonly isActive: (user: AuthUser) => boolean | Promise<boolean>;
  readonly maxTtlMs: number;
  readonly allowNonExpiring: boolean;
  readonly revokeWithSessions: ReadonlySet<string>;
  /** The `revokeWithSessions` reasons the core does not know, warned about at startup. */
  readonly unknownReasons: readonly string[];
  readonly lastUsedIntervalMs: number;
  readonly perIp: AttemptRule;
  readonly perKey: AttemptRule;
  readonly perUser: AttemptRule;
  readonly maxPerUser: number;
  readonly grantTtlMs: number;
}

/**
 * The revocation reasons the core and the built-in plugins send. A test
 * reads every `revokeAllSessions` call in the source against this list.
 */
export const KNOWN_REASONS: ReadonlySet<string> = new Set([
  'logout',
  'revoke-one',
  'revoke-others',
  'revoke-all',
  'password-reset',
  'password-change',
  'reauthenticate',
  'email-verified',
  'email-changed',
  'email-reverted',
  'evicted',
  'locked-permanently',
  'two-factor-required',
  'two-factor-enabled',
  'two-factor-reset',
  'two-factor-standing',
  'membership-changed',
  'oauth-link-raced',
  'account-disabled',
  'admin',
  'account-deleted',
]);

/**
 * The reasons that revoke keys when the app names none: the owner taking the
 * account back (a revert, a reset), and a provider link taken back after a
 * race.
 */
export const DEFAULT_REVOKE_WITH_SESSIONS: readonly RevocationReason[] = [
  'email-reverted',
  'password-reset',
  'oauth-link-raced',
];

/** The longest a creation grant may live: the cap on a device code. */
export const MAX_GRANT_TTL_MS = 15 * 60_000;

const PREFIX = /^[a-z][a-z0-9]{1,11}$/u;
const SCOPE = /^[a-z0-9:._-]{1,64}$/u;

export function resolveSettings(options: ApiKeysOptions): ApiKeysSettings {
  if (!options.store) throw new AuthConfigError('apiKeys: store is required');

  if (typeof options.prefix !== 'string' || !PREFIX.test(options.prefix))
    throw new AuthConfigError(
      'apiKeys: prefix must be 2 to 12 lowercase letters and digits, starting with a letter',
    );

  if (typeof options.permits !== 'function')
    throw new AuthConfigError('apiKeys: permits is required, so a key never outranks its owner');

  const isActive: unknown = options.isActive;

  if (typeof isActive !== 'function' && isActive !== NO_DISABLED_ACCOUNTS)
    throw new AuthConfigError(
      `apiKeys: isActive is required: your check for a disabled account, or '${NO_DISABLED_ACCOUNTS}'`,
    );

  const scopes = resolveScopes(options.scopes);
  const maxTtlMs = configMilliseconds('apiKeys: maxTtl', options.maxTtl, '365d');

  if (maxTtlMs <= 0) throw new AuthConfigError('apiKeys: maxTtl must be positive');

  const allowNonExpiring: unknown = options.allowNonExpiring;

  if (allowNonExpiring !== undefined && allowNonExpiring !== NON_EXPIRING_OPT_IN)
    throw new AuthConfigError(
      `apiKeys: allowNonExpiring must be '${NON_EXPIRING_OPT_IN}' or left out`,
    );

  assertStringList('apiKeys: revokeWithSessions', options.revokeWithSessions);

  const lastUsedIntervalMs = configMilliseconds(
    'apiKeys: lastUsedInterval',
    options.lastUsedInterval,
    '5m',
  );

  if (lastUsedIntervalMs <= 0)
    throw new AuthConfigError('apiKeys: lastUsedInterval must be positive');

  assertCount('apiKeys: maxPerUser', options.maxPerUser);

  const grantTtlMs = configMilliseconds('apiKeys: grantTtl', options.grantTtl, '10m');

  if (grantTtlMs <= 0 || grantTtlMs > MAX_GRANT_TTL_MS)
    throw new AuthConfigError('apiKeys: grantTtl must be positive and at most 15 minutes');

  const reasons: readonly string[] = options.revokeWithSessions ?? DEFAULT_REVOKE_WITH_SESSIONS;

  return {
    prefix: options.prefix,
    scopes,
    permits: options.permits,
    isActive:
      typeof isActive === 'function' ? (isActive as ApiKeysSettings['isActive']) : () => true,
    maxTtlMs,
    allowNonExpiring: allowNonExpiring === NON_EXPIRING_OPT_IN,
    revokeWithSessions: new Set(reasons),
    unknownReasons: reasons.filter((reason) => !KNOWN_REASONS.has(reason)),
    lastUsedIntervalMs,
    perIp: resolveRule('perIp', options.perIp ?? { limit: 20, window: '5m' }),
    perKey: resolveRule('perKey', options.perKey ?? { limit: 10, window: '15m' }),
    perUser: resolveRule('perUser', options.perUser ?? { limit: 10, window: '1h' }),
    maxPerUser: options.maxPerUser ?? 50,
    grantTtlMs,
  };
}

/** The allowlist: a non-empty list of well-formed, distinct scopes. */
function resolveScopes(scopes: unknown): ReadonlySet<string> {
  assertStringList('apiKeys: scopes', scopes);

  if (!Array.isArray(scopes) || scopes.length === 0)
    throw new AuthConfigError('apiKeys: scopes must list at least one scope');

  const set = new Set<string>();

  for (const scope of scopes as string[]) {
    if (!SCOPE.test(scope))
      throw new AuthConfigError(
        `apiKeys: scope ${JSON.stringify(scope)} must be 1 to 64 lowercase letters, digits and : . _ -`,
      );

    if (set.has(scope))
      throw new AuthConfigError(`apiKeys: scope ${JSON.stringify(scope)} is listed twice`);

    set.add(scope);
  }

  return set;
}

/** A limit that is a positive integer over a positive window; anything else would never count or never refuse. */
function resolveRule(name: string, rule: AttemptRule): AttemptRule {
  if (!Number.isInteger(rule.limit) || rule.limit < 1)
    throw new AuthConfigError(`apiKeys: ${name}.limit must be a positive integer`);

  if (configMilliseconds(`apiKeys: ${name}.window`, rule.window, 0) <= 0)
    throw new AuthConfigError(`apiKeys: ${name}.window must be positive`);

  return rule;
}
