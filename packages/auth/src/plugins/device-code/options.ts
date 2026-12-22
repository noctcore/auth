import type { TokenStore } from '../../ports/stores';
import { assertFunction, assertStringList, configMilliseconds } from '../../shared/config-checks';
import type { Duration } from '../../shared/duration';
import { AuthConfigError } from '../../shared/errors';
import { LONE_SURROGATE } from '../../shared/text';

export interface AttemptRule {
  readonly limit: number;
  readonly window: Duration;
}

/** A client allowed to start a device login: your CLI, a TV app. */
export interface DeviceClient {
  /** Shown on the approval screen ("Acme CLI"): 1 to 64 characters. */
  readonly name: string;
}

/**
 * The credential the CLI receives when it polls after the approval: a
 * session, or an API key minted from a grant (`@noctcore/auth/api-keys`).
 */
export type DeviceCredential =
  | {
      /**
       * A session of the approving user, issued to the CLI when it polls (via
       * `device-code`). A session carries all of its owner's rights, so the
       * plugin refuses scopes with it.
       */
      readonly kind: 'session';
    }
  | {
      /**
       * An API key, created when the CLI polls from a grant the approval
       * obtained (`authorizeCreation`), with the scopes asked for at start.
       */
      readonly kind: 'api-key';
      /** The `apiKeys(...)` plugin, registered in the same `createAuth`. */
      readonly apiKeys: object;
      /** How long the key lives, at most the plugin's `maxTtl`. */
      readonly expiresIn: Duration;
    };

export interface DeviceCodeOptions {
  /**
   * The token store the flows keep their state in: the one you give
   * `createAuth` works, since the rows use purposes of their own
   * (`device-code`, `device-user-code`, `device-decision`). It does not work
   * when that table has a foreign key to your users: the rows are filed under
   * ids no account has, so give the plugin a table without the key.
   */
  readonly store: TokenStore;
  /**
   * The page where a signed-in user types the code (https, or http on
   * localhost, `.localhost` and `.test` names for development). The start answer hands it to the CLI to show.
   */
  readonly verificationUri: string;
  /**
   * The clients that may start a login, by client id: 1 to 64 lowercase
   * letters, digits and `. _ -`. A device code works only for the client that
   * started it.
   */
  readonly clients: Readonly<Record<string, DeviceClient>>;
  /** What the CLI receives once approved. */
  readonly credential: DeviceCredential;
  /**
   * Every scope a CLI may ask for at start, each also on the API keys
   * allowlist. Closed by default: left out, a start may ask for none.
   */
  readonly scopes?: readonly string[];
  /** How long a code can be approved and polled. Default 10 minutes, at most 15. */
  readonly ttl?: Duration;
  /** The poll interval the CLI is told to keep and the server enforces. Default 5 seconds, 1 to 60. */
  readonly interval?: Duration;
  /**
   * A rough location for the address a login started from ("Berlin,
   * Germany"), shown on the approval screen. Called once at start; null or a
   * throw shows none.
   */
  readonly locate?: (ip: string) => string | null | Promise<string | null>;
  /** Logins started per client IP. Default 10 per 15 minutes. */
  readonly startsPerIp?: AttemptRule;
  /** User code lookups and decisions per signed-in user, right or wrong. Default 10 per 15 minutes. */
  readonly approvalsPerUser?: AttemptRule;
  /** User code lookups and decisions per client IP, right or wrong. Default 20 per 15 minutes. */
  readonly approvalsPerIp?: AttemptRule;
  /**
   * User code lookups and decisions across the whole site, right or wrong,
   * counted atomically before the code is compared. Once the window is full,
   * every lookup and decision is refused until it resets, and the first
   * refusal writes one `rate_limit.exceeded` row (reason
   * `device-approve-site`). The bound on guessing with many accounts and
   * addresses, at the price that a guesser can pause approvals for the
   * window; leave room for your real approvals (each takes a lookup and a
   * decision). It is counted after `approvalsPerUser` and `approvalsPerIp`,
   * so during a pause a real user's refused tries still spend those slots.
   * Default 3000 per 15 minutes.
   */
  readonly approvalsSiteWide?: AttemptRule;
}

export interface DeviceCodeSettings {
  readonly store: TokenStore;
  readonly verificationUri: string;
  readonly clients: ReadonlyMap<string, string>;
  readonly credential: DeviceCredential;
  readonly scopes: ReadonlySet<string>;
  readonly ttlMs: number;
  readonly intervalMs: number;
  readonly locate: ((ip: string) => string | null | Promise<string | null>) | null;
  readonly startsPerIp: AttemptRule;
  readonly approvalsPerUser: AttemptRule;
  readonly approvalsPerIp: AttemptRule;
  readonly approvalsSiteWide: AttemptRule;
}

/** The longest a device code may live (the issue's cap, and a creation grant's). */
export const MAX_TTL_MS = 15 * 60_000;

/** What RFC 8628 adds to the interval on every `slow_down`. */
export const SLOW_DOWN_STEP_MS = 5_000;

/** `slow_down` answers a client gets before the next too-fast poll ends its code. */
export const MAX_SLOW_DOWNS = 3;

const CLIENT_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SCOPE = /^[a-z0-9:._-]{1,64}$/u;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/u;

export function resolveSettings(options: DeviceCodeOptions): DeviceCodeSettings {
  if (!options.store) throw new AuthConfigError('deviceCode: store is required');

  const credential = resolveCredential(options.credential);
  const scopes = resolveScopes(options.scopes);

  if (credential.kind === 'session' && scopes.size > 0)
    throw new AuthConfigError(
      'deviceCode: scopes need the api-key credential; a session carries all of its owner rights',
    );

  const ttlMs = configMilliseconds('deviceCode: ttl', options.ttl, '10m');

  if (ttlMs <= 0 || ttlMs > MAX_TTL_MS)
    throw new AuthConfigError('deviceCode: ttl must be positive and at most 15 minutes');

  const intervalMs = configMilliseconds('deviceCode: interval', options.interval, '5s');

  if (intervalMs < 1000 || intervalMs > 60_000 || intervalMs % 1000 !== 0)
    throw new AuthConfigError('deviceCode: interval must be whole seconds from 1 to 60');

  if (options.locate !== undefined) assertFunction('deviceCode: locate', options.locate);

  return {
    store: options.store,
    verificationUri: resolveUri(options.verificationUri),
    clients: resolveClients(options.clients),
    credential,
    scopes,
    ttlMs,
    intervalMs,
    locate: options.locate ?? null,
    startsPerIp: resolveRule('startsPerIp', options.startsPerIp ?? { limit: 10, window: '15m' }),
    approvalsPerUser: resolveRule(
      'approvalsPerUser',
      options.approvalsPerUser ?? { limit: 10, window: '15m' },
    ),
    approvalsPerIp: resolveRule(
      'approvalsPerIp',
      options.approvalsPerIp ?? { limit: 20, window: '15m' },
    ),
    approvalsSiteWide: resolveRule(
      'approvalsSiteWide',
      options.approvalsSiteWide ?? { limit: 3000, window: '15m' },
    ),
  };
}

function resolveCredential(credential: unknown): DeviceCredential {
  const kind = (credential as { kind?: unknown } | null | undefined)?.kind;

  if (kind === 'session') return { kind };

  if (kind === 'api-key') {
    const { apiKeys, expiresIn } = credential as { apiKeys?: unknown; expiresIn?: unknown };

    if (
      typeof apiKeys !== 'object' ||
      apiKeys === null ||
      (apiKeys as { id?: unknown }).id !== 'apiKeys'
    )
      throw new AuthConfigError('deviceCode: credential.apiKeys must be the apiKeys(...) plugin');

    if (configMilliseconds('deviceCode: credential.expiresIn', expiresIn, 0) <= 0)
      throw new AuthConfigError('deviceCode: credential.expiresIn must be a positive duration');

    return { kind, apiKeys, expiresIn: expiresIn as Duration };
  }

  throw new AuthConfigError(
    "deviceCode: credential must be { kind: 'session' } or { kind: 'api-key', apiKeys, expiresIn }",
  );
}

function resolveUri(value: unknown): string {
  let url: URL;

  try {
    url = new URL(String(value));
  } catch {
    throw new AuthConfigError('deviceCode: verificationUri must be an absolute URL');
  }

  // Names that never resolve on the internet (RFC 6761): development and tests.
  const local =
    url.hostname === 'localhost' ||
    url.hostname === '127.0.0.1' ||
    /\.(?:localhost|test)$/u.test(url.hostname);

  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local))
    throw new AuthConfigError(
      'deviceCode: verificationUri must be https (http only on localhost, .localhost and .test)',
    );

  if (url.username || url.password || url.hash)
    throw new AuthConfigError('deviceCode: verificationUri must carry no credentials or fragment');

  return url.href;
}

function resolveClients(clients: unknown): ReadonlyMap<string, string> {
  if (typeof clients !== 'object' || clients === null || Array.isArray(clients))
    throw new AuthConfigError('deviceCode: clients must map client ids to { name }');

  const map = new Map<string, string>();

  for (const [id, client] of Object.entries(clients as Record<string, unknown>)) {
    if (!CLIENT_ID.test(id))
      throw new AuthConfigError(
        `deviceCode: client id ${JSON.stringify(id)} must be 1 to 64 lowercase letters, digits and . _ -`,
      );

    const name = (client as { name?: unknown } | null)?.name;

    if (
      typeof name !== 'string' ||
      name.trim() === '' ||
      name.length > 64 ||
      CONTROL.test(name) ||
      LONE_SURROGATE.test(name)
    )
      throw new AuthConfigError(`deviceCode: client ${id} needs a name of 1 to 64 characters`);

    map.set(id, name);
  }

  if (map.size === 0)
    throw new AuthConfigError('deviceCode: clients must list at least one client');

  return map;
}

function resolveScopes(scopes: unknown): ReadonlySet<string> {
  if (scopes === undefined) return new Set();

  assertStringList('deviceCode: scopes', scopes);

  const set = new Set<string>();

  for (const scope of scopes as string[]) {
    if (!SCOPE.test(scope))
      throw new AuthConfigError(
        `deviceCode: scope ${JSON.stringify(scope)} must be 1 to 64 lowercase letters, digits and : . _ -`,
      );

    if (set.has(scope))
      throw new AuthConfigError(`deviceCode: scope ${JSON.stringify(scope)} is listed twice`);

    set.add(scope);
  }

  return set;
}

function resolveRule(name: string, rule: AttemptRule): AttemptRule {
  if (!Number.isInteger(rule.limit) || rule.limit < 1)
    throw new AuthConfigError(`deviceCode: ${name}.limit must be a positive integer`);

  if (configMilliseconds(`deviceCode: ${name}.window`, rule.window, 0) <= 0)
    throw new AuthConfigError(`deviceCode: ${name}.window must be positive`);

  return rule;
}
