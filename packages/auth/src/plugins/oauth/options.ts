/**
 * The OAuth plugin's options, with the default and the reason for each,
 * checked once when the plugin is created. Where published guidance
 * disagrees on a default, the stricter value wins.
 */
import type { HttpSettings } from './http';
import type { OAuthProvider } from './provider';
import { checkAllowedPath } from './return-to';
import type { ProviderAccountStore } from '../../ports/provider-accounts';
import type { TokenStore } from '../../ports/stores';
import type { SecretCipher } from '../../ports/two-factor';
import {
  assertBoolean,
  assertCount,
  assertList,
  assertRequired,
  assertStringList,
  configMilliseconds,
} from '../../shared/config-checks';
import type { Duration } from '../../shared/duration';
import { AuthConfigError } from '../../shared/errors';

/** A fixed window: at most `limit` hits per `window`. */
export interface AttemptRule {
  readonly limit: number;
  readonly window: Duration;
}

export interface OAuthOptions {
  /** Provider accounts, keyed on provider and subject. `@noctcore/auth-prisma` ships one. */
  readonly store: ProviderAccountStore;
  /**
   * Where each flow's state is kept, instead of `stores.tokens`. A state is
   * minted before anyone is known, so its row is filed under a `userId` no
   * account has: a token table with a foreign key to your users refuses it.
   * Give the plugin a store on a table of the same shape without that key
   * (`AuthOAuthState` in `@noctcore/auth-prisma`). Only the state goes there.
   * Default: `stores.tokens`.
   */
  readonly stateStore?: TokenStore;
  /** The providers: `oidc({ ... })`, or your own `OAuthProvider`. Ids must be unique. */
  readonly providers: readonly OAuthProvider[];
  /**
   * Where a sign-in may send the browser afterwards: app-relative paths
   * only. `allowed` lists exact paths, or prefixes ending in `/` (so an
   * entry `/` lets every path through). A `returnTo` that is not an allowed
   * path becomes `fallback`, which is never a prefix. Default: `fallback`
   * only, which defaults to `/`.
   */
  readonly returnTo?: { readonly allowed?: readonly string[]; readonly fallback?: string };
  /**
   * Link a provider sign-in to an existing account with the same address,
   * when the provider vouches for the address, the account's own address is
   * verified and the account has no second factor. Default true. False: every
   * existing account links only from inside its own session.
   */
  readonly autoLink?: boolean;
  /**
   * Keep the provider's access and refresh tokens, encrypted with this
   * cipher (bound to the user id). Default: tokens are not stored.
   */
  readonly tokens?: { readonly cipher: SecretCipher } | false;
  /** The HTTP client for discovery, keys, the token endpoint and provider APIs. */
  readonly http?: {
    /** Default the global `fetch`. */
    readonly fetch?: typeof fetch;
    /** Per request. Default 5 s, at most 60 s. */
    readonly timeout?: Duration;
    /** The largest response body read. Default 64 KiB. */
    readonly maxResponseBytes?: number;
  };
  /** Authorization requests and callbacks per client IP, each door on its own. Default 10 per minute. */
  readonly perIp?: AttemptRule;
  /** Callbacks per provider account, from every IP. Default 5 per minute. */
  readonly perAccount?: AttemptRule;
  /**
   * Provider calls `refreshProviderTokens` makes per linked account, from
   * every process on the counter store. Default 5 per minute.
   */
  readonly perRefresh?: AttemptRule;
}

export interface OAuthSettings {
  readonly providers: ReadonlyMap<string, OAuthProvider>;
  readonly allowed: readonly string[];
  readonly fallback: string;
  readonly autoLink: boolean;
  readonly cipher: SecretCipher | null;
  /** What each provider's HTTP client is made from, with that provider's loopback bases (runtime.ts). */
  readonly httpSettings: HttpSettings;
  readonly perIp: AttemptRule;
  readonly perAccount: AttemptRule;
  readonly perRefresh: AttemptRule;
}

const PROVIDER_ID = /^[a-z0-9][a-z0-9-]{0,31}$/u;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
const MAX_TIMEOUT_MS = 60_000;

/** Refuses a provider id that is not lowercase letters, digits and hyphens. */
export function checkProviderId(id: unknown): void {
  if (typeof id !== 'string' || !PROVIDER_ID.test(id))
    throw new AuthConfigError(
      'oauth: a provider id is 1 to 32 lowercase letters, digits or hyphens',
    );
}

/** Refuses a `redirect_uri` that is not absolute https (http on a loopback host), or has a fragment. */
export function checkRedirectUri(id: string, value: unknown): void {
  const url = typeof value === 'string' && URL.canParse(value) ? new URL(value) : null;

  const secure =
    url !== null &&
    (url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK.has(url.hostname)));

  if (!secure || url.hash !== '' || url.username !== '' || url.password !== '')
    throw new AuthConfigError(
      `oauth ${id}: redirectUri must be an absolute https URL (http only on localhost) without a fragment`,
    );
}

/** The rule, checked now rather than on the first request at its door. */
function rule(name: string, value: AttemptRule | undefined, fallback: AttemptRule): AttemptRule {
  const chosen = value ?? fallback;

  assertRequired(`oauth: ${name}.limit`, chosen.limit);
  assertCount(`oauth: ${name}.limit`, chosen.limit);
  assertRequired(`oauth: ${name}.window`, chosen.window);
  configMilliseconds(`oauth: ${name}.window`, chosen.window, fallback.window);

  return { limit: chosen.limit, window: chosen.window };
}

function resolveProviders(providers: readonly OAuthProvider[]): Map<string, OAuthProvider> {
  assertRequired('oauth: providers', providers);
  assertList('oauth: providers', providers);

  const map = new Map<string, OAuthProvider>();

  for (const provider of providers) {
    checkProviderId(provider.id);
    checkRedirectUri(provider.id, provider.redirectUri);

    const issuer: unknown = provider.issuer;

    if (issuer !== undefined && (typeof issuer !== 'string' || issuer.length === 0))
      throw new AuthConfigError(`oauth ${provider.id}: issuer must be a non-empty string`);

    if (map.has(provider.id))
      throw new AuthConfigError(`oauth: duplicate provider id ${provider.id}`);

    map.set(provider.id, provider);
  }

  if (map.size === 0) throw new AuthConfigError('oauth: providers must name at least one provider');

  return map;
}

function resolveCipher(tokens: OAuthOptions['tokens']): SecretCipher | null {
  if (tokens === undefined || tokens === null || tokens === false) return null;

  const cipher: unknown = tokens.cipher;

  if (
    typeof (cipher as Partial<SecretCipher> | null)?.encrypt !== 'function' ||
    typeof (cipher as Partial<SecretCipher>).decrypt !== 'function'
  )
    throw new AuthConfigError('oauth: tokens.cipher must be a SecretCipher');

  return tokens.cipher;
}

/** The `TokenStore` methods a state needs: written once, read and spent once. */
const STATE_STORE_METHODS = ['put', 'find', 'consume'] as const;

/** Refuses a `stateStore` that is not a token store, now rather than on the first sign-in. */
function checkStateStore(store: unknown): void {
  if (store === undefined) return;

  const methods = store as Partial<Record<string, unknown>> | null;

  if (STATE_STORE_METHODS.some((name) => typeof methods?.[name] !== 'function'))
    throw new AuthConfigError('oauth: stateStore must be a TokenStore, or left out');
}

export function resolveSettings(options: OAuthOptions): OAuthSettings {
  assertRequired('oauth: store', options.store);
  checkStateStore(options.stateStore);
  assertBoolean('oauth: autoLink', options.autoLink);
  assertStringList('oauth: returnTo.allowed', options.returnTo?.allowed);

  const fallback = options.returnTo?.fallback ?? '/';

  checkAllowedPath('oauth: returnTo.fallback', fallback);

  for (const entry of options.returnTo?.allowed ?? [])
    checkAllowedPath('oauth: returnTo.allowed', entry);

  // The fallback is a destination, never a prefix: `/` would let every path through.
  const allowed = [...(options.returnTo?.allowed ?? [])];

  const timeoutMs = configMilliseconds('oauth: http.timeout', options.http?.timeout, '5s');

  if (!(timeoutMs > 0) || timeoutMs > MAX_TIMEOUT_MS)
    throw new AuthConfigError('oauth: http.timeout must be above zero and at most 60 seconds');

  assertCount('oauth: http.maxResponseBytes', options.http?.maxResponseBytes);

  const httpSettings: HttpSettings = {
    fetch: options.http?.fetch ?? ((input, init) => globalThis.fetch(input, init)),
    timeoutMs,
    maxResponseBytes: options.http?.maxResponseBytes ?? 64 * 1024,
  };

  return {
    providers: resolveProviders(options.providers),
    allowed,
    fallback,
    autoLink: options.autoLink ?? true,
    cipher: resolveCipher(options.tokens),
    httpSettings,
    perIp: rule('perIp', options.perIp, { limit: 10, window: '1m' }),
    perAccount: rule('perAccount', options.perAccount, { limit: 5, window: '1m' }),
    perRefresh: rule('perRefresh', options.perRefresh, { limit: 5, window: '1m' }),
  };
}
