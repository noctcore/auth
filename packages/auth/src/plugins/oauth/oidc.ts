/**
 * The generic OpenID Connect provider: any issuer with a discovery document.
 *
 * - Discovery (`<issuer>/.well-known/openid-configuration`) and the key set
 *   are fetched through the plugin's HTTP client (HTTPS only, the app's
 *   timeout, a size cap, no redirects) and cached for `cacheTtl` (default 1
 *   hour, at most 24). The document's `issuer` must equal the configured
 *   one exactly, and every endpoint in it must be https (plain http only on
 *   the origin of a loopback issuer a named provider was pointed at, see
 *   base-url.ts). Every endpoint the plugin calls comes from the document
 *   at the configured issuer, never from a request. Concurrent sign-ins share one discovery fetch, and a
 *   failed one is remembered for 30 seconds, so an unreachable provider is
 *   not asked again by every request.
 * - The authorization request is built by `arctic`'s `OAuth2Client` with the
 *   S256 PKCE challenge, plus the `nonce`.
 * - The callback's `iss` parameter, when present, must be the issuer, and
 *   must be present when the discovery document says the provider sends it
 *   (mix-up defence, RFC 9207). The code is exchanged with the configured
 *   `redirect_uri`, and the ID token is verified (signature through the key
 *   set, `iss`, `aud`, `exp`, `nonce`; see jwt.ts). The key set is fetched
 *   again for an unknown `kid` at most once a minute.
 * - The identity is the ID token's `sub`; the email counts as verified only
 *   when `email_verified` is the boolean `true`.
 */
import { CodeChallengeMethod, OAuth2Client } from 'arctic';
import { allowLoopbackBases, isAllowedUrlString } from './base-url';
import { OAuthError } from './errors';
import {
  ID_TOKEN_ALGORITHMS,
  verifyIdTokenWithAliases,
  type IdTokenAlgorithm,
  type Jwk,
} from './jwt';
import { checkProviderId, checkRedirectUri } from './options';
import type { OAuthProvider, ProviderContext } from './provider';
import { exchangeCode } from './token';
import { assertStringList, configMilliseconds } from '../../shared/config-checks';
import type { Duration } from '../../shared/duration';
import { AuthConfigError } from '../../shared/errors';

export interface OidcProviderOptions {
  /** The provider id: lowercase letters, digits and hyphens (`acme-oidc`). */
  readonly id: string;
  /** The issuer identifier, an https URL, exactly as the discovery document states it. */
  readonly issuer: string;
  readonly clientId: string;
  /** Sent as HTTP Basic credentials. Leave out for a public client (PKCE alone). */
  readonly clientSecret?: string | null;
  /** The one `redirect_uri` registered with the provider: an absolute https URL. */
  readonly redirectUri: string;
  /** Default `['openid', 'email']`. Must include `openid`. */
  readonly scopes?: readonly string[];
  /** The ID token signature algorithms accepted. Default `['RS256']`, the one every OIDC provider supports. */
  readonly algorithms?: readonly IdTokenAlgorithm[];
  /** How long the discovery document and key set are cached. Default 1 h, at most 24 h. */
  readonly cacheTtl?: Duration;
}

interface Discovery {
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  /** The provider says it sends `iss` with every authorization response (RFC 9207). */
  readonly sendsIssuer: boolean;
}

interface Cached<T> {
  readonly value: T;
  readonly expiresAt: number;
}

const MAX_CACHE_TTL_MS = 24 * 3_600_000;
/** How long a failed discovery is remembered before it is tried again. */
const DISCOVERY_RETRY_MS = 30_000;
/** The key set is fetched again for an unknown `kid` at most this often. */
const KEY_REFRESH_INTERVAL_MS = 60_000;

/** An endpoint of the document: https, or plain http on the origin of a loopback issuer a named provider was given. */
function endpoint(
  document: Record<string, unknown>,
  name: string,
  loopbackOrigins: ReadonlySet<string>,
): string {
  const value = document[name];

  if (!isAllowedUrlString(value, loopbackOrigins)) throw new OAuthError(`discovery_${name}`);

  return value;
}

function checkOptions(options: OidcProviderOptions, loopbackOrigins: ReadonlySet<string>): void {
  checkProviderId(options.id);
  checkRedirectUri(options.id, options.redirectUri);

  const issuer: unknown = options.issuer;

  if (
    !isAllowedUrlString(issuer, loopbackOrigins) ||
    new URL(issuer).search !== '' ||
    new URL(issuer).hash !== ''
  )
    throw new AuthConfigError(
      `oidc ${options.id}: issuer must be an https URL without a query or fragment`,
    );

  if (typeof options.clientId !== 'string' || options.clientId.length === 0)
    throw new AuthConfigError(`oidc ${options.id}: clientId is required`);

  assertStringList(`oidc ${options.id}: scopes`, options.scopes);

  if (options.scopes && !options.scopes.includes('openid'))
    throw new AuthConfigError(`oidc ${options.id}: scopes must include 'openid'`);

  assertStringList(`oidc ${options.id}: algorithms`, options.algorithms);

  for (const alg of options.algorithms ?? [])
    if (!ID_TOKEN_ALGORITHMS.includes(alg))
      throw new AuthConfigError(`oidc ${options.id}: unsupported ID token algorithm ${alg}`);

  if (options.algorithms?.length === 0)
    throw new AuthConfigError(`oidc ${options.id}: algorithms must name at least one algorithm`);
}

/**
 * What a named provider built on this one adds, never an app option.
 */
export interface OidcInternals {
  /**
   * Other documented spellings of its issuer that an ID token's `iss` may
   * carry (Google's `accounts.google.com`). The stored issuer stays the
   * configured one.
   */
  readonly issuerAliases?: readonly string[];
  /**
   * The origin of an issuer the named provider already checked with
   * `checkBaseUrl`: when it is plain http (a loopback host), the issuer and
   * the discovery endpoints may be plain http on that origin, and nowhere
   * else.
   */
  readonly loopbackOrigins?: readonly string[];
}

/** A generic OpenID Connect provider, configured by its issuer. */
export function oidc(options: OidcProviderOptions): OAuthProvider {
  return oidcProvider(options, {});
}

/** The OIDC provider with what a named provider adds (see `OidcInternals`). */
export function oidcProvider(
  options: OidcProviderOptions,
  internals: OidcInternals,
): OAuthProvider {
  const loopbackOrigins: ReadonlySet<string> = new Set(internals.loopbackOrigins ?? []);

  checkOptions(options, loopbackOrigins);

  const cacheTtlMs = configMilliseconds(`oidc ${options.id}: cacheTtl`, options.cacheTtl, '1h');

  if (!(cacheTtlMs > 0) || cacheTtlMs > MAX_CACHE_TTL_MS)
    throw new AuthConfigError(
      `oidc ${options.id}: cacheTtl must be above zero and at most 24 hours`,
    );

  const { issuer, clientId, redirectUri } = options;
  const clientSecret = options.clientSecret ?? null;
  const scopes = [...(options.scopes ?? ['openid', 'email'])];
  const algorithms = [...(options.algorithms ?? ['RS256'])];
  const issuerAliases = [...(internals.issuerAliases ?? [])];

  const client = new OAuth2Client(clientId, clientSecret, redirectUri);

  let discovery: Cached<Discovery> | null = null;
  let discovering: Promise<Discovery> | null = null;
  let failed: { readonly error: Error; readonly until: number } | null = null;
  let keys: Cached<readonly Jwk[]> | null = null;
  let keysFetchedAt = Number.NEGATIVE_INFINITY;

  /** The cached document, the fetch already under way, or a fresh one; a recent failure again. */
  function discover(context: ProviderContext): Promise<Discovery> {
    const now = context.now();

    if (discovery && discovery.expiresAt > now) return Promise.resolve(discovery.value);
    if (failed && failed.until > now) return Promise.reject(failed.error);

    discovering ??= fetchDiscovery(context).then(
      (value) => {
        discovering = null;
        failed = null;

        return value;
      },
      (error: unknown) => {
        discovering = null;

        failed = {
          error: error instanceof Error ? error : new OAuthError('discovery_failed'),
          until: context.now() + DISCOVERY_RETRY_MS,
        };

        throw error;
      },
    );

    return discovering;
  }

  async function fetchDiscovery(context: ProviderContext): Promise<Discovery> {
    const url = `${issuer.replace(/\/+$/u, '')}/.well-known/openid-configuration`;
    const document = await context.http.getJson(url);

    if (document['issuer'] !== issuer) throw new OAuthError('discovery_issuer');

    const methods = document['code_challenge_methods_supported'];

    // A provider that lists its PKCE methods must list S256: the plugin sends nothing weaker.
    if (methods !== undefined && !(Array.isArray(methods) && methods.includes('S256')))
      throw new OAuthError('discovery_pkce');

    const value = {
      authorizationEndpoint: endpoint(document, 'authorization_endpoint', loopbackOrigins),
      tokenEndpoint: endpoint(document, 'token_endpoint', loopbackOrigins),
      jwksUri: endpoint(document, 'jwks_uri', loopbackOrigins),
      sendsIssuer: document['authorization_response_iss_parameter_supported'] === true,
    };

    discovery = { value, expiresAt: context.now() + cacheTtlMs };

    return value;
  }

  async function keySet(
    context: ProviderContext,
    jwksUri: string,
    refresh: boolean,
  ): Promise<readonly Jwk[]> {
    const now = context.now();
    const mayRefetch = refresh && now - keysFetchedAt >= KEY_REFRESH_INTERVAL_MS;

    if (keys !== null && keys.expiresAt > now && !mayRefetch) return keys.value;

    const document = await context.http.getJson(jwksUri);
    const found = document['keys'];

    if (!Array.isArray(found)) throw new OAuthError('jwks_malformed');

    const value = found.filter((key): key is Jwk => typeof key === 'object' && key !== null);

    keys = { value, expiresAt: now + cacheTtlMs };
    keysFetchedAt = now;

    return value;
  }

  const provider: OAuthProvider = {
    id: options.id,
    issuer,
    redirectUri,
    async authorizationUrl(input, context) {
      const { authorizationEndpoint } = await discover(context);

      const url = client.createAuthorizationURLWithPKCE(
        authorizationEndpoint,
        input.state,
        CodeChallengeMethod.S256,
        input.codeVerifier,
        scopes,
      );

      url.searchParams.set('nonce', input.nonce);

      return url;
    },
    async exchange(input, context) {
      if (input.issuer !== null && input.issuer !== issuer) throw new OAuthError('response_issuer');

      const { tokenEndpoint, jwksUri, sendsIssuer } = await discover(context);

      // A provider that promises `iss` and a response without it: not this provider's.
      if (sendsIssuer && input.issuer === null) throw new OAuthError('response_issuer');

      const exchanged = await exchangeCode(context.http, {
        tokenEndpoint,
        clientId,
        clientSecret,
        redirectUri,
        code: input.code,
        codeVerifier: input.codeVerifier,
        now: context.now(),
      });

      if (exchanged.idToken === null) throw new OAuthError('id_token_missing');

      const claims = await verifyIdTokenWithAliases(
        {
          token: exchanged.idToken,
          keys: (refresh) => keySet(context, jwksUri, refresh),
          issuer,
          clientId,
          nonce: input.nonce,
          algorithms,
          now: context.now(),
        },
        issuerAliases,
      );

      return {
        subject: claims.sub,
        email: typeof claims['email'] === 'string' ? claims['email'] : null,
        emailVerified: claims['email_verified'] === true,
        tokens: exchanged.tokens,
      };
    },
  };

  return allowLoopbackBases(provider, [...loopbackOrigins]);
}
