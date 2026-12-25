/**
 * What the named OAuth 2 providers without an ID token (GitHub, Discord)
 * share: their endpoints (the public ones, or built from a checked base
 * URL), the authorization URL with the S256 PKCE challenge, the `iss` check
 * of the callback and the code exchange through the plugin's bounded HTTP
 * client. Each provider adds only how it reads
 * the identity from its API with the access token; the plugin's own checks
 * (state, PKCE, `redirect_uri`, `checkedIdentity`, the linking rules) run on
 * top, unchanged.
 */
import { CodeChallengeMethod, OAuth2Client } from 'arctic';
import { OAuthError } from './errors';
import { checkProviderId, checkRedirectUri } from './options';
import type { OAuthProvider, ProviderContext } from './provider';
import { exchangeCode, refreshTokens } from './token';
import { assertStringList } from '../../shared/config-checks';
import { AuthConfigError } from '../../shared/errors';

/** The options every named OAuth 2 provider takes. */
export interface OAuth2ProviderOptions {
  /** The provider id in your routes. Default the provider's name (`github`, `discord`). */
  readonly id?: string;
  readonly clientId: string;
  /** Sent as HTTP Basic credentials to the token endpoint. */
  readonly clientSecret: string;
  /** The one `redirect_uri` registered with the provider: an absolute https URL (http only on localhost). */
  readonly redirectUri: string;
  /** The scopes asked for. Each provider has its default and the scopes it needs. */
  readonly scopes?: readonly string[];
}

/** Who signed in, as the provider's API says. */
export interface ApiIdentity {
  readonly subject: string;
  readonly email: string | null;
  readonly emailVerified: boolean;
}

export interface OAuth2ProviderSpec {
  /** The provider's name: the default id and the prefix of configuration errors. */
  readonly name: string;
  /** The name of the issuer (the provider's web base), stored with each account and matched against a callback's `iss`. */
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly defaultScopes: readonly string[];
  /** The configuration error for scopes the identity cannot be read with, or null. */
  readonly scopeProblem: (scopes: readonly string[]) => string | null;
  /** The provider documents an `iss` on every authorization response (RFC 9207): one without it is refused. */
  readonly sendsIssuer: boolean;
  /** Reads the identity with the access token, through the plugin's HTTP client. Throws `OAuthError`. */
  readonly identify: (accessToken: string, context: ProviderContext) => Promise<ApiIdentity>;
  /** `error` codes besides `invalid_grant` the provider answers a refresh token it no longer accepts with, in a 200. */
  readonly revokedErrors?: readonly string[];
}

const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value !== '';

/** A named OAuth 2 provider from its fixed spec and the app's options. */
export function oauth2Provider(
  spec: OAuth2ProviderSpec,
  options: OAuth2ProviderOptions,
): OAuthProvider {
  const id = options.id ?? spec.name;

  checkProviderId(id);
  checkRedirectUri(id, options.redirectUri);

  if (!nonEmpty(options.clientId))
    throw new AuthConfigError(`${spec.name} ${id}: clientId is required`);
  if (!nonEmpty(options.clientSecret))
    throw new AuthConfigError(`${spec.name} ${id}: clientSecret is required`);

  assertStringList(`${spec.name} ${id}: scopes`, options.scopes);

  const scopes = [...(options.scopes ?? spec.defaultScopes)];
  const problem = spec.scopeProblem(scopes);

  if (problem) throw new AuthConfigError(`${spec.name} ${id}: ${problem}`);

  const { clientId, clientSecret, redirectUri } = options;
  const client = new OAuth2Client(clientId, clientSecret, redirectUri);

  return {
    id,
    issuer: spec.issuer,
    redirectUri,
    authorizationUrl(input) {
      return Promise.resolve(
        client.createAuthorizationURLWithPKCE(
          spec.authorizationEndpoint,
          input.state,
          CodeChallengeMethod.S256,
          input.codeVerifier,
          scopes,
        ),
      );
    },
    async exchange(input, context) {
      // Mix-up defence (RFC 9207): an `iss` names this provider or the response is another's.
      if (input.issuer !== null && input.issuer !== spec.issuer)
        throw new OAuthError('response_issuer');
      if (spec.sendsIssuer && input.issuer === null) throw new OAuthError('response_issuer');

      const { tokens } = await exchangeCode(context.http, {
        tokenEndpoint: spec.tokenEndpoint,
        clientId,
        clientSecret,
        redirectUri,
        code: input.code,
        codeVerifier: input.codeVerifier,
        now: context.now(),
      });

      return { ...(await spec.identify(tokens.accessToken, context)), tokens };
    },
    refresh(input, context) {
      return refreshTokens(context.http, {
        tokenEndpoint: spec.tokenEndpoint,
        clientId,
        clientSecret,
        refreshToken: input.refreshToken,
        now: context.now(),
        revokedErrors: spec.revokedErrors ?? [],
      });
    },
  };
}

/** The value as a plain object, or null. */
export function record(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}
