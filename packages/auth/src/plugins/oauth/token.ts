/**
 * The authorization code exchange (RFC 6749 section 4.1.3, with the PKCE
 * verifier of RFC 7636) and the refresh (RFC 6749 section 6) through the
 * plugin's bounded HTTP client, the response read with `arctic`'s
 * `OAuth2Tokens`. `arctic` sends its own requests with the global `fetch`,
 * with no timeout and no size cap, so the request itself is sent from here; a
 * provider calls these instead of its `arctic` client's
 * `validateAuthorizationCode` and `refreshAccessToken`.
 */
import { OAuth2Tokens } from 'arctic';
import { encodeBase64, encodeBase64urlNoPadding } from '@oslojs/encoding';
import { sha256 } from '@oslojs/crypto/sha2';
import { OAuthError } from './errors';
import type { OAuthHttp } from './http';
import type { ProviderTokens } from './provider';

export interface ExchangeCodeInput {
  readonly tokenEndpoint: string;
  readonly clientId: string;
  /** Sent as HTTP Basic credentials; null for a public client, which sends `client_id` in the body. */
  readonly clientSecret: string | null;
  /** The provider's configured `redirect_uri`, exactly as the authorization request sent it. */
  readonly redirectUri: string;
  readonly code: string;
  /** Null only for a provider without PKCE. */
  readonly codeVerifier: string | null;
  /** ms since the epoch, for the access token's expiry. */
  readonly now: number;
}

export interface ExchangedTokens {
  readonly tokens: ProviderTokens;
  /** The OIDC ID token, unverified: `verifyIdToken` checks it. Null when the response has none. */
  readonly idToken: string | null;
}

/** The S256 code challenge of a PKCE verifier. */
export function codeChallenge(codeVerifier: string): string {
  return encodeBase64urlNoPadding(sha256(new TextEncoder().encode(codeVerifier)));
}

/** `application/x-www-form-urlencoded` of one value, as RFC 6749 section 2.3.1 asks of Basic credentials. */
const formEncode = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);

/** Reads a token response; throws `OAuthError` for one without a bearer access token. */
function readTokens(data: Record<string, unknown>, now: number): ExchangedTokens {
  const tokens = new OAuth2Tokens(data);

  try {
    if (tokens.tokenType().toLowerCase() !== 'bearer') throw new OAuthError('token_type');

    const expiresIn = data['expires_in'];

    return {
      tokens: {
        accessToken: tokens.accessToken(),
        refreshToken: tokens.hasRefreshToken() ? tokens.refreshToken() : null,
        accessTokenExpiresAt:
          typeof expiresIn === 'number' && Number.isFinite(expiresIn) && expiresIn > 0
            ? now + expiresIn * 1000
            : null,
      },
      idToken: typeof data['id_token'] === 'string' ? data['id_token'] : null,
    };
  } catch (error) {
    throw error instanceof OAuthError ? error : new OAuthError('token_response');
  }
}

/** Sends a token request, the client authenticated by HTTP Basic, or by `client_id` for a public client. */
function tokenRequest(
  http: OAuthHttp,
  client: {
    readonly tokenEndpoint: string;
    readonly clientId: string;
    readonly clientSecret: string | null;
  },
  form: URLSearchParams,
): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = {};

  if (client.clientSecret === null) {
    form.set('client_id', client.clientId);
  } else {
    const credentials = `${formEncode(client.clientId)}:${formEncode(client.clientSecret)}`;

    headers['authorization'] = `Basic ${encodeBase64(new TextEncoder().encode(credentials))}`;
  }

  return http.postForm(client.tokenEndpoint, form, headers);
}

/** Exchanges an authorization code for tokens. Throws `OAuthError`. */
export async function exchangeCode(
  http: OAuthHttp,
  input: ExchangeCodeInput,
): Promise<ExchangedTokens> {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
  });

  if (input.codeVerifier !== null) form.set('code_verifier', input.codeVerifier);

  return readTokens(await tokenRequest(http, input, form), input.now);
}

export interface RefreshTokensInput {
  readonly tokenEndpoint: string;
  readonly clientId: string;
  /** Sent as HTTP Basic credentials; null for a public client, which sends `client_id` in the body. */
  readonly clientSecret: string | null;
  readonly refreshToken: string;
  /** ms since the epoch, for the access token's expiry. */
  readonly now: number;
  /**
   * `error` codes besides `invalid_grant` that the provider sends in a 200
   * answer for a refresh token it no longer accepts (GitHub's
   * `bad_refresh_token`).
   */
  readonly revokedErrors?: readonly string[];
}

/** The reason `refreshTokens` throws when the provider no longer accepts the refresh token. */
export const GRANT_REVOKED = 'invalid_grant';

/**
 * Trades a refresh token for new tokens (RFC 6749 section 6). Throws
 * `OAuthError`: with the reason `invalid_grant` when the provider says the
 * refresh token is invalid, expired or revoked (`invalid_grant` on a 400 or
 * 401 or in a 200, or one of `revokedErrors` in a 200), otherwise with the
 * reason of the failure. `refreshToken` in the answer is null when the provider sent no
 * new one: it did not rotate it, and the one sent stays in use. An ID token
 * in the answer is ignored.
 */
export async function refreshTokens(
  http: OAuthHttp,
  input: RefreshTokensInput,
): Promise<ProviderTokens> {
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: input.refreshToken,
  });

  const isRevoked = (reported: unknown) =>
    reported === GRANT_REVOKED || (input.revokedErrors ?? []).some((name) => name === reported);

  let data: Record<string, unknown>;

  try {
    data = await tokenRequest(http, input, form);
  } catch (error) {
    if (error instanceof OAuthError && isRevoked(error.tokenError))
      throw new OAuthError(GRANT_REVOKED, error.tokenError, { cause: error });

    throw error;
  }

  if (isRevoked(data['error'])) throw new OAuthError(GRANT_REVOKED);

  return readTokens(data, input.now).tokens;
}
