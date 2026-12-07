/**
 * The authorization code exchange (RFC 6749 section 4.1.3, with the PKCE
 * verifier of RFC 7636) through the plugin's bounded HTTP client, the
 * response read with `arctic`'s `OAuth2Tokens`. `arctic` sends its own
 * requests with the global `fetch`, with no timeout and no size cap, so the
 * request itself is sent from here; a provider calls this instead of its
 * `arctic` client's `validateAuthorizationCode`.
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
          Number.isFinite(expiresIn) &&
          // Stryker disable next-line ConditionalExpression: Number.isFinite is false for a non-number, so this typeof check adds nothing
          typeof expiresIn === 'number' &&
          expiresIn > 0
            ? now + expiresIn * 1000
            : null,
      },
      idToken: typeof data['id_token'] === 'string' ? data['id_token'] : null,
    };
  } catch (error) {
    throw error instanceof OAuthError ? error : new OAuthError('token_response');
  }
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

  const headers: Record<string, string> = {};

  if (input.clientSecret === null) {
    form.set('client_id', input.clientId);
  } else {
    const credentials = `${formEncode(input.clientId)}:${formEncode(input.clientSecret)}`;

    headers['authorization'] = `Basic ${encodeBase64(new TextEncoder().encode(credentials))}`;
  }

  return readTokens(await http.postForm(input.tokenEndpoint, form, headers), input.now);
}
