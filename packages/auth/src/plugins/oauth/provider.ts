/**
 * The provider interface: what a provider does (build the authorization URL,
 * turn a code into an identity) and what the plugin checks of its answers,
 * so no provider can skip or loosen the linking rules, the state, PKCE or
 * the `redirect_uri`:
 *
 * - the authorization URL must be https (plain http only to the loopback
 *   base a built-in provider was configured with), carry the plugin's `state`, the
 *   provider's configured `redirect_uri`, `response_type=code` and, unless
 *   the provider declares `pkce: false`, the S256 challenge of the plugin's
 *   verifier; anything else refuses the request;
 * - the identity must have a subject of 1 to 255 characters; an email counts
 *   as verified only when `emailVerified` is exactly `true`.
 *
 * A provider without an ID token (GitHub) returns its numeric user id as the
 * subject and, as the email, only the primary address from its emails API,
 * with `emailVerified` reflecting that entry's `verified` flag (the linking
 * rules refuse an unverified one); a provider with its own verified flag
 * (Discord) maps that flag. A provider without a reliable flag returns false.
 */
import { isAllowedUrl, loopbackOriginsOf } from './base-url';
import type { OAuthHttp } from './http';
import { codeChallenge } from './token';

/** The tokens a code exchange returned. */
export interface ProviderTokens {
  readonly accessToken: string;
  readonly refreshToken: string | null;
  /** ms since the epoch, or null when the provider did not say. */
  readonly accessTokenExpiresAt: number | null;
}

/** Who signed in at the provider. */
export interface ProviderIdentity {
  /** The provider's stable id for the person: the OIDC `sub`, or a numeric user id as a string. Never an email. */
  readonly subject: string;
  /** An address the provider gives for the person, or null. */
  readonly email: string | null;
  /** True only when the provider vouches that the person controls `email`. */
  readonly emailVerified: boolean;
  readonly tokens: ProviderTokens;
}

/** What the plugin hands a provider: its bounded HTTP client and its clock. */
export interface ProviderContext {
  readonly http: OAuthHttp;
  /** ms since the epoch. */
  readonly now: () => number;
}

export interface AuthorizationUrlInput {
  /** The 256-bit state; the URL must carry it. */
  readonly state: string;
  /** The PKCE verifier; the URL carries its S256 challenge. */
  readonly codeVerifier: string;
  /** A 256-bit nonce for an ID token; a provider without one ignores it. */
  readonly nonce: string;
}

export interface ExchangeInput {
  readonly code: string;
  /** The PKCE verifier of this flow. */
  readonly codeVerifier: string;
  /** The nonce sent with the authorization request. */
  readonly nonce: string;
  /** The callback's `iss` parameter (RFC 9207), or null when it had none. */
  readonly issuer: string | null;
}

export interface OAuthProvider {
  /** Lowercase letters, digits and hyphens, at most 32: the name flows and routes use (`google`, `acme-oidc`). */
  readonly id: string;
  /**
   * The one `redirect_uri`, an absolute https URL (plain http only on a
   * loopback host, for local development), configured once and sent as it
   * is in the authorization request and the code exchange. Never built
   * from a request.
   */
  readonly redirectUri: string;
  /**
   * Who issues the subjects: an OIDC issuer URL, or a fixed name for a
   * provider without one (`https://github.com`). Stored with each account; a
   * sign-in after it changed is refused, since the same subject at another
   * issuer is another person. Leave it out only for a provider that has no
   * such name.
   */
  readonly issuer?: string;
  /** False only for a provider that does not support PKCE. Default true: S256 is required. */
  readonly pkce?: boolean;
  authorizationUrl(input: AuthorizationUrlInput, context: ProviderContext): Promise<URL>;
  /**
   * Exchanges the code and says who signed in, after every check of its own
   * (an ID token's signature and claims, an API's answer). Throw an
   * `OAuthError` with a fixed reason to refuse; never put provider text in it.
   */
  exchange(input: ExchangeInput, context: ProviderContext): Promise<ProviderIdentity>;
  /**
   * Trades the stored refresh token for new tokens (`refreshTokens` sends the
   * request). Return `refreshToken: null` (an empty string counts as null)
   * when the provider sent no new one: the plugin keeps the one it has.
   * Throw `OAuthError('invalid_grant')` when the provider says the refresh
   * token is invalid, expired or revoked: the plugin then drops the stored
   * tokens. Anything else thrown keeps them. Leave it out for a provider that
   * cannot refresh: `refreshProviderTokens` then answers
   * `oauth_reconnect_required` once the access token is stale.
   *
   * Send every request through `context.http`, at most two of them: the
   * plugin's claim on the account lasts twice that client's timeout plus
   * 10 seconds. A refresh that takes longer (its own client, its own retries)
   * can still be running when the claim lapses, and a second refresh of the
   * account then sends the same refresh token.
   */
  refresh?(input: RefreshInput, context: ProviderContext): Promise<ProviderTokens>;
}

export interface RefreshInput {
  /** The refresh token the plugin kept for the account. */
  readonly refreshToken: string;
}

const one = (url: URL, name: string): string | null => {
  const values = url.searchParams.getAll(name);

  return values.length === 1 ? (values[0] as string) : null;
};

/** Why a provider's authorization URL is refused, or null when it carries what the plugin asks. */
export function authorizationUrlProblem(
  url: unknown,
  provider: OAuthProvider,
  input: AuthorizationUrlInput,
): string | null {
  // Plain http only to a loopback base the provider was configured with (base-url.ts).
  if (!(url instanceof URL) || !isAllowedUrl(url, loopbackOriginsOf(provider))) return 'not_https';
  if (one(url, 'state') !== input.state) return 'state';
  if (one(url, 'redirect_uri') !== provider.redirectUri) return 'redirect_uri';
  if (one(url, 'response_type') !== 'code') return 'response_type';
  if (provider.pkce === false) return null;
  if (one(url, 'code_challenge_method') !== 'S256') return 'pkce';

  return one(url, 'code_challenge') === codeChallenge(input.codeVerifier) ? null : 'pkce';
}

const MAX_SUBJECT_LENGTH = 255;

/** The identity as the plugin trusts it: a checked subject, a string email or null, a strict verified flag. */
export function checkedIdentity(identity: unknown): ProviderIdentity | null {
  if (typeof identity !== 'object' || identity === null) return null;

  const { subject, email, emailVerified, tokens } = identity as Record<string, unknown>;

  if (typeof subject !== 'string' || subject.length === 0 || subject.length > MAX_SUBJECT_LENGTH)
    return null;

  const checkedTokens = checkedProviderTokens(tokens);

  if (!checkedTokens) return null;

  return {
    subject,
    email: typeof email === 'string' ? email : null,
    emailVerified: emailVerified === true,
    tokens: checkedTokens,
  };
}

/**
 * The tokens as the plugin trusts them: a non-empty access token, a string or
 * null refresh token (an empty one reads as null, so it never replaces one
 * that works), a finite expiry or null.
 */
export function checkedProviderTokens(tokens: unknown): ProviderTokens | null {
  if (typeof tokens !== 'object' || tokens === null) return null;

  const { accessToken, refreshToken, accessTokenExpiresAt } = tokens as Record<string, unknown>;

  if (typeof accessToken !== 'string' || accessToken.length === 0) return null;
  if (refreshToken !== null && typeof refreshToken !== 'string') return null;
  if (accessTokenExpiresAt !== null && !Number.isFinite(accessTokenExpiresAt)) return null;

  return {
    accessToken,
    refreshToken: refreshToken === '' ? null : refreshToken,
    accessTokenExpiresAt: accessTokenExpiresAt as number | null,
  };
}
