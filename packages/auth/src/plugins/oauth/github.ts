/**
 * GitHub (OAuth 2, no ID token), for OAuth apps and GitHub Apps on
 * github.com.
 *
 * - The authorization request carries the S256 PKCE challenge, which GitHub
 *   checks at the token endpoint (it supports S256 only).
 * - The subject is the numeric user id from `GET /user`, as a decimal
 *   string: the login can be renamed and reused by someone else, the id
 *   cannot.
 * - The address comes only from `GET /user/emails` (the `user:email`
 *   scope): the one entry marked `primary`, vouched only when that entry is
 *   also `verified`. The profile `email` of `/user` is never read: it is
 *   whatever public address the person typed, verified or not. A verified
 *   address that is not the primary one is not used either, so with no
 *   verified primary the address counts as unvouched and links nothing.
 * - GitHub sends no `iss` with its authorization response; one that is there
 *   must be the issuer, `https://github.com` (or the configured `baseUrl`).
 * - `baseUrl` and `apiUrl`, set together for the same instance (they are not
 *   checked against each other), point the provider at a
 *   GitHub Enterprise Server (`https://HOST` and `https://HOST/api/v3`) or a
 *   local stand-in. The issuer is then `baseUrl`, so an account at one
 *   GitHub never signs in at another: user ids are numbered per instance.
 */
import { allowLoopbackBases, checkBaseUrl } from './base-url';
import { OAuthError } from './errors';
import { oauth2Provider, record, type ApiIdentity, type OAuth2ProviderOptions } from './oauth2';
import type { OAuthProvider, ProviderContext } from './provider';
import { AuthConfigError } from '../../shared/errors';

export interface GitHubProviderOptions extends OAuth2ProviderOptions {
  /**
   * The web base for the authorization and token endpoints
   * (`<baseUrl>/login/oauth/authorize`, `<baseUrl>/login/oauth/access_token`),
   * and the issuer stored with each account and matched against a callback's
   * `iss`. Default `https://github.com`. Set it with `apiUrl`, never alone, and
   * for the same instance: the two are not checked against each other.
   * `https://HOST` for a GitHub Enterprise Server, or a local stand-in for
   * end-to-end tests. Checked when the provider is created, on the parsed URL:
   * https, or plain http only on a loopback host (`localhost`, `127.0.0.0/8`,
   * `[::1]`); no user name, password, query, fragment, space or control
   * character; a path is kept and trailing slashes are removed.
   */
  readonly baseUrl?: string;
  /**
   * The REST API base the identity is read from (`<apiUrl>/user`,
   * `<apiUrl>/user/emails`) with the access token. Default
   * `https://api.github.com`. Set it with `baseUrl`, never alone, for the
   * same instance (the two are not checked against each other):
   * `https://HOST/api/v3` for a GitHub Enterprise Server. Checked like
   * `baseUrl`.
   */
  readonly apiUrl?: string;
}

const GITHUB_WEB = 'https://github.com';
const GITHUB_API = 'https://api.github.com';

async function identify(
  api: string,
  accessToken: string,
  context: ProviderContext,
): Promise<ApiIdentity> {
  const headers = {
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${accessToken}`,
    'x-github-api-version': '2022-11-28',
    // GitHub refuses API requests without a User-Agent.
    'user-agent': 'noctcore-auth',
  };

  const user = await context.http.getJson(`${api}/user`, headers);
  const id = user['id'];

  if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0)
    throw new OAuthError('github_user_id');

  const emails = await context.http.getJsonList(`${api}/user/emails`, headers);
  const primaries = emails.map(record).filter((entry) => entry?.['primary'] === true);
  // Exactly one primary, or none is trusted.
  const primary = primaries.length === 1 ? primaries[0] : null;
  const email = typeof primary?.['email'] === 'string' ? primary['email'] : null;

  return {
    subject: String(id),
    email,
    emailVerified: email !== null && primary?.['verified'] === true,
  };
}

/** GitHub sign-in. Default scopes `['read:user', 'user:email']`; `user:email` (or `user`) is required. */
export function github(options: GitHubProviderOptions): OAuthProvider {
  const { baseUrl, apiUrl, ...credentials } = options;
  const id = options.id ?? 'github';

  // A half-set pair is refused. The two are not checked against each other (github.com serves its
  // API from another host), so the app must name one instance with both.
  if ((baseUrl === undefined) !== (apiUrl === undefined))
    throw new AuthConfigError(`github ${id}: baseUrl and apiUrl must be set together`);

  const web = baseUrl === undefined ? GITHUB_WEB : checkBaseUrl(`github ${id}: baseUrl`, baseUrl);
  const api = apiUrl === undefined ? GITHUB_API : checkBaseUrl(`github ${id}: apiUrl`, apiUrl);

  const provider = oauth2Provider(
    {
      name: 'github',
      issuer: web,
      authorizationEndpoint: `${web}/login/oauth/authorize`,
      tokenEndpoint: `${web}/login/oauth/access_token`,
      defaultScopes: ['read:user', 'user:email'],
      scopeProblem: (scopes) =>
        scopes.includes('user:email') || scopes.includes('user')
          ? null
          : "scopes must include 'user:email' (or 'user'): the address comes from the emails API",
      sendsIssuer: false,
      identify: (accessToken, context) => identify(api, accessToken, context),
      // GitHub answers a refresh token it no longer accepts with a 200 and this code.
      revokedErrors: ['bad_refresh_token'],
    },
    credentials,
  );

  return allowLoopbackBases(provider, [web, api]);
}
