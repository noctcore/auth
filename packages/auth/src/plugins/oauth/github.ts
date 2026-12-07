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
 *   must be `https://github.com`.
 *
 * GitHub Enterprise Server and GHE.com (other hosts) are not supported.
 */
import { OAuthError } from './errors';
import { oauth2Provider, record, type ApiIdentity, type OAuth2ProviderOptions } from './oauth2';
import type { OAuthProvider, ProviderContext } from './provider';

export type GitHubProviderOptions = OAuth2ProviderOptions;

const API = 'https://api.github.com';

async function identify(accessToken: string, context: ProviderContext): Promise<ApiIdentity> {
  const headers = {
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${accessToken}`,
    'x-github-api-version': '2022-11-28',
    // GitHub refuses API requests without a User-Agent.
    'user-agent': 'noctcore-auth',
  };

  const user = await context.http.getJson(`${API}/user`, headers);
  const id = user['id'];

  if (
    !Number.isSafeInteger(id) ||
    // Stryker disable next-line ConditionalExpression: Number.isSafeInteger is false for a non-number, so this typeof check adds nothing
    typeof id !== 'number' ||
    id <= 0
  )
    throw new OAuthError('github_user_id');

  const emails = await context.http.getJsonList(`${API}/user/emails`, headers);
  const primaries = emails.map(record).filter((entry) => entry?.['primary'] === true);
  // Exactly one primary, or none is trusted.
  const primary = primaries.length === 1 ? primaries[0] : null;
  const email = typeof primary?.['email'] === 'string' ? primary['email'] : null;

  return {
    subject: String(id),
    email,
    // Stryker disable next-line OptionalChaining: an address exists only when a primary entry does, so primary is never null here
    emailVerified: email !== null && primary?.['verified'] === true,
  };
}

/** GitHub sign-in. Default scopes `['read:user', 'user:email']`; `user:email` (or `user`) is required. */
export function github(options: GitHubProviderOptions): OAuthProvider {
  return oauth2Provider(
    {
      name: 'github',
      issuer: 'https://github.com',
      authorizationEndpoint: 'https://github.com/login/oauth/authorize',
      tokenEndpoint: 'https://github.com/login/oauth/access_token',
      defaultScopes: ['read:user', 'user:email'],
      scopeProblem: (scopes) =>
        scopes.includes('user:email') || scopes.includes('user')
          ? null
          : "scopes must include 'user:email' (or 'user'): the address comes from the emails API",
      sendsIssuer: false,
      identify,
    },
    options,
  );
}
