/**
 * Discord (OAuth 2, no ID token).
 *
 * - The authorization request carries the S256 PKCE challenge.
 * - Discord puts `iss=https://discord.com` on every authorization response
 *   (RFC 9207): a callback without it, or with another, is refused.
 * - The subject is the user id (a snowflake) from `GET /users/@me` (the
 *   `identify` scope), never the username, which can change.
 * - The address is the `email` of that answer (the `email` scope), vouched
 *   only when `verified` is the boolean `true`.
 * - `baseUrl` points the provider at a local stand-in: every endpoint and
 *   the issuer follow it, so the stand-in must send `iss` equal to it.
 */
import { allowLoopbackBases, checkBaseUrl } from './base-url';
import { OAuthError } from './errors';
import { oauth2Provider, type ApiIdentity, type OAuth2ProviderOptions } from './oauth2';
import type { OAuthProvider, ProviderContext } from './provider';

export interface DiscordProviderOptions extends OAuth2ProviderOptions {
  /**
   * The base every endpoint is built from (`<baseUrl>/oauth2/authorize`,
   * `<baseUrl>/api/oauth2/token`, `<baseUrl>/api/v10/users/@me`), and the
   * issuer stored with each account and required as the callback's `iss`.
   * Default `https://discord.com`. For a local stand-in in end-to-end tests.
   * Checked when the provider is created, on the parsed URL: https, or plain
   * http only on a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`); no
   * user name, password, query, fragment, space or control character; a
   * path is kept and trailing slashes are removed.
   */
  readonly baseUrl?: string;
}

const DISCORD = 'https://discord.com';
const SNOWFLAKE = /^[1-9][0-9]{0,19}$/u;

async function identify(
  base: string,
  accessToken: string,
  context: ProviderContext,
): Promise<ApiIdentity> {
  const user = await context.http.getJson(`${base}/api/v10/users/@me`, {
    authorization: `Bearer ${accessToken}`,
  });

  const id = user['id'];

  if (typeof id !== 'string' || !SNOWFLAKE.test(id)) throw new OAuthError('discord_user_id');

  const email = typeof user['email'] === 'string' ? user['email'] : null;

  return { subject: id, email, emailVerified: email !== null && user['verified'] === true };
}

/** Discord sign-in. Default scopes `['identify', 'email']`; `identify` is required. */
export function discord(options: DiscordProviderOptions): OAuthProvider {
  const { baseUrl, ...credentials } = options;

  const base =
    baseUrl === undefined
      ? DISCORD
      : checkBaseUrl(`discord ${options.id ?? 'discord'}: baseUrl`, baseUrl);

  const provider = oauth2Provider(
    {
      name: 'discord',
      issuer: base,
      authorizationEndpoint: `${base}/oauth2/authorize`,
      tokenEndpoint: `${base}/api/oauth2/token`,
      defaultScopes: ['identify', 'email'],
      scopeProblem: (scopes) =>
        scopes.includes('identify') ? null : "scopes must include 'identify': the user id needs it",
      sendsIssuer: true,
      identify: (accessToken, context) => identify(base, accessToken, context),
    },
    credentials,
  );

  return allowLoopbackBases(provider, [base]);
}
