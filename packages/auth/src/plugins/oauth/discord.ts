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
 */
import { OAuthError } from './errors';
import { oauth2Provider, type ApiIdentity, type OAuth2ProviderOptions } from './oauth2';
import type { OAuthProvider, ProviderContext } from './provider';

export type DiscordProviderOptions = OAuth2ProviderOptions;

const SNOWFLAKE = /^[1-9][0-9]{0,19}$/u;

async function identify(accessToken: string, context: ProviderContext): Promise<ApiIdentity> {
  const user = await context.http.getJson('https://discord.com/api/v10/users/@me', {
    authorization: `Bearer ${accessToken}`,
  });

  const id = user['id'];

  if (typeof id !== 'string' || !SNOWFLAKE.test(id)) throw new OAuthError('discord_user_id');

  const email = typeof user['email'] === 'string' ? user['email'] : null;

  return { subject: id, email, emailVerified: email !== null && user['verified'] === true };
}

/** Discord sign-in. Default scopes `['identify', 'email']`; `identify` is required. */
export function discord(options: DiscordProviderOptions): OAuthProvider {
  return oauth2Provider(
    {
      name: 'discord',
      issuer: 'https://discord.com',
      authorizationEndpoint: 'https://discord.com/oauth2/authorize',
      tokenEndpoint: 'https://discord.com/api/oauth2/token',
      defaultScopes: ['identify', 'email'],
      scopeProblem: (scopes) =>
        scopes.includes('identify') ? null : "scopes must include 'identify': the user id needs it",
      sendsIssuer: true,
      identify,
    },
    options,
  );
}
