import { discord, entraId, github, google, oauth } from '@noctcore/auth/oauth';
import { providerAccounts } from './auth';

const origin = process.env.APP_ORIGIN ?? 'https://app.example';

/** The callback route of a provider id: the exact URL registered at the provider. */
const callback = (id: string) => `${origin}/auth/${id}/callback`;

export const oauthPlugin = oauth({
  store: providerAccounts,
  providers: [
    // OpenID Connect at https://accounts.google.com: the ID token is verified.
    google({
      clientId: process.env.GOOGLE_CLIENT_ID ?? '',
      clientSecret: process.env.GOOGLE_CLIENT_SECRET ?? '',
      redirectUri: callback('google'),
    }),
    // OpenID Connect, one issuer per organisation: only the listed tenants may sign in.
    entraId({
      clientId: process.env.ENTRA_CLIENT_ID ?? '',
      clientSecret: process.env.ENTRA_CLIENT_SECRET ?? '',
      redirectUri: callback('microsoft'),
      tenant: 'organizations',
      allowedTenants: ['11111111-2222-4333-8444-555555555555'],
    }),
    // OAuth 2: the user id from /user, the address from /user/emails (scope user:email).
    github({
      clientId: process.env.GITHUB_CLIENT_ID ?? '',
      clientSecret: process.env.GITHUB_CLIENT_SECRET ?? '',
      redirectUri: callback('github'),
    }),
    // OAuth 2: the user id and the address from /users/@me (scopes identify and email).
    discord({
      clientId: process.env.DISCORD_CLIENT_ID ?? '',
      clientSecret: process.env.DISCORD_CLIENT_SECRET ?? '',
      redirectUri: callback('discord'),
    }),
  ],
  returnTo: { allowed: ['/app/', '/settings'], fallback: '/app/' },
});
