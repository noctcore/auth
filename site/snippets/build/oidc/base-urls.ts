import { discord, github, google } from '@noctcore/auth/oauth';

const origin = process.env.APP_ORIGIN ?? 'https://app.example';

/** The callback route of a provider id: the exact URL registered at the provider. */
const callback = (id: string) => `${origin}/auth/${id}/callback`;

// A GitHub Enterprise Server: the web base and its REST API, set together for the
// same instance (the two are not checked against each other).
// Accounts store https://github.example.com as their issuer, apart from github.com.
export const enterprise = github({
  clientId: process.env.GHE_CLIENT_ID ?? '',
  clientSecret: process.env.GHE_CLIENT_SECRET ?? '',
  redirectUri: callback('github'),
  baseUrl: 'https://github.example.com',
  apiUrl: 'https://github.example.com/api/v3',
});

// End-to-end tests: each provider pointed at a local stand-in. Plain http is
// accepted only on a loopback host (localhost, 127.0.0.0/8, [::1]).
const standIn = process.env.E2E_OAUTH_ORIGIN; // for example http://127.0.0.1:4010

export const testProviders =
  standIn === undefined
    ? []
    : [
        github({
          clientId: 'e2e',
          clientSecret: 'e2e',
          redirectUri: callback('github'),
          baseUrl: `${standIn}/github`,
          apiUrl: `${standIn}/github/api`,
        }),
        discord({
          clientId: 'e2e',
          clientSecret: 'e2e',
          redirectUri: callback('discord'),
          baseUrl: `${standIn}/discord`,
        }),
        google({
          clientId: 'e2e',
          clientSecret: 'e2e',
          redirectUri: callback('google'),
          issuer: `${standIn}/google`,
        }),
      ];
