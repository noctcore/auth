import type { OAuthOptions } from '@noctcore/auth/oauth';

// The OAuth plugin's defaults, written out. Pass them to oauth() beside store
// and providers, or leave them out for the same values.
export const oauthDefaults = {
  // Link a verified provider address to the verified account that has it,
  // unless that account has a second factor. False: link only from a session.
  autoLink: true,
  // Off: the provider's tokens are not kept. `{ cipher }` keeps them encrypted.
  tokens: false,
  // Authorization requests and callbacks, each per client IP.
  perIp: { limit: 10, window: '1m' },
  // Callbacks per provider account, from every IP.
  perAccount: { limit: 5, window: '1m' },
  // Provider calls refreshProviderTokens makes per linked account.
  perRefresh: { limit: 5, window: '1m' },
  // Every request to a provider: HTTPS only, no redirects.
  http: { timeout: '5s', maxResponseBytes: 64 * 1024 },
} satisfies Partial<OAuthOptions>;
