import type { ApiKeysOptions } from '@noctcore/auth/api-keys';

// The limits, written out. Pass them to apiKeys() beside store, prefix,
// scopes, permits and isActive (which is required), or leave them out for
// the same values.
export const apiKeyLimits = {
  // The longest expiry a key may be given. A key without one needs
  // allowNonExpiring: 'keys-never-expire'.
  maxTtl: '365d',
  // Failed verifications per client IP, and per key id (known or not).
  perIp: { limit: 20, window: '5m' },
  perKey: { limit: 10, window: '15m' },
  // Keys one user may create, and hold at once.
  perUser: { limit: 10, window: '1h' },
  maxPerUser: 50,
  // How stale lastUsedAt may get before a request writes it again.
  lastUsedInterval: '5m',
  // How long a device-code approval (authorizeCreation) can be redeemed.
  grantTtl: '10m',
  // Reasons that revoke keys with the sessions; add 'revoke-all' for
  // "sign out everywhere", or leave out 'password-reset' to keep keys
  // through a forgotten-password reset.
  revokeWithSessions: ['email-reverted', 'password-reset', 'oauth-link-raced'],
} satisfies Partial<ApiKeysOptions>;
