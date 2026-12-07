/**
 * The one error a provider throws for a callback it refuses. Its `reason` is
 * a fixed string chosen by the code that throws it, never text a provider
 * sent, so it can go into the audit row; the callback still answers the
 * fixed public code `oauth_failed`. Anything else a provider throws is
 * recorded as `exchange_failed`.
 */
export class OAuthError extends Error {
  override readonly name = 'OAuthError';

  constructor(readonly reason: string) {
    super(reason);
  }
}
