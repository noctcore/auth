/**
 * The `error` codes RFC 6749 (section 5.2) defines for a refused token
 * request. Only these are read from a provider's answer, so nothing else it
 * sends reaches an `OAuthError`.
 */
export const TOKEN_ERROR_CODES = [
  'invalid_request',
  'invalid_client',
  'invalid_grant',
  'unauthorized_client',
  'unsupported_grant_type',
  'invalid_scope',
] as const;

/** What a provider's `OAuthError` reason must look like to reach a log line or an audit row. */
export const REASON_PATTERN = /^[a-z0-9_]{1,64}$/u;

/** One `error` code of a refused token request (RFC 6749, section 5.2). */
export type TokenErrorCode = (typeof TOKEN_ERROR_CODES)[number];

/**
 * The one error a provider throws for a callback it refuses. Its `reason` is
 * a fixed string chosen by the code that throws it, never text a provider
 * sent, so it can go into the audit row; the callback still answers the
 * fixed public code `oauth_failed`. Anything else a provider throws is
 * recorded as `exchange_failed`.
 *
 * A token request the provider refused with a 400 or 401 also carries the
 * answer's `error` code in `tokenError` when it is one of `TOKEN_ERROR_CODES`
 * (null otherwise). A refresh refused with `invalid_grant` is thrown with the
 * reason `invalid_grant` (the refused request's error as its `cause`): the
 * plugin reads that as the grant being revoked.
 */
export class OAuthError extends Error {
  override readonly name = 'OAuthError';

  constructor(
    readonly reason: string,
    readonly tokenError: TokenErrorCode | null = null,
    options?: ErrorOptions,
  ) {
    super(reason, options);
  }
}

/** The answer's `error` when it is one of `TOKEN_ERROR_CODES`, else null. */
export function tokenErrorOf(body: unknown): TokenErrorCode | null {
  if (typeof body !== 'object' || body === null) return null;

  const error = (body as Record<string, unknown>)['error'];

  return TOKEN_ERROR_CODES.find((known) => known === error) ?? null;
}
