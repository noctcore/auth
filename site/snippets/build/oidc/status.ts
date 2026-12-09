import { toPublicError, type AuthFailure } from '@noctcore/auth';

/** The status each refusal of the link and unlink flows is sent with; anything else is a 400. */
const STATUS: Record<string, number> = {
  session_expired: 401,
  fresh_auth_required: 403,
  second_factor_required: 403,
  two_factor_enrollment_required: 403,
  forbidden: 403,
  email_unverified: 403,
  rate_limited: 429,
  oauth_link_required: 409,
  oauth_account_in_use: 409,
  last_sign_in_method: 409,
};

/** The public error and the status to send it with, for the framework guides to share. */
export function oauthRefusal(result: AuthFailure): { status: number; body: { error: unknown } } {
  const error = toPublicError(result);

  return { status: STATUS[error.code] ?? 400, body: { error } };
}
