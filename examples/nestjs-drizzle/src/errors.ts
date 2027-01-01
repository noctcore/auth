// Flows return AuthResult values; only toPublicError goes over the wire,
// because the internal reason can tell a wrong password from an unknown account.
import { HttpException } from '@nestjs/common';
import { toPublicError, type AuthFailure } from '@noctcore/auth';

const STATUS: Record<string, number> = {
  invalid_credentials: 401,
  session_expired: 401,
  rate_limited: 429,
  account_locked: 423,
  fresh_auth_required: 403,
  forbidden: 403,
  email_unverified: 403,
  action_required: 403,
  captcha_unavailable: 503,
  // The OAuth plugin's codes for a link or unlink.
  oauth_link_required: 409,
  oauth_account_in_use: 409,
  last_sign_in_method: 409,
};

/** Every other code (a wrong or used code or link, a weak password) is a 400. */
export function refusal(result: AuthFailure): HttpException {
  const error = toPublicError(result);

  return new HttpException({ error }, STATUS[error.code] ?? 400);
}
