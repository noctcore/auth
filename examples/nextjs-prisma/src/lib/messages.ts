// What the user reads for each refusal. Actions answer only the public code
// (never the internal reason), so the sentence is chosen here. The map is
// typed on the core's AuthErrorCode: a code added by a newer release fails
// the typecheck until it gets a sentence. Types only from the core, so a
// Client Component can import this file.
import type { AuthErrorCode } from '@noctcore/auth';

export const AUTH_ERROR_MESSAGES: Readonly<Record<AuthErrorCode, string>> = {
  // The same sentence for an unknown address and a wrong password, on purpose.
  invalid_credentials: 'That email and password do not match an account.',
  invalid_token: 'This link or code is not valid any more. Ask for a new one.',
  invalid_email: 'Enter a valid email address.',
  email_not_ascii: 'Use an email address with plain letters only (no accents).',
  email_domain_not_allowed: 'Addresses at this domain cannot be used here.',
  weak_password: 'Choose a longer password: at least 12 characters.',
  password_too_long: 'That password is too long.',
  breached_password: 'This password appears in known data breaches. Choose another one.',
  password_not_set: 'This account has no password yet.',
  password_unchanged: 'Choose a new password, different from your current one.',
  email_in_use: 'An account already uses this address.',
  email_unverified: 'Confirm your email address first, then try again.',
  account_locked: 'Too many failed sign-ins. The account is locked for now.',
  account_disabled: 'This account is closed. Contact support if you think this is a mistake.',
  captcha_failed: 'The captcha check failed. Try again.',
  captcha_unavailable: 'The captcha service is not answering. Try again in a moment.',
  rate_limited: 'Too many attempts. Wait a little and try again.',
  session_expired: 'Your session has ended. Sign in again.',
  fresh_auth_required: 'Confirm your password to continue.',
  second_factor_required: 'Enter a code from your authenticator app to continue.',
  invalid_second_factor: 'That code is not valid. Check your authenticator app and try again.',
  two_factor_enrollment_required: 'Set up two-step sign-in before you continue.',
  action_required: 'Finish the steps your account needs before you continue.',
  forbidden: 'This request was refused. Reload the page and try again.',
  self_target: 'You cannot do that to your own account.',
  last_admin: 'The last admin cannot be removed.',
  oauth_failed: 'Signing in with GitHub did not work. Try again.',
  oauth_link_required:
    'An account already uses this address. Sign in with your password, then link GitHub from your account page.',
  oauth_account_in_use: 'That GitHub account is already linked to another user.',
  oauth_reconnect_required: 'Your connection to GitHub has expired. Sign in with GitHub again.',
  last_sign_in_method: 'Keep at least one way to sign in before removing this one.',
};

/** Codes from outside the core: the adapter's `internal`, and this app's own. */
const OTHER_MESSAGES: Readonly<Record<string, string>> = {
  internal: 'Something went wrong on our side. Try again in a moment.',
  github_off: 'GitHub sign-in is not set up on this server.',
};

const FALLBACK = 'Something went wrong. Try again in a moment.';

export function messageFor(code: string): string {
  if (Object.hasOwn(AUTH_ERROR_MESSAGES, code)) return AUTH_ERROR_MESSAGES[code as AuthErrorCode];

  // Own keys only: a code from the query such as `constructor` gets the fallback.
  if (Object.hasOwn(OTHER_MESSAGES, code)) return OTHER_MESSAGES[code] ?? FALLBACK;

  return FALLBACK;
}
