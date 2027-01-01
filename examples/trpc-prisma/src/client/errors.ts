// What the user reads for each refusal. The server sends only a public code
// (never the internal reason), so the sentence is chosen here. The map is
// typed on the core's AuthErrorCode: a code added by a newer release fails
// the typecheck until it gets a sentence.
import type { AuthErrorCode } from '@noctcore/auth';
import { TRPCClientError } from '@trpc/client';
import type { AppRouter } from '../server/router';

// #region auth-messages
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
  second_factor_required: 'Enter the code from your authenticator app.',
  invalid_second_factor: 'That code is not valid. Check your authenticator app and try again.',
  two_factor_enrollment_required: 'Set up two-step sign-in before you continue.',
  action_required: 'Finish the steps your account needs before you continue.',
  forbidden: 'This request was refused. Reload the page and try again.',
  self_target: 'You cannot do that to your own account.',
  last_admin: 'The last admin cannot be removed.',
  oauth_failed: 'Signing in with that provider did not work. Try again.',
  oauth_link_required:
    'An account with this address exists. Sign in with your password, then link the provider from your account.',
  oauth_account_in_use: 'That provider account is already linked to another user.',
  oauth_reconnect_required: 'Your connection to that provider has expired. Sign in with it again.',
  last_sign_in_method: 'Keep at least one way to sign in before removing this one.',
};
// #endregion auth-messages

/**
 * Codes `authErrorFormatter` sends for errors that are not auth refusals:
 * `internal` (in `data.auth.code`, so a store error never shows its text),
 * `invalid_input`, and the fixed messages that replace tRPC's own (which can
 * quote the request). This client never sends a request that earns the last
 * four, so they point at a stale page or a proxy in between.
 */
const OTHER_MESSAGES: Readonly<Record<string, string>> = {
  internal: 'Something went wrong on our side. Try again in a moment.',
  invalid_input: 'Check the highlighted fields.',
  bad_request: 'The request could not be read. Reload the page and try again.',
  payload_too_large: 'That is too much text for one request.',
  parse_error: 'The request could not be read. Reload the page and try again.',
  method_not_supported: 'This page sent a request the server does not take. Reload the page.',
  unsupported_media_type: 'This page sent a request the server does not take. Reload the page.',
  not_found: 'This page is out of date. Reload it and try again.',
};

const FALLBACK = 'Something went wrong. Try again in a moment.';
const OFFLINE = 'The server could not be reached. Check your connection and try again.';

function isKnownCode(code: string): code is AuthErrorCode {
  return Object.hasOwn(AUTH_ERROR_MESSAGES, code);
}

function retryHint(seconds: number | undefined): string {
  if (seconds === undefined || seconds <= 0) return '';

  const minutes = Math.ceil(seconds / 60);

  return seconds < 60
    ? ` Try again in ${seconds} seconds.`
    : ` Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`;
}

// #region describe-error
export interface UserFacingError {
  /** The public code, or `network` when nothing came back. */
  readonly code: string;
  readonly message: string;
  /** Input fields the server named, by their key: `password`, `email`... */
  readonly fields: readonly string[];
}

export function describeError(error: unknown): UserFacingError {
  if (!(error instanceof TRPCClientError))
    return { code: 'unknown', message: FALLBACK, fields: [] };

  const { data, message } = error as TRPCClientError<AppRouter>;

  // No shape at all: the request never reached the API.
  if (data === undefined || data === null) return { code: 'network', message: OFFLINE, fields: [] };

  if (data.auth !== null && data.auth !== undefined) {
    const { code, retryAfterSeconds } = data.auth;

    const sentence = isKnownCode(code)
      ? AUTH_ERROR_MESSAGES[code]
      : (OTHER_MESSAGES[code] ?? FALLBACK);

    return { code, message: sentence + retryHint(retryAfterSeconds), fields: [] };
  }

  if (data.input !== null && data.input !== undefined) {
    return {
      code: 'invalid_input',
      message: OTHER_MESSAGES['invalid_input'] ?? FALLBACK,
      fields: data.input.map((issue) => String(issue.path[0] ?? '')),
    };
  }

  return { code: message, message: OTHER_MESSAGES[message] ?? FALLBACK, fields: [] };
}
// #endregion describe-error
