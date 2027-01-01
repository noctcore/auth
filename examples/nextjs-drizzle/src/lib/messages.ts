// What the user reads for each refusal. The actions return only a public
// code (never the internal reason), so the sentence is chosen here. The map
// is typed on the core's AuthErrorCode and the adapter's RefusalCode: a code
// added by a newer release fails the typecheck until it gets a sentence.
// Plain data, so Client Components import it too.
import type { AuthErrorCode } from '@noctcore/auth';

type AdapterCode =
  | 'session_expired'
  | 'forbidden'
  | 'fresh_auth_required'
  | 'two_factor_enrollment_required'
  | 'action_required'
  | 'internal';

export const MESSAGES: Readonly<Record<AuthErrorCode | AdapterCode, string>> = {
  // The same sentence for an unknown address and a wrong password, on purpose.
  invalid_credentials: 'That email and password do not match an account.',
  invalid_token: 'This link is not valid any more. Ask for a new one.',
  invalid_email: 'Enter a valid email address.',
  email_not_ascii: 'Use an email address with plain letters only (no accents).',
  email_domain_not_allowed: 'Addresses at this domain cannot be used here.',
  weak_password: 'Choose a longer password: at least 12 characters.',
  password_too_long: 'That password is too long.',
  breached_password: 'This password appears in known data breaches. Choose another one.',
  password_not_set: 'This account has no password yet.',
  password_unchanged: 'Choose a new password, different from your current one.',
  email_in_use: 'An account already uses this address.',
  email_unverified:
    'Confirm your email address in the Email address section above, then try again.',
  account_locked: 'Too many failed sign-ins. The account is locked for now.',
  account_disabled: 'This account is closed. Contact support if you think this is a mistake.',
  captcha_failed: 'The captcha check failed. Try again.',
  captcha_unavailable: 'The captcha service is not answering. Try again in a moment.',
  rate_limited: 'Too many attempts. Wait a little and try again.',
  session_expired: 'Your session has ended. Sign in again.',
  fresh_auth_required: 'Confirm your password first, then try again.',
  second_factor_required: 'This account asks for a second factor, which this app does not offer.',
  invalid_second_factor: 'That code is not valid.',
  two_factor_enrollment_required: 'Set up two-step sign-in before you continue.',
  action_required: 'Finish the steps your account needs before you continue.',
  forbidden: 'This request was refused. Reload the page and try again.',
  self_target: 'You cannot do that to your own account.',
  last_admin: 'The last admin cannot be removed.',
  oauth_failed: 'Signing in with GitHub did not work. Try again.',
  oauth_link_required:
    'An account with this address exists. Sign in with your password, then link GitHub from your account.',
  oauth_account_in_use: 'That GitHub account is already linked to another user.',
  oauth_reconnect_required: 'Your connection to GitHub has expired. Sign in with GitHub again.',
  last_sign_in_method: 'Keep at least one way to sign in before removing this one.',
  internal: 'Something went wrong on our side. Try again in a moment.',
};

/** Where the kit's mail goes: its demo mailer prints instead of sending. */
export const MAIL_HINT =
  'In this kit the mail is not sent: under npm run dev its link is printed in the server terminal, or every mail is written to the MAIL_OUTBOX file when that is set.';

/** What the verification page says once the address is confirmed: signed in, or not. */
export const CONFIRMED = {
  signedIn: 'Your address is confirmed, and your session was renewed with it.',
  signedOut:
    'Your address is confirmed. Every session of this account was ended, so sign in again where you use it.',
} as const;

const FALLBACK = 'Something went wrong. Try again in a moment.';

/** The sentence for a code; anything this map does not name (a stale page, a tampered query) gets the fallback. */
export function messageFor(code: string): string {
  return Object.hasOwn(MESSAGES, code) ? MESSAGES[code as keyof typeof MESSAGES] : FALLBACK;
}

/**
 * The notices a redirect can ask a page to show, by a fixed key in the query
 * (`/login?notice=signed-out`). A key, never the text: a link cannot make the
 * page say something of its own.
 */
export const NOTICES = {
  'signed-out': 'You are signed out.',
  'password-reset':
    'Your password is changed and every session of the account ended. Sign in with the new one.',
  'session-ended': 'Your session ended: it was signed out from another device, or it expired.',
} as const;

export type NoticeKey = keyof typeof NOTICES;

export function noticeFor(key: string | undefined): string | undefined {
  return key !== undefined && Object.hasOwn(NOTICES, key) ? NOTICES[key as NoticeKey] : undefined;
}
