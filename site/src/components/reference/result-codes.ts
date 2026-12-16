/**
 * The troubleshooting rows of the result codes (start/troubleshooting.mdx),
 * one per code in the package's catalogue (`RESULT_CODES` in
 * packages/auth/src/shared/result-codes.ts). The code, its message and its
 * flows come from the catalogue; this file adds what only the docs say: the
 * audit reasons behind the code, the common cause and the fix.
 *
 * Every cell is one line of inline Markdown (`code`, [links](/auth/...),
 * **bold**). The `satisfies` below fails the site typecheck when a code has
 * no row, and site/scripts/result-codes.test.ts fails when a row names an
 * audit reason the package does not write (read from the source types, the
 * same walk as attack A211). No reason is spelled like a code.
 *
 * Adding a code to the catalogue is a one-place change in the package; the
 * build then asks for its row here.
 */
import type { AuthErrorCode } from '../../../../packages/auth/src/shared/result-codes';

export interface TroubleshootingRow {
  /** The audit reasons the code stands for, as inline Markdown code spans. A `<...>` part is filled in at run time. */
  readonly reasons: string;
  /** The common cause, for the developer. */
  readonly cause: string;
  /** What to do about it. */
  readonly fix: string;
}

/** The anchor of a code's row on the troubleshooting page: `#code-invalid-token`. */
export function codeRowId(code: string): string {
  return `code-${code.replace(/_/gu, '-')}`;
}

export const troubleshooting = {
  invalid_credentials: {
    reasons:
      '`unknown_user`, `wrong_password`, `no_password`, `email_malformed`, `email_non_ascii`, `locked`, `permanently_locked`, `ip_daily_budget`, a hook refusal',
    cause:
      'Any refused sign-in after the captcha and the door limit: the answer is the same on purpose, so it cannot tell an attacker which addresses have accounts.',
    fix: 'Read the audit trail (`login.failure` and its reason) to find which one it was; see [A locked account](#locked-account). Never show the reason to the user.',
  },
  invalid_token: {
    reasons:
      '`unknown_token`, `expired_token`, `already_spent`, `malformed_token`, `email_change_stale`, `invalid_api_key`, `api_key_expired`, `user_code_invalid`',
    cause:
      'A code or link that is unknown, expired, used, replaced by a newer one or out of guesses, or an API key that does not check out.',
    fix: 'Ask for a new code or link; see [A code or link is refused](#invalid-token).',
  },
  invalid_email: {
    reasons: '`email_malformed`, `email_unchanged`',
    cause:
      'The address does not parse as an email address, or an email change names the address the account already has.',
    fix: 'Check the input on the client before sending it; on an email change, ask for a different address.',
  },
  email_not_ascii: {
    reasons: '`email_non_ascii`',
    cause: 'The app set the `ascii` email policy and the address has a non-ASCII character.',
    fix: 'Ask for an ASCII address, or change `email.normalize` if your users need such addresses.',
  },
  email_domain_not_allowed: {
    reasons: '`email_domain_denied`',
    cause:
      '`email.domainPolicy` refused the address domain (a throwaway mail service, or a domain outside the allow list).',
    fix: 'Use an address at an allowed domain, or change the policy; see [Email domains](/auth/build/email-domains/).',
  },
  weak_password: {
    reasons: '`password_too_short`',
    cause: 'The new password is shorter than `password.policy.minLength`.',
    fix: 'Choose a longer password; check the length on the client with `@noctcore/auth/password-policy`.',
  },
  password_too_long: {
    reasons: '`password_over_max_length`',
    cause: 'The new password is longer than `password.policy.maxLength`.',
    fix: 'Choose a shorter password; check the length on the client with `@noctcore/auth/password-policy`.',
  },
  breached_password: {
    reasons: '`password_breached`',
    cause: 'The new password was found in a known breach (`password.breachCheck`).',
    fix: 'Choose another password; see [A password is refused as breached](#breached-password).',
  },
  password_not_set: {
    reasons: '`no_password`',
    cause:
      'The signed-in account has no password (it signs in through a provider only), so there is nothing to check.',
    fix: 'Offer a password reset to set one, or skip the password step for such accounts.',
  },
  email_in_use: {
    reasons: '`email_taken`, `email_change_taken`, `email_revert_address_taken`',
    cause:
      'The address has an account: at sign-up only with `registration.revealExisting`, at an email change only after the new mailbox was proved.',
    fix: 'Ask the user to sign in instead, or to pick another address.',
  },
  email_unverified: {
    reasons: '`email_not_verified`',
    cause:
      'The signed-in account has not verified its address, and the action needs it (linking a provider, accepting an invitation).',
    fix: 'Send the user through email verification first.',
  },
  account_locked: {
    reasons: '`locked`, `permanently_locked`',
    cause:
      'Only with `throttle.lockout.revealLocked` at login (known and unknown addresses alike), or a permanently locked account at a provider sign-in.',
    fix: 'Wait for `retryAfterSeconds`, reset the password, or clear the lock with `auth.lockout.clear`; see [A locked account](#locked-account).',
  },
  account_disabled: {
    reasons: '`disabled_account`',
    cause:
      'Only with `accounts.revealDisabled`: the app disabled the account with `auth.accounts.disable`, and the password and second factor were correct. Without the option the same sign-in answers `invalid_credentials`.',
    fix: 'Read the reason from `auth.accounts.status(userId)` or the `account.disabled` audit row; open the account again with `auth.accounts.enable`. See [Closing accounts](/auth/build/closing-accounts/).',
  },
  captcha_failed: {
    reasons: '`captcha_rejected`',
    cause: 'The captcha provider refused the token: missing, expired, reused or for another site.',
    fix: 'Render the captcha again and send a fresh token with the request; see [Captcha](/auth/learn/captcha/).',
  },
  captcha_unavailable: {
    reasons: '`captcha_unreachable`',
    cause: 'The captcha provider did not answer (an outage or a timeout).',
    fix: 'Ask the user to try again in a moment, and watch the provider status.',
  },
  rate_limited: {
    reasons:
      "`rate_limited:<door>`, and the plugins' `rate_limited:api-key-<door>`, `rate_limited:device-<door>`, `rate_limited:oauth-<door>`",
    cause:
      'A door limit or a plugin limit is spent for this client or this account; a shared proxy address spends one budget for everyone.',
    fix: 'Wait for `retryAfterSeconds`; if everyone is limited together, see [Wrong client IP behind a proxy](#wrong-client-ip).',
  },
  session_expired: {
    reasons:
      '`session_past_expiry`, `session_idle`, `session_revoked`, `session_not_active`, `session_not_live`, `user_missing`, `link_session_mismatch`, `verification_session_required`',
    cause: 'No live session: none was sent, it expired or was revoked, or its user is gone.',
    fix: 'Send the user to sign in; see [The cookie is not kept](#cookie-not-kept) and [A session that was valid is gone](#session-gone).',
  },
  fresh_auth_required: {
    reasons: '`stale_authentication`',
    cause:
      'The action needs a recent sign-in and the session is older than `session.freshAuthAge`.',
    fix: 'Ask for the password again (`auth.reauthenticate`), then retry the action.',
  },
  second_factor_required: {
    reasons: '`step_up_required`, `<action>_second_factor_missing`',
    cause:
      'The two-factor plugin wants a second-factor proof for this action, and the request carried none.',
    fix: 'Ask for the authenticator code and send it as the `secondFactor` proof; see [Two-factor](/auth/build/two-factor/).',
  },
  invalid_second_factor: {
    reasons: '`wrong_code`, `code_replayed`, `wrong_recovery_code`, `factor_locked`, `no_factor`',
    cause:
      'The second-factor code or recovery code is wrong, already used, or the factor is locked after too many guesses.',
    fix: 'Ask for a new code from the authenticator app; after a lock, wait or use a recovery code.',
  },
  two_factor_enrollment_required: {
    reasons: '`enrollment_pending`, `enrollment_only`',
    cause: 'The two-factor enforcement asks this user to set up a second factor before the action.',
    fix: 'Send the user to two-factor enrollment; see [Two-factor](/auth/build/two-factor/).',
  },
  forbidden: {
    reasons:
      '`not_allowed`, `scope_not_granted`, `too_many_keys`, `unknown_client`, `factor_active`, `email_not_verified` (accepting an invitation), a hook refusal',
    cause:
      'A hook or a plugin check refused the action; in the adapters, a CSRF check refused the request.',
    fix: 'Read the audit trail for the reason; for a refused `POST` see [CSRF refused](#csrf-forbidden).',
  },
  self_target: {
    reasons: '`target_is_actor`',
    cause: 'A membership admin action names the acting user.',
    fix: 'Let another admin make the change.',
  },
  last_admin: {
    reasons: '`would_remove_last_admin`',
    cause: 'The change would leave the scope with no admin.',
    fix: 'Make another member an admin first; see [Membership guards](/auth/build/membership/).',
  },
  oauth_failed: {
    reasons:
      '`state_cookie_missing`, `state_mismatch`, `provider_error`, `identity_invalid`, `issuer_mismatch`, `provider_email_unverified`',
    cause:
      'The provider sign-in failed; the state, the provider answer or the ID token did not check out.',
    fix: 'Start the flow again on the same host and browser; see [OAuth state is missing or does not match](#oauth-state).',
  },
  oauth_link_required: {
    reasons: '`email_taken`, `address_held`',
    cause:
      'An account with the provider address exists, and the linking rules do not let this sign-in attach to it.',
    fix: 'Ask the user to sign in with their own method, then link the provider from the account settings.',
  },
  oauth_account_in_use: {
    reasons: '`subject_linked_elsewhere`, `provider_already_linked`, `link_conflict`',
    cause:
      'The provider account is linked to another user, or the user already has an account of this provider.',
    fix: 'Unlink it from the other account first, or sign in to that account.',
  },
  last_sign_in_method: {
    reasons: '`only_sign_in_method`',
    cause: 'Unlinking the provider would leave the account with no way to sign in.',
    fix: 'Set a password or link another provider before unlinking this one.',
  },
} as const satisfies { readonly [C in AuthErrorCode]: TroubleshootingRow };
