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
 * audit reason the walk of attack A211 does not pair with its code, or
 * misses one it does (read from the source types: the code a failure is
 * written with, and every code a flow re-codes it to). The walk's pairs are
 * an over-approximation: the test leaves out a reviewed list of pairs no
 * path answers (NOT_ANSWERED), and a row may not name them. A `<...>` part
 * may only match reasons the walk pairs with the row's code. No reason is
 * spelled like a code.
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
      '`unknown_user`, `wrong_password`, `no_password`, `email_malformed`, `email_non_ascii`, `locked`, `permanently_locked`, `ip_daily_budget`, `account_ip_budget`, `device_budget`, `disabled_account`, `email_revert_lockout`, `invalid_session_attributes`, `session_attributes_not_cloneable`, `session_not_readable`, `session_too_deep`, `user_id_not_text`, `user_not_readable`, `user_too_deep`, a hook refusal',
    cause:
      'Any refused sign-in after the captcha and the door limit: the answer is the same on purpose, so it cannot tell an attacker which addresses have accounts.',
    fix: 'Read the audit trail (`login.failure` and its reason) to find which one it was; see [A locked account](#locked-account). Never show the reason to the user.',
  },
  invalid_token: {
    reasons:
      '`unknown_token`, `expired_token`, `already_spent`, `malformed_token`, `user_missing`, `disabled_account`, `verification_expired`, `verification_unknown`, `verification_consumed`, `verification_exhausted`, `verification_mismatch`, `verification_address_changed`, `verification_disabled_account`, `verification_user_<cause>`, `verification_write_refused`, `email_change_expired`, `email_change_unknown`, `email_change_consumed`, `email_change_exhausted`, `email_change_mismatch`, `email_change_stale`, `email_change_address_changed`, `email_revert_expired`, `email_revert_unknown`, `email_revert_consumed`, `email_revert_stale`, `email_revert_address_moved`, `reset_expired`, `reset_unknown`, `reset_user_<cause>`, `reset_disabled_account`, `reset_address_missing`, `reset_address_changed`, `reset_email_revert_lockout`, `reset_lost_race_unknown`, `reset_lost_race_consumed`, `reset_lost_race_expired`, `reset_write_failed`, `reset_write_refused`, `reset_code_<cause>`, `grant_unknown`, `grant_consumed`, `grant_expired`, `grant_session_ended`, `enroll_challenge`, `invalid_api_key`, `api_key_expired`, `api_key_missing`, `key_in_<where>`, `key_id_taken`, `owner_missing`, `owner_inactive`, `user_code_invalid`, `invitation_email_invalid`, `inviter_disabled`, `inviter_not_allowed`, `inviter_deleted`, `cancel_link_unknown`, `cancel_link_expired`, `cancel_link_consumed`, `cancel_link_exhausted`, `cancel_link_mismatch`, `deletion_not_pending`',
    cause:
      'A code, link or grant that is unknown, expired, used, replaced by a newer one or out of guesses, or whose account changed since it was made (another address, disabled, gone); or an API key that does not check out; or a deletion cancel link for an account whose deletion is no longer pending. A reason that starts with a flow (`verification_`, `reset_`, `email_change_`, `cancel_link_`) names the cause after it.',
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
  password_unchanged: {
    reasons: '`password_same_as_current`',
    cause:
      'The account owes a forced password change (`change-password`, see [Required actions](/auth/build/required-actions/)) and the new password is the current one.',
    fix: 'Ask for a password the account does not use now.',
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
    reasons: '`locked`, `permanently_locked`, `device_budget`',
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
      "`rate_limited:<door>`, and the plugins' `rate_limited:api-key-<door>`, `rate_limited:device-<door>`, `rate_limited:oauth-<door>`; `reset_rate_limited:two-factor` for the second-factor limit behind a password reset; `verify_queue_full` when a sign-in to an imported account finds no place among the old-format verifies; `email_change_in_progress` when another confirm of the same account is running; `invitation_mail_dropped` when the background queue is full",
    cause:
      'A door limit or a plugin limit is spent for this client or this account; a shared proxy address spends one budget for everyone. With `migratingHasher`, a flood of sign-ins to imported accounts can fill the places of the old-format verifies (`retryAfterSeconds` is 1). An invitation is refused, and not stored, when `background.maxPending` leaves no room for its mail.',
    fix: 'Wait for `retryAfterSeconds`; if everyone is limited together, see [Wrong client IP behind a proxy](#wrong-client-ip).',
  },
  session_expired: {
    reasons:
      '`session_past_expiry`, `session_idle`, `session_revoked`, `session_not_active`, `session_not_live`, `session_adopting`, `session_corrupt`, `session_epoch`, `session_malformed`, `session_unknown`, `session_not_readable`, `session_too_deep`, `no_session`, `epoch_fence`, `write_refused`, `user_missing`, `owner_missing`, `disabled_account`, `deleted_account`, `permanently_locked`, `reissue_without_session:<via>`, `reissue_source_ended`, `link_raced`, `link_session_mismatch`, `email_change_session_required`, `email_change_address_changed` (the change was reverted while it was being confirmed), `verification_session_required`, a hook refusal',
    cause:
      'No live session: none was sent, it expired or was revoked, or its user is gone or was disabled; or a check on the session refused it (an `onSessionValidate` hook, a permanent lock).',
    fix: 'Send the user to sign in; see [The cookie is not kept](#cookie-not-kept) and [A session that was valid is gone](#session-gone).',
  },
  fresh_auth_required: {
    reasons: '`stale_authentication`, `stale` (the tRPC adapter)',
    cause:
      'The action needs a recent sign-in and the session is older than `session.freshAuthAge` (or than the `maxAge` of a tRPC fresh-auth middleware).',
    fix: 'Ask for the password again (`auth.reauthenticate`), then retry the action.',
  },
  second_factor_required: {
    reasons:
      '`step_up_required`, `second_factor_required:<via>`, `<action>_second_factor_missing`, `reset_reset_second_factor_missing`',
    cause:
      'The two-factor plugin wants a second-factor proof for this action, and the request carried none.',
    fix: 'Ask for the authenticator code and send it as the `secondFactor` proof; see [Two-factor](/auth/build/two-factor/).',
  },
  invalid_second_factor: {
    reasons:
      '`wrong_code`, `code_replayed`, `wrong_recovery_code`, `malformed_recovery_code`, `factor_locked`, `no_factor`, `no_pending_enrollment`, `enrollment_required`, `enrollment_race`, `challenge_<cause>`, `client_mismatch`, `device_not_trusted`, `user_missing`, `<action>_second_factor_wrong_code`, `<action>_second_factor_code_replayed`, `<action>_second_factor_wrong_recovery_code`, `<action>_second_factor_malformed_recovery_code`, `<action>_second_factor_factor_locked`, `<action>_second_factor_no_factor`',
    cause:
      'The second-factor code or recovery code is wrong, already used, or the factor is locked after too many guesses; or the challenge is gone or was started by another client. A reason that starts with an action (`password_change_`, `email_change_`, and `reset_reset_` behind a password reset) answers the proof a hook asked for.',
    fix: 'Ask for a new code from the authenticator app; after a lock, wait or use a recovery code.',
  },
  action_required: {
    reasons: '`actions_pending`',
    cause:
      'The account owes an action (`auth.accounts.requireAction`: a forced password change, a verified address, accepted terms) and this request does not serve it: an unmarked route that needs a session, a flow outside the action, or a fresh-auth check for anything else.',
    fix: 'Send the user to the page that finishes the action (the session lists it in `pendingActions`); see [Required actions](/auth/build/required-actions/).',
  },
  two_factor_enrollment_required: {
    reasons: '`enrollment_pending`, `enrollment_only`',
    cause: 'The two-factor enforcement asks this user to set up a second factor before the action.',
    fix: 'Send the user to two-factor enrollment; see [Two-factor](/auth/build/two-factor/).',
  },
  forbidden: {
    reasons:
      '`not_allowed`, `scope_not_granted`, `scope_not_permitted`, `scopes_fixed_at_start`, `invalid_scope`, `invalid_scopes`, `unknown_scope`, `invalid_name`, `invalid_device_name`, `invalid_expiry`, `invalid_payload`, `invalid_role`, `invalid_target`, `too_many_keys`, `unknown_client`, `api_key_not_verified`, `factor_active`, `factor_required`, `no_factor`, `confirmation_missing`, `two_factor_standing_replaced`, `not_linked`, `email_not_verified` (accepting an invitation), `email_mismatch`, `email_change_blocked`, `email_change_pending_revert`, `already_member`, `actor_not_member`, `target_missing`, `target_being_deleted`, `target_changed`, `check_failed`, `invitation_missing`, `inviter_missing`, `account_missing`, `owner_missing`, `owner_inactive`, `user_missing`, `session_required`, `disabled_account`, `permanently_locked`, `invalid_session_attributes`, `session_attributes_not_cloneable`, `reissued_session_not_cloneable`, `session_not_readable`, `session_too_deep`, `user_id_not_text`, `user_not_readable`, `user_too_deep`, `csrf`, `role`, a hook refusal',
    cause:
      "A hook or a plugin check refused the action, or the user or session could not be handed to the hooks; in the adapters, a CSRF check (or the tRPC adapter's role check) refused the request.",
    fix: 'Read the audit trail for the reason; for a refused `POST` see [CSRF refused](#csrf-forbidden).',
  },
  self_target: {
    reasons: '`target_is_actor`',
    cause: 'A membership admin action names the acting user.',
    fix: 'Let another admin make the change.',
  },
  last_admin: {
    reasons: '`would_remove_last_admin`, `sole_admin_of_scope`',
    cause:
      'The change would leave the scope with no admin, or the account being deleted is the last admin of a scope.',
    fix: 'Make another member an admin first, or pass a decision for the scope to the deletion; see [Membership guards](/auth/build/membership/) and [Account deletion](/auth/build/account-deletion/#the-last-admin-of-a-scope).',
  },
  oauth_failed: {
    reasons:
      '`state_cookie_missing`, `state_mismatch`, `state_unknown`, `state_expired`, `state_consumed`, `code_missing`, `provider_error`, `provider_unavailable`, `provider_mismatch`, `unknown_provider`, `exchange_failed`, `token_unreadable`, `identity_invalid`, `issuer_mismatch`, `issuer_changed`, `provider_email_missing`, `provider_email_unverified`, `authorization_url_<problem>`, `link_removed`, `user_missing`, `internal_error`, `refresh_failed`, `concurrent_refresh_failed`',
    cause:
      'The provider sign-in failed; the state, the provider answer or the ID token did not check out. From `refreshProviderTokens`: the provider did not answer the refresh with usable tokens (`refresh_failed`), or the refresh this call waited for stored none (`concurrent_refresh_failed`); the kept tokens stay.',
    fix: 'Start the flow again on the same host and browser; see [OAuth state is missing or does not match](#oauth-state). A failed refresh can be tried again later.',
  },
  oauth_link_required: {
    reasons:
      '`email_taken`, `address_held`, `auto_link_off`, `local_email_unverified`, `second_factor_active`, `provider_already_linked`',
    cause:
      'An account with the provider address exists, and the linking rules do not let this sign-in attach to it.',
    fix: 'Ask the user to sign in with their own method, then link the provider from the account settings.',
  },
  oauth_reconnect_required: {
    reasons: '`no_tokens`, `no_refresh_token`, `refresh_unsupported`, `grant_revoked`',
    cause:
      'The linked provider account has no access token the app can use or refresh: the provider revoked the grant, the plugin keeps no tokens or no refresh token for it, or the provider has no `refresh`. The link stays.',
    fix: 'Have the user sign in through the provider again (`oauth.authorize`); that sign-in stores new tokens.',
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
