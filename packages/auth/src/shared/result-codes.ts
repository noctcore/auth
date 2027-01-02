/**
 * The catalogue of every result code a client can see, and the English
 * message for each.
 *
 * This object is the one place a code is defined: `AuthErrorCode` is its
 * keys, so a flow cannot return a code that has no entry here, and adding a
 * code means adding one entry (the build then asks for its row on the
 * troubleshooting page, `site/src/components/reference/result-codes.ts`).
 *
 * Only client-visible codes are listed. The internal `reason` of a failure
 * (`wrong_password`, `unknown_user`, `state_mismatch`) is for the audit trail
 * and never gets a message: a code that stands for several causes
 * (`enumerationSafe`) has one message, so translating it cannot tell the
 * causes apart.
 *
 * Browser-sized: no imports, so a client bundle can carry it
 * (`@noctcore/auth/messages`).
 *
 * Guide: Build, "Translating results and mails".
 */

/** One client-visible result code. */
export interface ResultCodeEntry {
  /** What the code means, for the developer reading it. */
  readonly meaning: string;
  /**
   * The flows that return it, as paths on `auth` (`login`,
   * `twoFactor.verifyChallenge`); a code every flow of a kind can return
   * names the kind instead. A hook can refuse any flow with any code, so this
   * lists only what the library itself returns.
   */
  readonly flows: readonly string[];
  /** The default message for the end user, in English. */
  readonly message: string;
  /**
   * The code stands for causes the client must not tell apart (an unknown
   * account and a wrong password): its message must stay generic, in every
   * language, and never say which cause it was.
   */
  readonly enumerationSafe: boolean;
}

const SESSION_FLOWS = 'every flow that takes a session';
const DOOR_FLOWS = 'every flow behind a rate limit (a door or a plugin limit)';
const HOOK_FLOWS = 'every flow whose hooks or plugin checks refuse';

/**
 * Flow names that many codes list, named once: the strings are the same, and
 * the browser bundle of `@noctcore/auth/messages` carries each one once.
 */
const REGISTER = 'register';
const OAUTH_CALLBACK = 'oauth.callback';
const CHANGE_PASSWORD = 'changePassword';
const RESET_PASSWORD = 'resetPassword';
const INVITATIONS_REGISTER = 'invitations.register';
const REQUEST_EMAIL_CHANGE = 'requestEmailChange';
const DEVICE_APPROVE = 'deviceCode.approve';
const REQUEST_PASSWORD_RESET = 'requestPasswordReset';
const OAUTH_AUTHORIZE_LINK = 'oauth.authorizeLink';
const OAUTH_REFRESH_PROVIDER_TOKENS = 'oauth.refreshProviderTokens';
const API_KEYS_AUTHORIZE_CREATION = 'apiKeys.authorizeCreation';
const REQUEST_DELETION = 'accounts.requestDeletion';
const EXPORT_OWN_DATA = 'accounts.exportOwnData';

export const RESULT_CODES = Object.freeze({
  invalid_credentials: {
    meaning:
      'Unknown email, wrong password, locked account, account refused by a hook, a disabled account (without `accounts.revealDisabled`): all the same answer.',
    flows: [
      'login',
      'reauthenticate',
      CHANGE_PASSWORD,
      'twoFactor.challenge',
      'twoFactor.verifyChallenge',
    ],
    message: 'The email or password is incorrect.',
    enumerationSafe: true,
  },
  invalid_token: {
    meaning: 'An unknown, expired, used or exhausted token, code or link.',
    flows: [
      'verifyEmailCode',
      'verifyEmailLink',
      'verifyPasswordResetCode',
      'inspectPasswordReset',
      RESET_PASSWORD,
      'confirmEmailChangeCode',
      'confirmEmailChangeLink',
      'revertEmailChange',
      'twoFactor.enroll',
      'invitations.accept',
      INVITATIONS_REGISTER,
      'apiKeys.verify',
      'apiKeys.requireScope',
      'apiKeys.createFromGrant',
      'deviceCode.lookup',
      DEVICE_APPROVE,
      'deviceCode.deny',
      'accounts.inspectDeletionCancel',
      'accounts.cancelDeletion',
    ],
    message: 'This code or link is invalid or has expired. Ask for a new one.',
    enumerationSafe: true,
  },
  invalid_email: {
    meaning: 'The address is not a valid email address.',
    flows: [REGISTER, REQUEST_PASSWORD_RESET, REQUEST_EMAIL_CHANGE, 'invitations.create'],
    message: 'Enter a valid email address.',
    enumerationSafe: false,
  },
  email_not_ascii: {
    meaning: 'The `ascii` email policy: the address has a non-ASCII character.',
    flows: [REGISTER, REQUEST_PASSWORD_RESET, REQUEST_EMAIL_CHANGE, 'invitations.create'],
    message: 'Use an email address made of plain letters, digits and symbols.',
    enumerationSafe: false,
  },
  email_domain_not_allowed: {
    meaning:
      "`email.domainPolicy` does not let the address's domain in. Decided from the domain alone, before any account, invitation or hold is read.",
    flows: [
      REGISTER,
      REQUEST_EMAIL_CHANGE,
      'confirmEmailChangeCode',
      'confirmEmailChangeLink',
      'invitations.create',
      'invitations.accept',
      INVITATIONS_REGISTER,
      OAUTH_CALLBACK,
    ],
    message: 'Addresses at this email domain cannot be used here.',
    enumerationSafe: false,
  },
  weak_password: {
    meaning: 'The new password is shorter than the policy minimum.',
    flows: [REGISTER, RESET_PASSWORD, CHANGE_PASSWORD, INVITATIONS_REGISTER],
    message: 'This password is too short.',
    enumerationSafe: false,
  },
  password_too_long: {
    meaning: 'The new password is longer than the policy maximum.',
    flows: [REGISTER, RESET_PASSWORD, CHANGE_PASSWORD, INVITATIONS_REGISTER],
    message: 'This password is too long.',
    enumerationSafe: false,
  },
  breached_password: {
    meaning: 'The new password is on the breached-password list (`password.breachCheck`).',
    flows: [REGISTER, RESET_PASSWORD, CHANGE_PASSWORD, INVITATIONS_REGISTER],
    message: 'This password has appeared in a data breach. Choose a different one.',
    enumerationSafe: false,
  },
  password_unchanged: {
    meaning:
      'A password change the account owes (`change-password`) names the current password as the new one.',
    flows: [CHANGE_PASSWORD],
    message: 'Choose a new password, different from your current one.',
    enumerationSafe: false,
  },
  password_not_set: {
    meaning: 'The signed-in account has no password to check (for example a social-only account).',
    flows: ['reauthenticate', CHANGE_PASSWORD],
    message: 'This account has no password yet. Set one with a password reset.',
    enumerationSafe: false,
  },
  email_in_use: {
    meaning:
      'The address already has an account. At sign-up only when the app opted into `registration.revealExisting`; at an email change only after the new mailbox was proved.',
    flows: [
      REGISTER,
      'confirmEmailChangeCode',
      'confirmEmailChangeLink',
      'revertEmailChange',
      INVITATIONS_REGISTER,
      OAUTH_CALLBACK,
    ],
    message: 'This email address is already in use.',
    enumerationSafe: false,
  },
  email_unverified: {
    meaning:
      "The signed-in account's address is not verified yet (for example before linking an OAuth provider or accepting an invitation).",
    flows: ['invitations.accept', OAUTH_AUTHORIZE_LINK, OAUTH_CALLBACK],
    message: 'Verify your email address first.',
    enumerationSafe: false,
  },
  account_locked: {
    meaning:
      'With `throttle.lockout.revealLocked`, a locked address at login (known or not, `retryAfterSeconds` set when the lock is temporary); and a permanently locked account at a provider sign-in.',
    flows: ['login', OAUTH_CALLBACK],
    message: 'Too many failed attempts. Sign-in is paused for now; try again later.',
    enumerationSafe: true,
  },
  account_disabled: {
    meaning:
      "With `accounts.revealDisabled`, a sign-in of an account the app disabled (`auth.accounts.disable`), answered only once its password (or the app's own check, `twoFactor.challenge`) and its confirmed second factor, when it has one, proved correct. Without the option the same sign-in answers `invalid_credentials`.",
    flows: ['login', 'twoFactor.challenge', 'twoFactor.verifyChallenge'],
    message: 'This account is closed. Contact support if you think this is a mistake.',
    enumerationSafe: false,
  },
  captcha_failed: {
    meaning: 'The captcha answer was refused.',
    flows: ['login', REGISTER, REQUEST_PASSWORD_RESET],
    message: 'The security check failed. Try again.',
    enumerationSafe: false,
  },
  captcha_unavailable: {
    meaning: "The captcha provider could not answer: an outage, not the user's mistake.",
    flows: ['login', REGISTER, REQUEST_PASSWORD_RESET],
    message: 'The security check is unavailable right now. Try again in a moment.',
    enumerationSafe: false,
  },
  rate_limited: {
    meaning: 'Too many requests from this client or for this account; `retryAfterSeconds` is set.',
    flows: [DOOR_FLOWS],
    message: 'Too many attempts. Wait a moment and try again.',
    enumerationSafe: false,
  },
  session_expired: {
    meaning: 'No live session: none sent, expired, revoked, or its user is gone.',
    flows: ['validateRequest', SESSION_FLOWS],
    message: 'Your session has ended. Sign in again.',
    enumerationSafe: false,
  },
  fresh_auth_required: {
    meaning:
      'The action needs a recent sign-in (`session.freshAuthAge`): ask for the password again (`reauthenticate`).',
    flows: [
      'requireFreshAuth',
      REQUEST_EMAIL_CHANGE,
      'sessions.revoke',
      'sessions.revokeOthers',
      'twoFactor.enroll',
      'twoFactor.confirmEnrollment',
      'twoFactor.requireStepUp',
      'twoFactor.disable',
      'twoFactor.regenerateRecoveryCodes',
      'apiKeys.create',
      API_KEYS_AUTHORIZE_CREATION,
      DEVICE_APPROVE,
      OAUTH_AUTHORIZE_LINK,
      OAUTH_CALLBACK,
      'oauth.unlink',
      REQUEST_DELETION,
      EXPORT_OWN_DATA,
    ],
    message: 'For your security, confirm your password to continue.',
    enumerationSafe: false,
  },
  second_factor_required: {
    meaning: 'The action needs a second-factor proof (the two-factor plugin) that was not sent.',
    flows: [
      RESET_PASSWORD,
      CHANGE_PASSWORD,
      REQUEST_EMAIL_CHANGE,
      'twoFactor.verifyProof',
      'twoFactor.requireStepUp',
      'twoFactor.disable',
      'twoFactor.regenerateRecoveryCodes',
      'apiKeys.create',
      API_KEYS_AUTHORIZE_CREATION,
      DEVICE_APPROVE,
      REQUEST_DELETION,
      EXPORT_OWN_DATA,
    ],
    message: 'Enter the code from your authenticator app to continue.',
    enumerationSafe: false,
  },
  invalid_second_factor: {
    meaning: 'A wrong, spent or expired second-factor code, recovery code or challenge.',
    flows: [
      'twoFactor.verifyChallenge',
      'twoFactor.confirmEnrollment',
      'twoFactor.stepUp',
      'twoFactor.verifyProof',
      RESET_PASSWORD,
      CHANGE_PASSWORD,
      REQUEST_EMAIL_CHANGE,
      'apiKeys.create',
      API_KEYS_AUTHORIZE_CREATION,
      DEVICE_APPROVE,
      REQUEST_DELETION,
      EXPORT_OWN_DATA,
    ],
    message: 'The code is incorrect or has expired.',
    enumerationSafe: true,
  },
  action_required: {
    meaning:
      'The account must finish an action first (`auth.accounts.requireAction`): the session lists them in `pendingActions` and reaches only what serves one of them.',
    flows: ['requireFreshAuth', SESSION_FLOWS],
    message: 'Finish the steps your account needs before you continue.',
    enumerationSafe: false,
  },
  two_factor_enrollment_required: {
    meaning:
      'The two-factor plugin enforcement: the user must set up a second factor and the grace window is over, so this session reaches only enrollment.',
    flows: ['apiKeys.create', API_KEYS_AUTHORIZE_CREATION, DEVICE_APPROVE, EXPORT_OWN_DATA],
    message: 'Set up two-step verification to continue.',
    enumerationSafe: false,
  },
  forbidden: {
    meaning:
      'A hook or a plugin check refused for a reason that is safe to name only generically (a missing permission, a policy, a CSRF refusal in the adapters).',
    flows: [HOOK_FLOWS],
    message: 'You are not allowed to do this.',
    enumerationSafe: true,
  },
  self_target: {
    meaning: 'The membership plugin: an admin action aimed at the acting user.',
    flows: ['membership.changeRole', 'membership.remove'],
    message: 'You cannot do this to your own account.',
    enumerationSafe: false,
  },
  last_admin: {
    meaning:
      'The membership plugin: the change, or deleting the account, would leave the scope without an admin.',
    flows: ['membership.changeRole', 'membership.remove', REQUEST_DELETION],
    message: 'Every organisation needs at least one admin. Add another admin first.',
    enumerationSafe: false,
  },
  oauth_failed: {
    meaning:
      "The OAuth plugin: the sign-in through the provider failed (state missing, wrong, spent or expired, a provider error, a token that did not check out). One code for every cause; the provider's own error text never reaches it.",
    flows: [
      'oauth.authorize',
      OAUTH_AUTHORIZE_LINK,
      OAUTH_CALLBACK,
      'oauth.providerTokens',
      OAUTH_REFRESH_PROVIDER_TOKENS,
    ],
    message: 'Signing in with this provider did not work. Try again.',
    enumerationSafe: true,
  },
  oauth_reconnect_required: {
    meaning: 'The OAuth plugin: no provider token left to use; the link stays.',
    flows: [OAUTH_REFRESH_PROVIDER_TOKENS],
    message: 'Sign in with this provider again.',
    enumerationSafe: false,
  },
  oauth_link_required: {
    meaning:
      "The OAuth plugin: an account with the provider's address exists, and the linking rules do not let this sign-in attach to it. Ask the user to sign in with their own method and link the provider from inside the session.",
    flows: [OAUTH_CALLBACK],
    message:
      'Sign in with your usual method first, then connect this provider from your account settings.',
    enumerationSafe: false,
  },
  oauth_account_in_use: {
    meaning:
      'The OAuth plugin: this provider account is linked to another user, or the user already holds an account of this provider.',
    flows: [OAUTH_AUTHORIZE_LINK, OAUTH_CALLBACK],
    message: 'This provider account is already connected to an account.',
    enumerationSafe: false,
  },
  last_sign_in_method: {
    meaning: 'The OAuth plugin: unlinking would leave the account with no way to sign in.',
    flows: ['oauth.unlink'],
    message: 'Add another way to sign in before removing this one.',
    enumerationSafe: false,
  },
} as const satisfies Readonly<Record<string, ResultCodeEntry>>);

/**
 * Every result code a flow can return. The keys of `RESULT_CODES`, so a code
 * without a catalogue entry does not compile.
 */
export type AuthErrorCode = keyof typeof RESULT_CODES;

/**
 * What the framework adapters answer for a server fault (a store that is
 * down), and what `messageFor` answers for a code it does not know.
 */
export const INTERNAL_CODE = 'internal';

/**
 * One message per client-visible code, plus `internal`. Write an app's map
 * with `satisfies ResultMessages`: the build fails when a code has no message.
 * The keys are codes, never audit reasons, so the causes one code stands for
 * cannot get different messages.
 */
export type ResultMessages = { readonly [C in AuthErrorCode | typeof INTERNAL_CODE]: string };

/** The English messages: each code's `message`, and `internal`. */
export const DEFAULT_RESULT_MESSAGES: ResultMessages = Object.freeze({
  ...(Object.fromEntries(
    Object.entries(RESULT_CODES).map(([code, entry]) => [code, entry.message]),
  ) as Record<AuthErrorCode, string>),
  [INTERNAL_CODE]: 'Something went wrong on our side. Try again in a moment.',
});

export interface MessageForOptions {
  /**
   * A BCP 47 tag (`pl`, `pt-BR`). Looked up whole, then by its language
   * alone; case does not matter (BCP 47 tags are case-insensitive), so
   * `pt-br` finds a `pt-BR` map.
   */
  readonly locale?: string;
  /**
   * The app's messages, one complete map per locale (`{ pl: plMessages }`).
   * A locale with no map gets the English defaults.
   */
  readonly messages?: Readonly<Record<string, ResultMessages>>;
}

const own = (record: object, key: string): boolean => Object.hasOwn(record, key);

function localeMessages(options: MessageForOptions): Partial<ResultMessages> | undefined {
  const { locale, messages } = options;

  if (!messages || typeof locale !== 'string') return undefined;

  const wanted = locale.toLowerCase();
  const language = wanted.split(/[-_]/u)[0] ?? wanted;
  // Own keys only, so `__proto__` or `toString` never name a map.
  const tags = Object.keys(messages);

  for (const tag of [wanted, language]) {
    const found = tags.find((key) => key.toLowerCase() === tag);

    if (found !== undefined) return messages[found];
  }

  return undefined;
}

/**
 * The message for a result code: the app's message for the locale, else the
 * English default. A string that is not a code (an audit reason, a typo, a
 * code from a newer server) answers the `internal` message, never the string
 * itself.
 */
export function messageFor(
  code: AuthErrorCode | typeof INTERNAL_CODE,
  options: MessageForOptions = {},
): string {
  const key: string = own(DEFAULT_RESULT_MESSAGES, code) ? code : INTERNAL_CODE;
  const map = localeMessages(options);
  const chosen: unknown = map && own(map, key) ? map[key as keyof ResultMessages] : undefined;

  return typeof chosen === 'string' ? chosen : DEFAULT_RESULT_MESSAGES[key as keyof ResultMessages];
}

/** One error a device-code poll answers (RFC 8628 section 3.5), read by the CLI. */
export interface DevicePollErrorEntry {
  readonly meaning: string;
  /** A default line the CLI can print, in English. */
  readonly message: string;
}

/**
 * The errors the device-code plugin's `poll` answers, in its `error` field.
 * Protocol codes for the CLI, not results of a browser flow: a CLI keeps
 * polling on the first two and stops on the others.
 */
export const DEVICE_POLL_ERRORS = Object.freeze({
  authorization_pending: {
    meaning: 'The user has not approved or denied the login yet: poll again after `interval`.',
    message: 'Waiting for you to approve the login in your browser.',
  },
  slow_down: {
    meaning: 'The poll came inside the interval: wait the longer `interval` it answers.',
    message: 'Waiting for you to approve the login in your browser.',
  },
  access_denied: {
    meaning:
      'The user denied the login, the CLI kept polling too fast, or the credential could not be minted.',
    message: 'The login was denied. Start again if this was a mistake.',
  },
  expired_token: {
    meaning: 'The device code is unknown, expired, spent, or belongs to another client.',
    message: 'The login code expired. Start the login again.',
  },
} as const satisfies Readonly<Record<string, DevicePollErrorEntry>>);

/** The RFC 8628 error codes a poll answers. */
export type DevicePollError = keyof typeof DEVICE_POLL_ERRORS;
