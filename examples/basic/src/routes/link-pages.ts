// The four pages a mailed fragment link opens. Each route module serves one of
// these and re-exports it. The docs import this module, so the guide shows the
// page the route serves, not a second copy.
import type { PageSpec } from '../pages';

/** The JSON key the fragment's token is posted under. */
export const LINK_TOKEN_KEY = 'token';

/** The JSON key of a new password on the reset and invitation pages. */
export const PASSWORD_FIELD = 'password';

/** The JSON key of an authenticator code on the reset page. */
export const SECOND_FACTOR_FIELD = 'second_factor';

export const RESET_PAGE: PageSpec = {
  title: 'Choose a new password',
  intro: 'Enter a new password. If you use an authenticator app, enter its code too.',
  fields: [
    { name: PASSWORD_FIELD, label: 'New password', type: 'password', autocomplete: 'new-password' },
    {
      name: SECOND_FACTOR_FIELD,
      label: 'Authenticator code (only if two-factor is on)',
      type: 'text',
      autocomplete: 'one-time-code',
    },
  ],
  actions: [
    {
      label: 'Set the password',
      endpoint: '/api/password/reset',
      fields: [PASSWORD_FIELD, SECOND_FACTOR_FIELD],
      tokenAs: LINK_TOKEN_KEY,
    },
  ],
  done: 'Your password is changed. Sign in with the new one.',
};

export const VERIFY_PAGE: PageSpec = {
  title: 'Verify your email address',
  intro: 'Press the button to confirm this address. You must be signed in to the account.',
  fields: [],
  actions: [
    {
      label: 'Verify my address',
      endpoint: '/api/verify-email/link',
      fields: [],
      tokenAs: LINK_TOKEN_KEY,
    },
  ],
  done: 'Your address is verified.',
};

export const INVITE_PAGE: PageSpec = {
  title: 'Join the organisation',
  intro:
    'If you are signed in with the invited address, join with it. Otherwise choose a password to create the account.',
  fields: [
    {
      name: PASSWORD_FIELD,
      label: 'Password (new accounts)',
      type: 'password',
      autocomplete: 'new-password',
    },
  ],
  actions: [
    {
      label: 'Join with my account',
      endpoint: '/api/invitations/accept',
      fields: [],
      tokenAs: LINK_TOKEN_KEY,
    },
    {
      label: 'Create an account and join',
      endpoint: '/api/invitations/register',
      fields: [PASSWORD_FIELD],
      tokenAs: LINK_TOKEN_KEY,
    },
  ],
  done: 'You joined the organisation.',
};

export const REVERT_PAGE: PageSpec = {
  title: 'Undo the email change',
  intro:
    'If you did not change your address, press the button. Your old address comes back and the password is removed, so reset it next.',
  fields: [],
  actions: [
    {
      label: 'Undo the change',
      endpoint: '/api/email/change/revert',
      fields: [],
      tokenAs: LINK_TOKEN_KEY,
    },
  ],
  done: 'The change is undone and the password is removed. Ask for a password reset for this address.',
};
