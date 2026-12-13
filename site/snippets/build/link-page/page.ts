// The page a mailed link opens. The HTML is what examples/basic serves
// (src/pages.ts): a GET spends nothing, the token is read from the fragment,
// and the POST that spends it runs on a click. The guide imports this module,
// so it cannot show a page the example no longer renders.
import { renderPage, type PageSpec } from '../../../../examples/basic/src/pages';

/** Placeholder for the per-response nonce `sendPage` draws. */
export const LINK_PAGE_NONCE = 'NONCE';

const reset = {
  title: 'Choose a new password',
  intro: 'Enter a new password. If you use an authenticator app, enter its code too.',
  fields: [
    { name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password' },
    {
      name: 'second_factor',
      label: 'Authenticator code (only if two-factor is on)',
      type: 'text',
      autocomplete: 'one-time-code',
    },
  ],
  actions: [
    {
      label: 'Set the password',
      endpoint: '/api/password/reset',
      fields: ['password', 'second_factor'],
    },
  ],
  done: 'Your password is changed. Sign in with the new one.',
} satisfies PageSpec;

const verify = {
  title: 'Verify your email address',
  intro: 'Press the button to confirm this address. You must be signed in to the account.',
  fields: [],
  actions: [{ label: 'Verify my address', endpoint: '/api/verify-email/link', fields: [] }],
  done: 'Your address is verified.',
} satisfies PageSpec;

const invite = {
  title: 'Join the organisation',
  intro:
    'If you are signed in with the invited address, join with it. Otherwise choose a password to create the account.',
  fields: [
    {
      name: 'password',
      label: 'Password (new accounts)',
      type: 'password',
      autocomplete: 'new-password',
    },
  ],
  actions: [
    { label: 'Join with my account', endpoint: '/api/invitations/accept', fields: [] },
    {
      label: 'Create an account and join',
      endpoint: '/api/invitations/register',
      fields: ['password'],
    },
  ],
  done: 'You joined the organisation.',
} satisfies PageSpec;

const revert = {
  title: 'Undo the email change',
  intro:
    'If you did not change your address, press the button. Your old address comes back and the password is removed, so reset it next.',
  fields: [],
  actions: [{ label: 'Undo the change', endpoint: '/api/email/change/revert', fields: [] }],
  done: 'The change is undone and the password is removed. Ask for a password reset for this address.',
} satisfies PageSpec;

/** The four pages examples/basic serves for mailed fragment links. */
export const linkPages = { reset, verify, invite, revert } as const;

/** The reset page, the sample the guide shows. The other three swap `#spec`. */
export const linkPageHtml = renderPage(linkPages.reset, LINK_PAGE_NONCE);

/** The four specs, so a reader can see what changes between the flows. */
export const linkPageSpecBlock = JSON.stringify(linkPages, null, 2);

/**
 * Headers `sendPage` writes, plus `Cache-Control` from `enforceNoStore`
 * (the library's `NO_STORE` mark). `NONCE` replaces `${nonce}`.
 */
export const linkPageHeaders = {
  'content-type': 'text/html; charset=utf-8',
  'referrer-policy': 'no-referrer',
  'content-security-policy':
    "default-src 'none'; script-src 'nonce-NONCE'; style-src 'nonce-NONCE'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'cache-control': 'private, no-store',
} as const;

export const linkPageHeaderBlock = [
  `Content-Type: ${linkPageHeaders['content-type']}`,
  `Referrer-Policy: ${linkPageHeaders['referrer-policy']}`,
  `Content-Security-Policy: ${linkPageHeaders['content-security-policy']}`,
  `X-Content-Type-Options: ${linkPageHeaders['x-content-type-options']}`,
  `Cache-Control: ${linkPageHeaders['cache-control']}`,
].join('\n');
