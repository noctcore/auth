// Password reset: ask for a link, open the page it points to, set the new
// password. The mailed link is `<origin>/reset-password#<token>` (set in
// `urls.resetPassword`, src/auth.ts): the token is in the fragment, so no
// server, access log or Referer header ever sees it, and the page sets
// `Referrer-Policy: no-referrer` as well. Applying the reset ends every
// session of the account. An account with a second factor must send a code.
import { failure, send, sendPage, str } from '../http';
import { renderPage, type PageSpec } from '../pages';
import type { App, Route } from '../types';

const RESET_PAGE: PageSpec = {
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
};

export function passwordResetRoutes({ auth }: App): Route[] {
  return [
    // The same answer whether or not the address has an account.
    {
      method: 'POST',
      path: '/api/password/forgot',
      handler: async ({ res, body, meta }) => {
        const result = await auth.requestPasswordReset({ email: str(body['email']), meta });

        if (!result.ok) return failure(res, result);

        return send(res, 202, { status: 'check-your-email' });
      },
    },

    // The page behind the link. A GET spends nothing: the token is read in the
    // browser and posted from the button.
    {
      method: 'GET',
      path: '/reset-password',
      handler: ({ res }) => sendPage(res, (nonce) => renderPage(RESET_PAGE, nonce)),
    },

    {
      method: 'POST',
      path: '/api/password/reset',
      handler: async ({ res, body, meta }) => {
        const secondFactor = str(body['second_factor']);

        const result = await auth.resetPassword({
          token: str(body['token']),
          password: str(body['password']),
          ...(secondFactor ? { secondFactor } : {}),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return send(res, 200, { reset: true });
      },
    },
  ];
}
