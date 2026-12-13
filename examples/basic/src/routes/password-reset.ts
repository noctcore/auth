// Password reset: ask for a link, open the page it points to, set the new
// password. The mailed link is `<origin>/reset-password#<token>` (set in
// `urls.resetPassword`, src/auth.ts): the token is in the fragment, so no
// server, access log or Referer header ever sees it, and the page sets
// `Referrer-Policy: no-referrer` as well. Applying the reset ends every
// session of the account. An account with a second factor must send a code.
import { failure, send, sendPage, str } from '../http';
import { renderPage } from '../pages';
import type { App, Route } from '../types';
import { LINK_TOKEN_KEY, PASSWORD_FIELD, RESET_PAGE, SECOND_FACTOR_FIELD } from './link-pages';

export { RESET_PAGE };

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
        const secondFactor = str(body[SECOND_FACTOR_FIELD]);

        const result = await auth.resetPassword({
          token: str(body[LINK_TOKEN_KEY]),
          password: str(body[PASSWORD_FIELD]),
          ...(secondFactor ? { secondFactor } : {}),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return send(res, 200, { reset: true });
      },
    },
  ];
}
