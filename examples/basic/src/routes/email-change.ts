// Changing the account's address, through the core's email-change flow:
//   POST /api/email/change          { new_email, second_factor? }  signed in, fresh
//   POST /api/email/change/confirm  { code }                       the code mailed to the NEW address
//   GET  /revert-email-change       the page the revert link opens (token in the fragment)
//   POST /api/email/change/revert   { token }                      no session
//
// The old address stays the login until the new one is confirmed. When it is,
// every other session ends and the old address gets a mail with a revert link
// (`urls.revertEmailChange`, src/auth.ts) that undoes the change for a while,
// for the owner whose account was taken. Reverting also removes the password,
// so the next step is a password reset to the restored address (`POST /api/password/forgot`).
//
// The request needs a fresh session (`POST /api/reauthenticate` answers
// `fresh_auth_required`'s retry) and, for an account with a second factor, a
// code in `second_factor` or a step-up the session holds.
import { failure, send, sendPage, str, noSession } from '../http';
import { renderPage, type PageSpec } from '../pages';
import type { App, Route } from '../types';

const REVERT_PAGE: PageSpec = {
  title: 'Undo the email change',
  intro:
    'If you did not change your address, press the button. Your old address comes back and the password is removed, so reset it next.',
  fields: [],
  actions: [{ label: 'Undo the change', endpoint: '/api/email/change/revert', fields: [] }],
  done: 'The change is undone and the password is removed. Ask for a password reset for this address.',
};

export function emailChangeRoutes({ auth, csrf }: App): Route[] {
  return [
    // The same answer whether or not the new address already has an account.
    {
      method: 'POST',
      path: '/api/email/change',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const secondFactor = str(body['second_factor']);

        const result = await auth.requestEmailChange({
          session,
          newEmail: str(body['new_email']),
          ...(secondFactor ? { secondFactor } : {}),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return send(res, 202, { expiresAt: result.value.expiresAt });
      },
    },

    {
      method: 'POST',
      path: '/api/email/change/confirm',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.confirmEmailChangeCode({
          session,
          code: str(body['code']),
          meta,
        });

        if (!result.ok) return failure(res, result);

        // Every other session was signed out; this one is re-issued, so it gets a new CSRF binding.
        const issued = result.value.session;

        return csrf.signedIn(res, issued.cookie, issued.session, { changed: true }, [
          issued.deviceCookie,
        ]);
      },
    },

    // A GET spends nothing: the token is read in the browser and posted from the button.
    {
      method: 'GET',
      path: '/revert-email-change',
      handler: ({ res }) => sendPage(res, (nonce) => renderPage(REVERT_PAGE, nonce)),
    },

    {
      method: 'POST',
      path: '/api/email/change/revert',
      handler: async ({ res, body, meta }) => {
        const result = await auth.revertEmailChange({ token: str(body['token']), meta });

        if (!result.ok) return failure(res, result);

        return send(res, 200, { reverted: true, next: 'POST /api/password/forgot' });
      },
    },
  ];
}
