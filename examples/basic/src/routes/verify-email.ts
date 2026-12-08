// Verifying the address, by code or by link. The core runs one kind per app
// (`emailVerification.kind`, set from `AppOptions.emailVerification`): the code
// route answers in the default mode, the link routes in `link` mode.
//
// The link's token sits in the URL fragment. Opening the link (a GET) only
// renders a page with a button; the token is spent by the POST the button
// sends, so a mail scanner that fetches the link spends nothing.
import { failure, noSession, send, sendPage, str } from '../http';
import { renderPage, type PageSpec } from '../pages';
import type { App, Route } from '../types';

const VERIFY_PAGE: PageSpec = {
  title: 'Verify your email address',
  intro: 'Press the button to confirm this address. You must be signed in to the account.',
  fields: [],
  actions: [{ label: 'Verify my address', endpoint: '/api/verify-email/link', fields: [] }],
  done: 'Your address is verified.',
};

export function verifyEmailRoutes({ auth, csrf }: App): Route[] {
  return [
    // Code mode: the 8-digit code from the mail, typed by the signed-in user.
    {
      method: 'POST',
      path: '/api/verify-email',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.verifyEmailCode({ session, code: str(body['code']), meta });

        if (!result.ok) return failure(res, result);
        if (!result.value.session) return send(res, 200, { verified: true });

        const issued = result.value.session;

        return csrf.signedIn(res, issued.cookie, issued.session, { verified: true }, [
          issued.deviceCookie,
        ]);
      },
    },

    // A new mail for a signed-in user whose address is not verified yet.
    {
      method: 'POST',
      path: '/api/verify-email/request',
      handler: async ({ res, session, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.requestEmailVerification({ session, meta });

        return result.ok ? send(res, 202, { status: 'check-your-email' }) : failure(res, result);
      },
    },

    // Link mode, step 1: the page the mailed link opens. A GET never spends the token.
    {
      method: 'GET',
      path: '/verify-email',
      handler: ({ res }) => sendPage(res, (nonce) => renderPage(VERIFY_PAGE, nonce)),
    },

    // Link mode, step 2: the button's POST spends the token. Without a session
    // of the same account the link stays unspent (the default).
    {
      method: 'POST',
      path: '/api/verify-email/link',
      handler: async ({ res, session, body, meta }) => {
        const result = await auth.verifyEmailLink({ token: str(body['token']), session, meta });

        if (!result.ok) return failure(res, result);
        if (!result.value.session) return send(res, 200, { verified: true });

        const issued = result.value.session;

        return csrf.signedIn(res, issued.cookie, issued.session, { verified: true }, [
          issued.deviceCookie,
        ]);
      },
    },
  ];
}
