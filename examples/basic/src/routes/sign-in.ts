// Sign-in, the session list and sign-out. A login answers with a session, or,
// for an account with a second factor, a challenge that
// `POST /api/login/second-factor` (routes/two-factor.ts) finishes.
import { failure, noSession, send, str } from '../http';
import type { App, Route } from '../types';

export function signInRoutes({ auth, users, csrf }: App): Route[] {
  return [
    {
      method: 'POST',
      path: '/api/login',
      handler: async ({ req, res, body, meta }) => {
        const result = await auth.login({
          email: str(body['email']),
          password: str(body['password']),
          rememberMe: body['rememberMe'] === true,
          deviceToken: auth.readDeviceToken(req.headers.cookie),
          meta,
        });

        if (!result.ok) return failure(res, result);

        if (result.value.kind === 'challenge') {
          return send(res, 200, {
            challenge: result.value.challenge,
            methods: result.value.methods,
          });
        }

        const issued = result.value.session;

        return csrf.signedIn(res, issued.cookie, issued.session, {}, [issued.deviceCookie]);
      },
    },

    {
      method: 'GET',
      path: '/api/me',
      handler: async ({ res, session }) => {
        if (!session) return noSession(res);

        const user = await users.findById(session.userId);

        if (!user)
          return failure(res, { ok: false, code: 'session_expired', reason: 'user_missing' });

        return send(res, 200, { user });
      },
    },

    {
      method: 'GET',
      path: '/api/sessions',
      handler: async ({ res, session }) => {
        if (!session) return noSession(res);

        return send(res, 200, { sessions: await auth.sessions.list(session) });
      },
    },

    // Signs out one device by the `handle` the session list showed (never a store key).
    {
      method: 'POST',
      path: '/api/sessions/revoke',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.sessions.revoke({ session, handle: str(body['handle']), meta });

        if (!result.ok) return failure(res, result);

        // `result.value.sessionId` is the store key: server-side only.
        return send(res, 200, { revoked: result.value.revoked });
      },
    },

    // Proves the password again: the session is re-issued as fresh, which the
    // sensitive actions (device approval, email change, linking a provider) ask for.
    {
      method: 'POST',
      path: '/api/reauthenticate',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.reauthenticate({
          session,
          password: str(body['password']),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return csrf.signedIn(res, result.value.cookie, result.value.session);
      },
    },

    {
      method: 'POST',
      path: '/api/logout',
      handler: async ({ res, sessionToken, meta }) => {
        const { cookie } = await auth.logout({ token: sessionToken, meta });
        // Signed out again: a fresh pre-session id, and a token bound to it.
        const fresh = csrf.newPreSession();
        const token = csrf.cookie(csrf.binding(null, fresh.id) ?? '');

        return send(res, 200, { csrfToken: token.token }, [cookie, fresh.spec, token.spec]);
      },
    },
  ];
}
