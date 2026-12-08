// CSRF in three layers, for every unsafe request: the Origin must be the app's
// own, Sec-Fetch-Site must say same-origin whenever the browser sends it, and
// a signed double-submit token (cookie plus X-CSRF-Token header) must be bound
// to the current session or, before sign-in, to a random per-browser
// pre-session id.
import { randomBytes } from 'node:crypto';
import type { ServerResponse } from 'node:http';
import {
  createCsrfToken,
  verifyCsrfToken,
  verifyFetchSite,
  verifyRequestOrigin,
  type CookieSpec,
  type StoredSession,
} from '@noctcore/auth';
import { header, send } from './http';
import type { App, RequestContext, Route } from './types';

const PRE_SESSION = /^[0-9a-f]{32}$/u;

export function createCsrf(options: {
  readonly origin: string;
  readonly csrfSecret: string;
  readonly secureCookies: boolean;
}) {
  const secret = new TextEncoder().encode(options.csrfSecret);
  const cookieName = options.secureCookies ? '__Host-csrf' : 'csrf';
  const preSessionCookieName = options.secureCookies ? '__Host-presession' : 'presession';

  /** The browser's pre-session id, when its cookie is well formed. */
  function preSessionOf(cookies: ReadonlyMap<string, string>): string | null {
    const value = cookies.get(preSessionCookieName);

    return value && PRE_SESSION.test(value) ? value : null;
  }

  /** A random id per logged-out browser, so a CSRF token minted in one browser fails in every other. */
  function newPreSession(): { id: string; spec: CookieSpec } {
    const id = randomBytes(16).toString('hex');

    return {
      id,
      spec: {
        name: preSessionCookieName,
        value: id,
        attributes: { httpOnly: true, secure: options.secureCookies, sameSite: 'lax', path: '/' },
      },
    };
  }

  /** Signed in: bound to the session. Signed out: bound to the browser's pre-session id. */
  function binding(
    session: StoredSession<unknown> | null,
    preSession: string | null,
  ): string | null {
    if (session) return `session:${session.id}`;

    return preSession ? `pre:${preSession}` : null;
  }

  function cookie(bound: string): { spec: CookieSpec; token: string } {
    const token = createCsrfToken(secret, bound);

    return {
      token,
      spec: {
        name: cookieName,
        value: token,
        // Readable by the page, which echoes it in the X-CSRF-Token header.
        attributes: { httpOnly: false, secure: options.secureCookies, sameSite: 'lax', path: '/' },
      },
    };
  }

  /** True when an unsafe request passes all three layers. */
  function allows(rc: Omit<RequestContext, 'body'>): boolean {
    const secFetchSite = rc.req.headers['sec-fetch-site'];

    const originOk = verifyRequestOrigin({
      method: rc.method,
      origin: rc.req.headers.origin,
      allowedOrigins: [options.origin],
    });

    const siteOk =
      secFetchSite === undefined ||
      verifyFetchSite({ method: rc.method, secFetchSite: String(secFetchSite) });

    const bound = binding(rc.session, preSessionOf(rc.cookies));

    const tokenOk =
      bound !== null &&
      verifyCsrfToken({
        cookieToken: rc.cookies.get(cookieName),
        headerToken: header(rc.req, 'x-csrf-token'),
        binding: bound,
        secrets: [secret],
      });

    return originOk && siteOk && tokenOk;
  }

  /** A new session means a new CSRF binding: answer with the session cookie, the new token and any extra cookies. */
  function signedIn(
    res: ServerResponse,
    sessionCookie: CookieSpec,
    session: StoredSession<unknown>,
    extra: object = {},
    more: CookieSpec[] = [],
  ) {
    const csrf = cookie(binding(session, null) ?? '');

    return send(res, 200, { ...extra, csrfToken: csrf.token }, [sessionCookie, csrf.spec, ...more]);
  }

  return {
    preSessionOf,
    newPreSession,
    binding,
    cookie,
    allows,
    signedIn,
    /** For the redirect that ends a provider sign-in. */
    cookieFor: (session: StoredSession<unknown>) => cookie(binding(session, null) ?? '').spec,
  };
}

export type Csrf = ReturnType<typeof createCsrf>;

/** `GET /api/csrf`: a token (cookie and body) for the current session or pre-session. */
export function csrfRoutes({ csrf }: App): Route[] {
  return [
    {
      method: 'GET',
      path: '/api/csrf',
      handler: ({ res, session, cookies }) => {
        const preSession = csrf.preSessionOf(cookies);
        const fresh = session || preSession ? null : csrf.newPreSession();
        const token = csrf.cookie(csrf.binding(session, preSession ?? fresh?.id ?? null) ?? '');

        return send(
          res,
          200,
          { csrfToken: token.token },
          fresh ? [fresh.spec, token.spec] : [token.spec],
        );
      },
    },
  ];
}
