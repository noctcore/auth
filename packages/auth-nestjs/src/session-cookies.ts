/**
 * Writing a new or ended session onto the response, with the CSRF token that
 * goes with it.
 *
 * A session change is a binding change: the CSRF token of the old session (or
 * of the pre-session) stops verifying the moment the new session cookie
 * lands. So every cookie written here comes with a fresh CSRF cookie bound to
 * the new state, and the token is returned for the response body as well, so
 * the page can make its next unsafe request without another round trip.
 * Rotation (sign-in, re-authentication, a password change, revoking the other
 * sessions, verifying an address) all goes through `set`.
 *
 * A client that cannot read the API's cookies (a desktop shell on its own
 * scheme, a web app on another origin than the API) reads the current token
 * from a safe request with `csrfToken`. That grants nothing a cross-site page
 * could use: the token stays bound to the session or pre-session and the
 * cookie is still required next to it, and an unsafe request from an origin
 * outside the allowlist is refused on its `Origin` and `Sec-Fetch-Site`,
 * whatever the token. This library configures no CORS, and a
 * permissive `cors({ origin: true, credentials: true })` does not change that.
 */
import { HttpException, Inject, Injectable } from '@nestjs/common';
import {
  AuthConfigError,
  bindCsrfToSession,
  startCsrfPreSession,
  type IssuedSession,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';
import {
  appendCookie,
  blankSessionCookie,
  csrfRewrittenToSafe,
  handedCsrfToken,
  principalOf,
  rawRequest,
  rawResponse,
  requestMeta,
  sameSiteFor,
} from './request';
import { AUTH_OPTIONS } from './tokens';

@Injectable()
export class SessionCookies {
  constructor(@Inject(AUTH_OPTIONS) private readonly options: ResolvedOptions) {}

  /**
   * Sets an issued session's cookie and its trusted-device cookie, plus a
   * CSRF cookie bound to it. Pass the response from `@Res({ passthrough: true })`.
   */
  set(
    response: unknown,
    issued: Pick<IssuedSession<unknown>, 'cookie' | 'deviceCookie' | 'session'>,
  ): {
    csrfToken: string;
  } {
    const res = rawResponse(response);

    // The CSRF cookie goes wherever the session cookie goes.
    const csrf = bindCsrfToSession(this.options, issued.session, issued.cookie.attributes.sameSite);

    appendCookie(res, issued.cookie);
    appendCookie(res, issued.deviceCookie);
    appendCookie(res, csrf.cookie);

    return { csrfToken: csrf.token };
  }

  /**
   * The CSRF token for the request's session or pre-session, for a client
   * that cannot read the `csrf` cookie: call it from a `@Public()` GET route
   * (such as `GET /csrf-token`) and return the result. It is exactly the
   * token `CsrfMiddleware` set or kept as the cookie on this response,
   * minting the pre-session and the cookie when missing, as on any safe
   * request. The response is marked `Cache-Control: no-store`, which keeps
   * it out of HTTP caches but not out of a cache inside the app: keep the
   * route out of Nest's `CacheInterceptor` (no `@CacheKey`/`@CacheTTL` on it,
   * and skip it in `trackBy` when the interceptor is global through
   * `APP_INTERCEPTOR`) and any other response cache, or every caller gets
   * the first caller's token. An interceptor or middleware of yours that
   * sets `Cache-Control` after the handler replaces the `no-store`: keep it
   * off this route too. Throws an `AuthConfigError` on a request the
   * middleware handed no token: an exempt path (which mints nothing) or an
   * unsafe method. A request that passed the unsafe check and was then
   * rewritten to GET by a method override is answered 403, like a refusal, and gets no token.
   */
  csrfToken(request: unknown, response: unknown): { csrfToken: string } {
    const req = rawRequest(request);
    const token = handedCsrfToken(req);

    // Checked as an unsafe request and rewritten to GET behind the gate (a
    // method override): it passed the unsafe check, so it is not refused
    // as a forgery, but it is no safe request either, and the handout is
    // for those. A refusal like the gate's, not a setup error.
    if (token === undefined && csrfRewrittenToSafe(req)) {
      rawResponse(response).setHeader('cache-control', 'no-store');

      throw new HttpException({ error: { code: 'forbidden' } }, 403);
    }

    if (token === undefined) {
      throw new AuthConfigError(
        'SessionCookies.csrfToken needs a safe request (GET) that CsrfMiddleware checked: ' +
          'the route is on an exempt path or was called with an unsafe method.',
      );
    }

    rawResponse(response).setHeader('cache-control', 'no-store');

    return { csrfToken: token };
  }

  /**
   * Signs the request's session out through the core (`auth.logout`), clears
   * its cookie, and starts a fresh pre-session with a CSRF token bound to it.
   *
   * The cookies are cleared even when `auth.logout` throws (the core could
   * neither delete the session nor fence it): the browser stops sending the
   * token and the session's CSRF token, and the error is then rethrown, so
   * Nest answers it as any other failure (a 500 by default).
   */
  async signOut(request: unknown, response: unknown): Promise<{ csrfToken: string }> {
    const req = rawRequest(request);
    const res = rawResponse(response);
    const principal = principalOf(req);

    const token = principal
      ? principal.token
      : this.options.auth.readSessionToken(req.headers.cookie);

    const meta = principal?.meta ?? requestMeta(req, this.options);
    const sameSite = sameSiteFor(req, this.options);

    const ended = await this.options.auth.logout({ token, meta }).then(
      ({ cookie }) => ({ cookie, failure: null }),
      (error: unknown) => ({
        cookie: blankSessionCookie(this.options, sameSite),
        failure: { error },
      }),
    );

    const fresh = startCsrfPreSession(this.options, sameSite);

    appendCookie(res, ended.cookie);

    for (const next of fresh.cookies) appendCookie(res, next);

    if (ended.failure) throw ended.failure.error;

    return { csrfToken: fresh.token };
  }
}
