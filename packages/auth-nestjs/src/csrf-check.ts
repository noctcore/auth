/**
 * Cross-site request forgery, judged once per request, by whichever of
 * `csrfGate` (in front of the body parsers) and `CsrfMiddleware` (after them)
 * sees the request first.
 *
 * For every unsafe method on a route that is not exempt, the core's verdict
 * (`csrfRequestAllowed`) must pass, and it runs three checks: the `Origin`
 * is on the allowlist and `Sec-Fetch-Site` says `same-origin` whenever the
 * browser sends it, or `cross-site` from an origin on `crossSiteOrigins`
 * (both in `csrfOriginAllowed`, a missing Origin refused), and the
 * double-submit token matches its cookie and is bound to this session or
 * pre-session (`verifyCsrfToken`). The cookies set here take the session
 * cookie's `SameSite` for the request's `Origin`.
 *
 * A refusal is answered here, with 403 and one fixed body, instead of
 * `next(err)`: an error handed on could reach a filter that echoes its
 * message, and the answer must not say which check failed. A refused request
 * is never handed on, so nothing after the caller (a body parser included)
 * reads it.
 *
 * Safe methods skip the CSRF check but never the session check (that is the
 * guard's job). On a safe request this hands out what the page needs to make
 * unsafe ones: a pre-session id when the browser has no session and no id
 * yet, and a CSRF cookie bound to the current binding. Both happen only after
 * the exempt check, so an exempt route never mints anything. The token the
 * response sets or keeps is recorded for the request, so
 * `SessionCookies.csrfToken` can return it to a client that cannot read the
 * cookie (a desktop shell on its own scheme, a web app on another origin).
 *
 * A request this already let through is marked (`markCsrfPassed`, keyed by
 * the request object itself, which no client can name, with the method it was
 * judged under) and handed on untouched the second time, so a request with the
 * gate and the middleware in its path is checked once and handed one token.
 * A request let through as a safe method that a middleware between the two
 * rewrote to an unsafe one (a method override) is not passed: it is judged
 * again, in full, and the guard refuses it if nothing judged it.
 *
 * The verdict and the handout are the core's (`csrfRequestAllowed`,
 * `handOutCsrfToken`), the same functions auth-trpc calls, so an app that
 * mounts both adapters applies one rule to one cookie. This file decides
 * only which requests are judged and how a refusal is answered.
 *
 * Guide: Learn, "CSRF".
 */
import {
  csrfRequestAllowed,
  enforceNoStore,
  handOutCsrfToken,
  isSafeMethod,
  readCsrfCookies,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';
import {
  appendCookie,
  blankSessionCookie,
  csrfPassed,
  forgetCsrfToken,
  handCsrfToken,
  header,
  markCsrfPassed,
  noStoreForSession,
  pathOf,
  rawRequest,
  rawResponse,
  sameSiteFor,
  sessionState,
  type RawRequest,
  type RawResponse,
} from './request';

const FORBIDDEN = JSON.stringify({ error: { code: 'forbidden' } });
const INTERNAL = JSON.stringify({ error: { code: 'internal' } });

function send(res: RawResponse, status: number, body: string): void {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  enforceNoStore(res);
  res.end(body);
}

/**
 * Judges one request: hands it on (marked) when it may go on, answers it
 * itself when it may not. Never rejects and never calls `next` with an error.
 */
export async function judgeCsrf(
  options: ResolvedOptions,
  request: unknown,
  response: unknown,
  next: () => void,
): Promise<void> {
  const req = rawRequest(request);
  const res = rawResponse(response);

  if (csrfPassed(req)) return next();

  if (isExempt(options, pathOf(req))) {
    markCsrfPassed(req);

    return next();
  }

  try {
    if (!(await check(options, req, res))) return send(res, 403, FORBIDDEN);

    markCsrfPassed(req, true);
    next();
  } catch (error) {
    // Only the error's name: a store error can carry the session key.
    options.auth.context.logger.error('CSRF middleware could not check the request', {
      error: error instanceof Error ? error.name : typeof error,
    });

    send(res, 500, INTERNAL);
  }
}

function isExempt(options: ResolvedOptions, path: string): boolean {
  return options.csrf.exempt.some((rule) =>
    typeof rule === 'string' ? rule === path : rule.test(path),
  );
}

/** True when the request may go on. Sets the cookies a safe request should carry back. */
async function check(
  options: ResolvedOptions,
  req: RawRequest,
  res: RawResponse,
): Promise<boolean> {
  const { csrf } = options;
  const state = await sessionState(req, options);
  const cookies = readCsrfCookies(csrf, header(req, 'cookie'));
  // Every cookie set here travels with the session cookie, so takes its SameSite.
  const sameSite = sameSiteFor(req, options);

  noStoreForSession(res, state);

  // A token the core refused for good is cleared, so the browser stops
  // sending it. One another request may still be adopting is kept.
  if (state.clearCookie) appendCookie(res, blankSessionCookie(options, sameSite));

  if (!isSafeMethod(req.method ?? 'GET')) {
    // A safe verdict's token is not this request's to hand out any more.
    forgetCsrfToken(req);

    return csrfRequestAllowed(csrf, {
      session: state.session,
      cookies,
      origin: header(req, 'origin'),
      secFetchSite: header(req, 'sec-fetch-site'),
      headerToken: header(req, csrf.headerName),
    });
  }

  const handout = handOutCsrfToken(options, { session: state.session, cookies, sameSite });

  for (const cookie of handout.cookies) appendCookie(res, cookie);

  handCsrfToken(req, handout.token);

  return true;
}
