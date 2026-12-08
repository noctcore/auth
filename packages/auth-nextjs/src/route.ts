/**
 * Route Handlers, wrapped so the checks run on every request, whether or not
 * the proxy saw it first.
 *
 * - An unsafe method (anything but GET, HEAD and OPTIONS) passes the CSRF
 *   check first (`csrf.ts`): the Origin allowlist, `Sec-Fetch-Site`, and the
 *   double-submit token from the CSRF header unless the route opted out with
 *   `csrf: 'origin'`. A refusal is a 403 with one fixed body.
 * - A safe method hands out what the page needs for unsafe ones (a
 *   pre-session id when there is no session and none yet, and a CSRF cookie
 *   bound to the request's binding), as the other adapters do.
 * - Then the session and the guards, as on a Server Action: 401
 *   `session_expired` without a session, 403 with the guard's code, 500
 *   `internal` (logged by the error's name only) on a store failure, and on
 *   a `signOut` that failed after clearing the cookies (the handler's own
 *   other errors pass through).
 *
 * Every response the wrapper returns, the handler's included, is marked
 * `Cache-Control: private, no-store` (the core's `markNoStore`), so an
 * authenticated answer is never kept by a shared cache and handed to another
 * user. The library's header wins: a `Cache-Control` the handler set is
 * replaced, and the cache headers a CDN reads before it (`CDN-Cache-Control`,
 * `Surrogate-Control` and the others `isCacheHeader` names) are dropped. A
 * response that may be cached belongs in a route that is not wrapped.
 */
import {
  isSafeMethod,
  markNoStore,
  serializeCookie,
  type AuthUser,
  type CookieSpec,
} from '@noctcore/auth';
import {
  answersFailedSignOut,
  assertEntryOptions,
  checkEntry,
  clearRefusedCookie,
  entryContext,
  type EntryContext,
  type EntryOptions,
  type SessionMode,
} from './action';
import { handOut } from './csrf';
import type { ResolvedOptions } from './options';
import { fromRequest } from './scope';
import type { RefusalCode } from './state';

const STATUS: Record<RefusalCode, number> = {
  session_expired: 401,
  forbidden: 403,
  fresh_auth_required: 403,
  two_factor_enrollment_required: 403,
  internal: 500,
};

/** The handler's response (or the refusal) with the cookies set and caching turned off, over the handler's own cache headers. */
function finish(response: Response, cookies: readonly CookieSpec[]): Response {
  const headers = new Headers(response.headers);

  markNoStore(headers);

  for (const cookie of cookies) headers.append('set-cookie', serializeCookie(cookie));

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function refusal(code: RefusalCode): Response {
  return Response.json({ error: { code } }, { status: STATUS[code] });
}

export function createRoute<U extends AuthUser, A>(options: ResolvedOptions) {
  return function route<C, const O extends EntryOptions | undefined = undefined>(
    handler: (
      request: Request,
      context: EntryContext<U, SessionMode<O>, A>,
      segment: C,
    ) => Response | Promise<Response>,
    entry?: O,
  ): (request: Request, segment: C) => Promise<Response> {
    const checks: EntryOptions = entry ?? {};

    assertEntryOptions(checks, options);

    return async (request, segment) => {
      const scope = fromRequest(request);
      const safe = isSafeMethod(request.method);
      const token = scope.header(options.csrf.headerName);
      const checked = await checkEntry<U, A>(scope, options, checks, token, safe);

      clearRefusedCookie(scope, options, checked.state);

      if (!checked.ok) return finish(refusal(checked.refusal.code), scope.written);

      if (safe) {
        // A session cookie cleared above no longer binds: hand out as signed out.
        const handout = handOut(scope, options, checked.state.clearCookie ? null : undefined);

        for (const cookie of handout.cookies) scope.setCookie(cookie);
      }

      const context = entryContext(scope, options, checked.state, checked.signedIn) as EntryContext<
        U,
        SessionMode<O>,
        A
      >;

      let response: Response;

      try {
        response = await handler(request, context, segment);
      } catch (error) {
        if (!answersFailedSignOut(options, checked.state, error)) throw error;

        response = refusal('internal');
      }

      return finish(response, scope.written);
    };
  };
}
