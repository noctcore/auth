/**
 * Cross-site request forgery, as the adapter judges it. The verdict and the
 * handout are the core's (`csrfRequestAllowed`, `csrfOriginAllowed`,
 * `handOutCsrfToken`), the same functions auth-nestjs and auth-trpc call, so
 * an app that mounts several adapters applies one rule to one cookie. This
 * file decides only where the token is read from and which binding a request
 * has (`csrfBinding`).
 *
 * - `token` (the default): the `Origin` is on the allowlist, `Sec-Fetch-Site`
 *   says `same-origin` whenever the browser sends it, and the double-submit
 *   token (the CSRF header on a Route Handler, a form field on a Server
 *   Action) matches its cookie and is bound to this session or pre-session.
 * - `origin`: the first two checks only, for a Server Action called with
 *   plain arguments (no form to carry the token) or a JSON route a native
 *   client calls. Next.js runs its own Origin-against-Host check on Server
 *   Actions as well; this one adds the allowlist and the fetch metadata.
 *
 * Guide: Learn, "CSRF".
 */
import {
  csrfOriginAllowed,
  csrfRequestAllowed,
  handOutCsrfToken,
  readCsrfCookies,
  resolveSameSite,
  type CsrfHandout,
  type SameSite,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';
import type { RequestView } from './scope';
import { csrfBinding } from './state';

/** How an unsafe request proves it came from the app. */
export type CsrfMode = 'token' | 'origin';

/** The session cookie's `SameSite` for this request's `Origin`, for every cookie set next to it. */
export function sameSiteFor(
  scope: Pick<RequestView, 'header'>,
  options: ResolvedOptions,
): SameSite {
  return resolveSameSite(options.cookie, scope.header('origin'));
}

/** True when an unsafe request may go on. `token` is the token the request echoed, if any. */
export function csrfAllowed(
  scope: RequestView,
  options: ResolvedOptions,
  input: {
    /** `token` unless `origin`: anything else gets the full check. */
    readonly mode: CsrfMode | undefined;
    readonly sessionToken: string | null;
    readonly token: unknown;
  },
): boolean {
  const { csrf } = options;
  const origin = scope.header('origin');
  const secFetchSite = scope.header('sec-fetch-site');

  if (input.mode === 'origin') return csrfOriginAllowed(csrf, { origin, secFetchSite });

  return csrfRequestAllowed(csrf, {
    session: csrfBinding(input.sessionToken),
    cookies: readCsrfCookies(csrf, scope.cookieHeader),
    origin,
    secFetchSite,
    headerToken: typeof input.token === 'string' ? input.token : undefined,
  });
}

/**
 * What a safe request hands out so the page can make unsafe ones: a
 * pre-session id when the browser has neither a session nor one yet, and a
 * CSRF cookie bound to the request's binding. A cookie that already verifies
 * under the current secret is kept (no cookie set). `sessionToken` defaults
 * to the request's session cookie.
 */
export function handOut(
  scope: RequestView,
  options: ResolvedOptions,
  sessionToken: string | null = options.auth.readSessionToken(scope.cookieHeader),
): CsrfHandout {
  return handOutCsrfToken(options, {
    session: csrfBinding(sessionToken),
    cookies: readCsrfCookies(options.csrf, scope.cookieHeader),
    sameSite: sameSiteFor(scope, options),
  });
}

/** The token a Server Action call carries: the CSRF field of the first `FormData` argument. */
export function formToken(args: readonly unknown[], fieldName: string): unknown {
  const form = args.find((arg): arg is FormData => arg instanceof FormData);

  return form?.get(fieldName);
}
