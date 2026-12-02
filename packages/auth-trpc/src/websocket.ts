/**
 * Keeps a page on another origin from opening a WebSocket to the API with the
 * user's cookies and reading what it answers (cross-site WebSocket hijacking).
 *
 * A WebSocket has no CORS: the browser sends the cookies with the upgrade
 * whatever page opened it, and that page reads every message. Over HTTP the
 * CSRF checks guard only mutations, because a cross-origin page cannot read a
 * query's answer; over a socket it can, so the check guards the connection
 * itself.
 *
 * - The upgrade passes the core's `Origin` allowlist and its `Sec-Fetch-Site`
 *   check, the same two functions the HTTP path's CSRF verdict
 *   (`csrfRequestAllowed`) runs, with the same settings (`allowedOrigins`,
 *   `crossSiteOrigins`, `allowSameSite`). The double-submit token is the one
 *   check left out: a browser WebSocket cannot send a header, and every
 *   browser sends `Origin` on the upgrade, so the allowlist decides.
 * - A missing `Origin` is refused unless `webSocket.allowMissingOrigin` is
 *   set: no browser sends an upgrade without one, so it is a native client.
 *   `Origin: null` is a browser (a sandboxed iframe, a file: page) and is
 *   always refused.
 * - It runs before anything reads the session, for a first visit with no
 *   cookies too, and a refusal ends the connection before any call runs
 *   (tRPC answers the context error and closes the socket).
 */
import { fail, verifyFetchSite, verifyRequestOrigin } from '@noctcore/auth';
import { toTRPCError } from './errors';
import type { ResolvedOptions } from './options';
import type { HttpRequest } from './request';

/** Whether a WebSocket upgrade may open a connection, by the HTTP path's CSRF settings. */
export function upgradeAllowed(
  options: Pick<ResolvedOptions, 'csrf' | 'webSocket'>,
  request: Pick<HttpRequest, 'header'>,
): boolean {
  const { csrf } = options;
  const origin = request.header('origin');
  const secFetchSite = request.header('sec-fetch-site');
  // Judged once, as an unsafe request, whatever each call on the connection
  // says it is, so no call rides a verdict given to a safer method.
  const method = 'POST';

  const fetchSiteOk = verifyFetchSite({
    method,
    secFetchSite,
    allowSameSite: csrf.allowSameSite,
    origin,
    crossSiteOrigins: csrf.crossSiteOrigins,
  });

  // A client that sends no fetch metadata (an old browser, a native client)
  // is still held to the Origin rule, as over HTTP.
  const siteOk = fetchSiteOk || secFetchSite === undefined;

  // Only an absent header counts as missing. `Origin: null` comes from a
  // browser (a sandboxed iframe, a file: page) and the allowlist refuses it.
  if (origin === undefined) return options.webSocket.allowMissingOrigin && siteOk;

  return verifyRequestOrigin({ method, origin, allowedOrigins: csrf.allowedOrigins }) && siteOk;
}

/** Refuses the connection with `forbidden` when its upgrade fails the check. */
export function refuseUpgrade(
  options: Pick<ResolvedOptions, 'csrf' | 'webSocket'>,
  request: Pick<HttpRequest, 'header'>,
): void {
  if (!upgradeAllowed(options, request)) throw toTRPCError(fail('forbidden', 'csrf'));
}
