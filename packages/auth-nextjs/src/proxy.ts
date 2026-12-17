/**
 * The proxy (Next.js 16's name for middleware): a presence check and a
 * redirect, never the security check.
 *
 * The proxy runs before routing and can be skipped: by a matcher that misses
 * a path, by a deployment that does not run it, by the next bypass bug in
 * Next.js itself (CVE-2025-29927 let a header skip middleware entirely). So
 * it reads no store and decides nothing about who may see what: it only
 * sends a browser with no session cookie on a protected path to the sign-in
 * page, and hands out the pre-session and the CSRF cookie a page needs to
 * render its forms. Every page, action and route still checks the session
 * itself (`requireSession`, `action`, `route`).
 *
 * The handout runs on safe methods only (a Server Action POST passes through
 * the proxy too, and a token replaced under it would fail its own check). The
 * cookies are set on the response and also forwarded on the request, so the
 * page rendered for this very request (a first visit) can read the token.
 *
 * A response that hands out cookies, and the redirect, are marked
 * `Cache-Control: private, no-store` (the core's `markNoStore`). The proxy
 * returns the response object to your code: a `Cache-Control` your own proxy
 * sets on it afterwards is yours, and the adapter cannot take it back, so do
 * not set one on a response that carries `Set-Cookie`.
 */
import { NextResponse, type NextRequest } from 'next/server.js';
import {
  AuthConfigError,
  isSafeMethod,
  markNoStore,
  serializeCookie,
  type CookieSpec,
} from '@noctcore/auth';
import { handOut } from './csrf';
import type { ResolvedOptions } from './options';
import { hasControlOrSpace, sameOriginLocation } from './same-origin';

export interface PresenceProxyOptions {
  /**
   * Paths that send a browser without a session cookie to `signIn`. A string
   * matches the path and everything under it (`/account` matches
   * `/account/sessions`, not `/accounts`); a RegExp (without the g or y flag)
   * is tested against the path. Only a convenience for the user: the page
   * itself still checks.
   */
  readonly protect: readonly (string | RegExp)[];
  /** Where to send them: a path on this site, such as `/login`. */
  readonly signIn: string;
}

/**
 * A Next.js proxy function, as `proxy.ts` exports it. Call it directly for
 * the standard pass-through, or call `forward(request, headers)` to add extra
 * request headers (such as a per-request nonce CSP) without touching the
 * request body.
 */
export interface PresenceProxy {
  (request: NextRequest): NextResponse;
  /**
   * Runs the proxy and adds `requestHeaders` to the forwarded request (for
   * example a per-request `content-security-policy` carrying a fresh nonce
   * for Next.js to read while rendering). Never reads or clones the request
   * body, leaves redirects and `Set-Cookie` answers unchanged, and throws
   * `AuthConfigError` for any name on the denylist (case-insensitive):
   * `cookie`, `origin`, `sec-fetch-site`, `host`, `authorization`,
   * `forwarded`, `x-real-ip`, `user-agent`, `next-action`, `rsc`, `next-url`,
   * `next-hmr-refresh`, `transfer-encoding`, `connection`, `upgrade`,
   * Next.js 16's `INTERNAL_HEADERS` (`x-middleware-rewrite`,
   * `x-middleware-redirect`, `x-middleware-set-cookie`, `x-middleware-skip`,
   * `x-middleware-override-headers`, `x-middleware-next`,
   * `x-now-route-matches`, `x-matched-path`, `x-nextjs-data`,
   * `x-next-internal-go-token`, `x-nextjs-switchyard-connection`,
   * `x-next-resume-state-length`, `next-resume`), the prefixes
   * `x-forwarded-*`, `x-middleware-*`, `next-router-*` and `content-*`
   * (except `content-security-policy` and
   * `content-security-policy-report-only`), and the configured CSRF header.
   */
  forward(request: NextRequest, requestHeaders: HeadersInit): NextResponse;
}

/**
 * Next.js 16 internal request headers copied from
 * `next/dist/server/lib/server-ipc/utils.js` (`INTERNAL_HEADERS`), kept as
 * plain strings so the adapter never imports Next.js internals.
 */
export const NEXT_INTERNAL_HEADERS = [
  'x-middleware-rewrite',
  'x-middleware-redirect',
  'x-middleware-set-cookie',
  'x-middleware-skip',
  'x-middleware-override-headers',
  'x-middleware-next',
  'x-now-route-matches',
  'x-matched-path',
  'x-nextjs-data',
  'x-next-internal-go-token',
  'x-nextjs-switchyard-connection',
  'x-next-resume-state-length',
  'next-resume',
] as const;

const RESERVED_REQUEST_HEADERS = new Set<string>([
  ...NEXT_INTERNAL_HEADERS,
  'cookie',
  'origin',
  'sec-fetch-site',
  'host',
  'authorization',
  'forwarded',
  'x-real-ip',
  'user-agent',
  'next-action',
  'rsc',
  'next-url',
  'next-hmr-refresh',
  'transfer-encoding',
  'connection',
  'upgrade',
]);

const RESERVED_REQUEST_PREFIXES = ['x-forwarded-', 'x-middleware-', 'next-router-'] as const;

const ALLOWED_CONTENT_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
]);

function isReservedRequestHeader(name: string, csrfHeaderName: string): boolean {
  if (RESERVED_REQUEST_HEADERS.has(name) || name === csrfHeaderName) return true;

  if (RESERVED_REQUEST_PREFIXES.some((prefix) => name.startsWith(prefix))) return true;

  return name.startsWith('content-') && !ALLOWED_CONTENT_HEADERS.has(name);
}

/** Validates caller-supplied extra request headers as `[name, value]` entries. */
function readExtraHeaders(
  input: HeadersInit,
  csrfHeaderName: string,
): readonly (readonly [string, string])[] {
  if (typeof input !== 'object' || input === null)
    throw new AuthConfigError('requestHeaders must be a Headers instance, a record or a pair list');

  let parsed: Headers;

  try {
    parsed = new Headers(input);
  } catch {
    throw new AuthConfigError('requestHeaders contains an invalid header name or value');
  }

  const entries: [string, string][] = [];

  parsed.forEach((value, name) => {
    if (isReservedRequestHeader(name, csrfHeaderName)) {
      throw new AuthConfigError(
        `presenceProxy cannot override the reserved request header "${name}"`,
      );
    }

    entries.push([name, value]);
  });

  return entries;
}

function matches(rules: readonly (string | RegExp)[], path: string): boolean {
  return rules.some((rule) =>
    typeof rule === 'string'
      ? path === rule || path.startsWith(rule.endsWith('/') ? rule : `${rule}/`)
      : rule.test(path),
  );
}

/** The request's `Cookie` header with the handed-out cookies in place of any it carried. */
function forwardedCookies(header: string | null, cookies: readonly CookieSpec[]): string {
  const names = new Set(cookies.map((cookie) => cookie.name));

  const kept = (header ?? '')
    .split(';')
    .map((pair) => pair.trim())
    .filter((pair) => pair !== '' && !names.has(pair.slice(0, pair.indexOf('=')).trim()));

  const added = cookies.map((cookie) => `${cookie.name}=${encodeURIComponent(cookie.value)}`);

  return [...kept, ...added].join('; ');
}

export function createPresenceProxy(
  options: ResolvedOptions,
  config: PresenceProxyOptions,
): PresenceProxy {
  const protect: unknown = config.protect;

  if (
    !Array.isArray(protect) ||
    !protect.every(
      (rule) => (typeof rule === 'string' && rule.startsWith('/')) || rule instanceof RegExp,
    )
  ) {
    throw new AuthConfigError('protect must be a list of paths starting with `/` and RegExps');
  }

  // A global or sticky RegExp keeps lastIndex between test() calls, so the
  // same path would match on one request and miss on the next.
  if (protect.some((rule) => rule instanceof RegExp && (rule.global || rule.sticky))) {
    throw new AuthConfigError(
      'A protect RegExp cannot use the g or y flag: test() would resume from the last match',
    );
  }

  // A plain path on this site only: `//host` and `/\host` would leave it,
  // and a query, a fragment, whitespace or a control character has no place in it.
  if (
    typeof config.signIn !== 'string' ||
    !/^\/(?![/\\])[^\s\\?#]*$/u.test(config.signIn) ||
    hasControlOrSpace(config.signIn)
  ) {
    throw new AuthConfigError('signIn must be a path on this site, such as `/login`');
  }

  const signIn = config.signIn;
  const rules = [...(protect as readonly (string | RegExp)[])];
  const csrfHeaderName = options.csrf.headerName.toLowerCase();

  function run(request: NextRequest, extra: readonly (readonly [string, string])[]): NextResponse {
    const cookieHeader = request.headers.get('cookie');
    const token = options.auth.readSessionToken(cookieHeader);
    const path = request.nextUrl.pathname;

    if (token === null && matches(rules, path) && path !== signIn) {
      // Next.js needs an absolute Location from a proxy (it parses it with no
      // base) and turns one on the request's own host back into a relative
      // one, so the browser stays on the origin it asked. `signIn` is a path
      // checked at startup, so only the path and an empty query change.
      const location = sameOriginLocation(request, signIn);

      // 303 turns a form post into a GET of the sign-in page; 307 keeps a GET a GET.
      const redirect = new NextResponse(null, {
        status: isSafeMethod(request.method) ? 307 : 303,
        headers: { location },
      });

      markNoStore(redirect.headers);

      return redirect;
    }

    const handout = isSafeMethod(request.method)
      ? handOut(
          { header: (name: string) => request.headers.get(name) ?? undefined, cookieHeader },
          options,
          token,
        )
      : null;

    const cookies = handout?.cookies ?? [];

    if (cookies.length === 0 && extra.length === 0) return NextResponse.next();

    const headers = new Headers(request.headers);

    for (const [name, value] of extra) headers.set(name, value);

    if (cookies.length > 0) headers.set('cookie', forwardedCookies(cookieHeader, cookies));

    const response = NextResponse.next({ request: { headers } });

    if (cookies.length > 0) {
      // A shared cache that kept this response would hand every visitor the same pre-session.
      markNoStore(response.headers);

      for (const cookie of cookies) response.headers.append('set-cookie', serializeCookie(cookie));
    }

    return response;
  }

  return Object.assign((request: NextRequest) => run(request, []), {
    forward: (request: NextRequest, requestHeaders: HeadersInit) =>
      run(request, readExtraHeaders(requestHeaders, csrfHeaderName)),
  });
}
