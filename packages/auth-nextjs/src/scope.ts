/**
 * One request, as the adapter reads and writes it, whichever Next.js entry
 * point it arrived through.
 *
 * - A Route Handler hands over the `Request`; cookies the adapter sets are
 *   collected and appended to the handler's `Response`.
 * - A Server Component and a Server Action read the request through
 *   `next/headers` (`headers()` and `cookies()`). A Server Action writes
 *   through `cookies().set`; a Server Component cannot write cookies at all,
 *   so it only ever gets a read-only view.
 *
 * The client IP always comes from the core's `clientIp`. Next.js hands an
 * app no socket address: it writes the peer address into `X-Forwarded-For`
 * only when the request carries none, and every proxy in front appends one
 * entry. So the client is the entry `trustedHops` from the right, counting
 * Next.js itself as the first when no proxy is configured.
 */
import { headers as nextHeaders, cookies as nextCookies } from 'next/headers.js';
import {
  clientIp,
  NO_STORE as CORE_NO_STORE,
  type CookieSpec,
  type RequestMeta,
} from '@noctcore/auth';

/**
 * The `Cache-Control` of every response the adapter answers or hands cookies
 * out on, never kept by a shared cache: the core's `NO_STORE`.
 */
export const NO_STORE = CORE_NO_STORE;

/** What the adapter reads from a request. */
export interface RequestView {
  header(name: string): string | undefined;
  /** The request's cookies as one `Cookie` header, for the core's parsers. */
  readonly cookieHeader: string | null;
}

/** A request the adapter can also set response cookies on: a Server Action or a Route Handler. */
export interface RequestScope extends RequestView {
  setCookie(spec: CookieSpec): void;
}

/** A Route Handler's request, with the cookies set for its response collected in `written`. */
export function fromRequest(request: Request): RequestScope & { readonly written: CookieSpec[] } {
  const written: CookieSpec[] = [];

  return {
    header: (name) => request.headers.get(name) ?? undefined,
    cookieHeader: request.headers.get('cookie'),
    setCookie: (spec) => written.push(spec),
    written,
  };
}

/**
 * The request headers of a Server Component or Server Action, from
 * `next/headers`, read-only and without reading `cookies()`.
 */
export async function headersFromNext(): Promise<RequestView> {
  const headers = await nextHeaders();

  return { header: (name) => headers.get(name) ?? undefined, cookieHeader: null };
}

/**
 * The request behind a Server Component or a Server Action, from
 * `next/headers`, read-only. Cookies are read through `cookies()`, not the
 * `Cookie` header, so a page rendered after a Server Action set a cookie
 * sees it. Next.js's jar keeps the last of two cookies with one name where
 * the core's parser keeps the first; the `__Host-` cookies a secure setup
 * uses cannot be planted twice, and a mismatch only ever fails the check.
 */
export async function viewFromNextHeaders(): Promise<RequestView> {
  const [view, jar] = await Promise.all([headersFromNext(), nextCookies()]);

  return {
    ...view,
    cookieHeader: jar
      .getAll()
      .map(({ name, value }) => `${name}=${encodeURIComponent(value)}`)
      .join('; '),
  };
}

/** A Server Action's request, from `next/headers`, with cookies written through `cookies().set`. */
export async function actionScope(): Promise<RequestScope> {
  const [view, jar] = await Promise.all([viewFromNextHeaders(), nextCookies()]);

  return { ...view, setCookie: (spec) => jar.set(spec.name, spec.value, toNextCookie(spec)) };
}

/** A core cookie as `cookies().set` takes its attributes. */
export function toNextCookie(spec: CookieSpec): {
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'lax' | 'strict' | 'none';
  path: string;
  maxAge?: number;
} {
  const { httpOnly, secure, sameSite, path, maxAge } = spec.attributes;

  return maxAge === undefined
    ? { httpOnly, secure, sameSite, path }
    : { httpOnly, secure, sameSite, path, maxAge };
}

export function requestMeta(scope: RequestView, trustedHops: number): RequestMeta {
  const origin = scope.header('origin');

  return {
    // Next.js wrote the rightmost entry when no proxy did, so it counts as one hop.
    ip:
      clientIp({
        remoteAddress: undefined,
        forwardedFor: scope.header('x-forwarded-for'),
        trustedHops: Math.max(trustedHops, 1),
      }) ?? 'unknown',
    userAgent: scope.header('user-agent') ?? '',
    ...(origin === undefined ? {} : { origin }),
  };
}
