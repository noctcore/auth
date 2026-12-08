/**
 * What the module knows about one request, resolved once and shared by the
 * CSRF middleware, the guard and the parameter decorators.
 *
 * - The session is validated through the core only (`readSessionToken` and
 *   `validateRequest`), once per request, so the middleware and the guard can
 *   never disagree about who is signed in. The `touch` option decides, before
 *   that one validation, whether the request counts as activity: the
 *   middleware runs before Nest picks a handler, so route metadata cannot.
 * - The client IP comes from the core's `clientIp`, through the configured
 *   trusted proxies (and the trusted client IP header, when one is set);
 *   Express's `req.ip` and its trust-proxy setting are never read.
 * - Nothing here trusts an identity the client wrote: the user id comes from
 *   the stored session, never from a header or the body.
 *
 * State lives in WeakMaps keyed by the raw Node request, which is the same
 * object under Express (where `req` is it) and Fastify (where `req.raw` is).
 */
import type { IncomingHttpHeaders } from 'node:http';
import {
  appendSetCookie,
  clearsSessionCookie,
  clientIp,
  enforceNoStore,
  isSafeMethod,
  resolveSameSite,
  type AuthUser,
  type CookieSpec,
  type RequestMeta,
  type SameSite,
  type ValidatedSession,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';

/** The raw Node request, as far as the module reads it. */
export interface RawRequest {
  readonly headers: IncomingHttpHeaders;
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly originalUrl?: string | undefined;
  readonly socket?: { readonly remoteAddress?: string | undefined } | undefined;
}

/** The raw Node response, as far as the module writes it. */
export interface RawResponse {
  statusCode: number;
  getHeader(name: string): number | string | string[] | undefined;
  setHeader(name: string, value: number | string | readonly string[]): unknown;
  end(body?: string): unknown;
}

export interface SessionState {
  /** The session token from the cookie, or null when there is none. */
  readonly token: string | null;
  /** The validated session (with its standing on this request), or null when there is none or it was refused. */
  readonly session: ValidatedSession<unknown> | null;
  /** True when the core refused the token for good, so the response clears its cookie (`clearsSessionCookie`). */
  readonly clearCookie: boolean;
  readonly meta: RequestMeta;
}

/** Who the guard let through, for the parameter decorators. */
export interface Principal extends SessionState {
  readonly user: AuthUser | null;
}

const states = new WeakMap<object, Promise<SessionState>>();
const principals = new WeakMap<object, Principal>();
// The method each request was judged under, so a later rewrite cannot reuse a safe verdict.
const csrfJudged = new WeakMap<object, string>();
// Requests an actual check let through (not an exempt path, which runs none).
const csrfChecked = new WeakSet<object>();
const handedTokens = new WeakMap<object, string>();

/**
 * Recorded by `judgeCsrf` when a request passed its checks or is on an exempt
 * path, with the method it was judged under. `checked` is true when the
 * checks ran (not an exempt path, which runs none).
 */
export function markCsrfPassed(req: RawRequest, checked = false): void {
  csrfJudged.set(req, req.method ?? 'GET');

  if (checked) csrfChecked.add(req);
}

/**
 * False for a request no CSRF check let through, whatever the reason, and for
 * one let through as a safe method that a later middleware (a method
 * override) turned into an unsafe one: that request has not passed the
 * unsafe check, so it is judged again or refused.
 */
export function csrfPassed(req: RawRequest): boolean {
  const judged = csrfJudged.get(req);

  if (judged === undefined) return false;

  return !isSafeMethod(judged) || isSafeMethod(req.method ?? 'GET');
}

/**
 * True for a request that passed the unsafe-method check and that a later
 * middleware, a method override, rewrote to a safe method. It was handed no
 * token: a token is for a safe verdict. An exempt path is never true (no
 * check ran there), so its requests keep the setup error.
 */
export function csrfRewrittenToSafe(req: RawRequest): boolean {
  const judged = csrfJudged.get(req);

  return (
    judged !== undefined &&
    csrfChecked.has(req) &&
    !isSafeMethod(judged) &&
    isSafeMethod(req.method ?? 'GET')
  );
}

/**
 * Recorded by CsrfMiddleware on a safe request: the CSRF token the response
 * sets or keeps as the `csrf` cookie, bound to the request's session or
 * pre-session.
 */
export function handCsrfToken(req: RawRequest, token: string): void {
  handedTokens.set(req, token);
}

/** The token CsrfMiddleware handed this request, or undefined (an exempt path, an unsafe method). */
export function handedCsrfToken(req: RawRequest): string | undefined {
  return handedTokens.get(req);
}

/** Drops a token handed out under a safe method, when the request is judged again as an unsafe one. */
export function forgetCsrfToken(req: RawRequest): void {
  handedTokens.delete(req);
}

/** Fastify hands Nest a wrapper with the Node request under `raw`; Express hands the request itself. */
export function rawRequest(req: unknown): RawRequest {
  const raw = (req as { raw?: RawRequest }).raw;

  return raw ?? (req as RawRequest);
}

export function rawResponse(res: unknown): RawResponse {
  const raw = (res as { raw?: RawResponse }).raw;

  return raw ?? (res as RawResponse);
}

/** The request path without the query string, a global prefix included. */
export function pathOf(req: RawRequest): string {
  const url = req.originalUrl ?? req.url ?? '/';
  const query = url.indexOf('?');

  return query === -1 ? url : url.slice(0, query);
}

export function header(req: RawRequest, name: string): string | undefined {
  const value = req.headers[name];

  return Array.isArray(value) ? value[0] : value;
}

export function requestMeta(
  req: RawRequest,
  trust: Pick<ResolvedOptions, 'trustedHops' | 'clientIpHeader'>,
): RequestMeta {
  const origin = header(req, 'origin');

  return {
    ip:
      clientIp({
        remoteAddress: req.socket?.remoteAddress,
        forwardedFor: req.headers['x-forwarded-for'],
        trustedHops: trust.trustedHops,
        trustedHeader:
          trust.clientIpHeader === undefined ? undefined : req.headers[trust.clientIpHeader],
      }) ?? 'unknown',
    userAgent: header(req, 'user-agent') ?? '',
    ...(origin === undefined ? {} : { origin }),
  };
}

/** The request's session, validated at most once however many callers ask. */
export function sessionState(req: RawRequest, options: ResolvedOptions): Promise<SessionState> {
  const cached = states.get(req);

  if (cached) return cached;

  const pending = resolveSession(req, options);

  states.set(req, pending);

  return pending;
}

async function resolveSession(req: RawRequest, options: ResolvedOptions): Promise<SessionState> {
  const meta = requestMeta(req, options);
  const token = options.auth.readSessionToken(header(req, 'cookie'));

  if (token === null) return { token, session: null, clearCookie: false, meta };

  const touch = options.touch({
    method: req.method ?? 'GET',
    path: pathOf(req),
    headers: req.headers,
  });

  const result = await options.auth.validateRequest({ token, meta, touch });

  return {
    token,
    session: result.ok ? result.value : null,
    clearCookie: clearsSessionCookie(result),
    meta,
  };
}

export function setPrincipal(req: RawRequest, principal: Principal): void {
  principals.set(req, principal);
}

export function principalOf(req: RawRequest): Principal | undefined {
  return principals.get(req);
}

/**
 * Adds a `Set-Cookie` header, keeping the ones already set on the response,
 * and keeps the response `Cache-Control: private, no-store` (the core's
 * `appendSetCookie` and `enforceNoStore`).
 */
export const appendCookie: (res: RawResponse, spec: CookieSpec) => void = appendSetCookie;

/**
 * Keeps a response answered for a session out of shared caches: when the
 * request carried a session token (validated or refused), the response is
 * `Cache-Control: private, no-store` until its headers go out, over any
 * `Cache-Control` a handler, an interceptor or a middleware of the app sets
 * later (the core's `enforceNoStore`).
 */
export function noStoreForSession(res: RawResponse, state: SessionState): void {
  if (state.token !== null) enforceNoStore(res);
}

/**
 * The session cookie's `SameSite` for this request's `Origin`, for every
 * cookie the module sets alongside it.
 */
export function sameSiteFor(req: RawRequest, options: ResolvedOptions): SameSite {
  return resolveSameSite(options.cookie, header(req, 'origin'));
}

/** A cookie that clears the session cookie, for a token the core refused. */
export function blankSessionCookie(options: ResolvedOptions, sameSite: SameSite): CookieSpec {
  return {
    name: options.auth.cookieName,
    value: '',
    attributes: { httpOnly: true, secure: options.secure, sameSite, path: '/', maxAge: 0 },
  };
}
