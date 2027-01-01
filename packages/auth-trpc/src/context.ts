/**
 * The request's auth state, resolved once per HTTP request when tRPC builds
 * the context, and shared by every procedure of a batch.
 *
 * - The session is validated through the core only (`readSessionToken` and
 *   `validateRequest`), so a middleware can never disagree with the core
 *   about who is signed in. The user id comes from the stored session, never
 *   from a header, the input or the client. Whether the request counts as
 *   activity (`touch`) is decided before that one validation, from the
 *   procedure calls tRPC parsed: a batch touches when any call is active.
 * - The CSRF verdict is computed here, from the request's headers, and
 *   enforced by the `csrf` middleware on every mutation (the core's three
 *   checks: Origin allowlist, `Sec-Fetch-Site` (`cross-site` only from an
 *   origin on `crossSiteOrigins`), and the signed double-submit token bound
 *   to this session or pre-session). The verdict and the safe request
 *   handout are the core's (`csrfRequestAllowed`, `handOutCsrfToken`), the
 *   same functions the Nest adapter calls.
 * - Every cookie the adapter sets takes the session cookie's `SameSite` for
 *   the request's `Origin` (the core's `resolveSameSite`), so a shell that
 *   gets `None` for its session gets it for the CSRF cookies too.
 * - Like the Nest adapter, a safe request hands out what the page needs to
 *   send mutations: a pre-session id when the browser has none yet, and a
 *   CSRF cookie bound to the current binding. `ctx.auth.csrfToken()` returns
 *   that same token for a client that cannot read the cookie (a desktop
 *   shell on its own scheme, a web app on another origin than the API). A session token the core
 *   refused for good is cleared, so the browser stops sending it
 *   (`clearsSessionCookie`).
 * - A new session (sign-in and every rotation) is written with
 *   `ctx.auth.setSession(issued)`, which also binds a fresh CSRF token to it.
 *   Only a procedure marked `writesCookies` gets the writers: anywhere else
 *   they are missing from the type and refuse at run time.
 * - On a streamed batch (`httpBatchStreamLink`) the response headers are sent
 *   before any procedure runs, so `writesCookies` refuses the call there
 *   before the flow runs.
 * - One procedure per request writes cookies: the first `writesCookies` of a
 *   batch claims the slot and a second is refused before it runs. As a
 *   backstop, a second `setSession`, `signOut` or `clearSession` in one
 *   request throws before writing.
 * - A response that carries a session or a cookie (a session token on the
 *   request, any cookie written, a CSRF token handed out) is marked
 *   `Cache-Control: private, no-store`. On the Node adapters the mark holds
 *   until the headers go out, over the app's `responseMeta` and anything
 *   else that sets `Cache-Control` (the core's `enforceNoStore`); on the
 *   fetch adapter `authResponseMeta` keeps it (`response-meta.ts`).
 *
 * A failure to resolve (a store down) answers `internal`, logging only the
 * error's name: a store error can carry the session key.
 *
 * tRPC's WebSocket adapter builds the context once per connection, from the
 * upgrade request, and a socket cannot set a cookie, so `ws(opts)` builds a
 * different one:
 *
 * - The upgrade passes the `Origin` check first (`websocket.ts`), or the
 *   connection is refused before anything reads the session.
 * - No cookie is handed out or written: no pre-session, no CSRF cookie, no
 *   blank session cookie. `csrfToken()` and the writers refuse, saying why.
 * - The connection's own `ctx.auth` has no session. Each adapter middleware
 *   that reads it (`csrf`, `authed`, `freshAuth`, `role`, the nestjs-trpc
 *   guard) validates the session token of the upgrade again, per call, and
 *   hands the procedure a `ctx.auth` view of the session as it
 *   is now, so a sign-out, a password change or a revocation reaches an open
 *   socket on its next call. A procedure with no adapter middleware sees no
 *   session at all, never a stale one. Each call counts as activity by the
 *   `touch` rule, as one HTTP request would.
 */
import {
  AuthConfigError,
  bindCsrfToSession,
  clearsSessionCookie,
  csrfRequestAllowed,
  handOutCsrfToken,
  isSafeMethod,
  readCsrfCookies,
  resolveSameSite,
  startCsrfPreSession,
  type AuthUser,
  type CookieSpec,
  type IssuedSession,
  type RequestMeta,
  type ValidatedSession,
} from '@noctcore/auth';
import type { TrustedDevice } from '@noctcore/auth/two-factor';
import { internalError } from './errors';
import { resolveOptions, type AuthContextOptions, type ResolvedOptions } from './options';
import {
  fromFetch,
  fromNode,
  fromUpgrade,
  requestMeta,
  type CookieWriter,
  type FetchContextInput,
  type HttpRequest,
  type NodeContextInput,
  type NoStoreWriter,
  type WsContextInput,
} from './request';
import { refuseUpgrade } from './websocket';

/**
 * `ctx.auth`: what the adapter knows about the request. It cannot write
 * cookies: only a procedure marked `writesCookies` gets `ctx.auth` as an
 * `AuthWriter`, with `setSession`, `signOut` and `clearSession`.
 */
export interface AuthState<U extends AuthUser = AuthUser, A = unknown> {
  /**
   * The session the core accepted, or null when there is none or it was
   * refused. Under the two-factor plugin's `enforcement` it carries
   * `twoFactor` (grace or enrollment-only) for this request, and
   * `pendingActions` when the account owes an action. On a WebSocket
   * connection (`ws`) it is validated per call by the adapter's middlewares,
   * and null in a procedure that has none of them.
   */
  readonly session: ValidatedSession<A> | null;
  /** Client IP through the trusted hops, user agent and origin: pass it to the flows. */
  readonly meta: RequestMeta;
  /** The trusted-device token from its cookie, for `auth.login({ deviceToken })`. */
  readonly deviceToken: string | null;
  /** The session's user, loaded from the store once per request; null when signed out or deleted. */
  user(): Promise<U | null>;
  /**
   * The CSRF token for the request's session or pre-session, for a client
   * that cannot read the `csrf` cookie: return it from a public query. It is
   * exactly the token this response sets or keeps as the cookie, minted with
   * the pre-session when missing, as on any query sent with GET. The
   * response is marked `Cache-Control: private, no-store`. On the Node
   * adapters the mark holds over the headers of your `responseMeta`; on the
   * fetch adapter tRPC lets them replace or join it: wrap it in
   * `authResponseMeta` (or pass `authResponseMeta()` when you have none),
   * which drops the cache headers yours returns (the core's
   * `isCacheHeader`: `Cache-Control`, `Surrogate-Control`,
   * `CDN-Cache-Control`, every `*-CDN-Cache-Control`, `X-Accel-Expires`,
   * `Edge-Control` and `Expires`). A proxy-specific cache header outside
   * this list is not touched; keep such rules off the token route, and keep
   * the query out of any caching rule. On nestjs-trpc 2.14.0 and
   * later, pass it as `trpc: { responseMeta: authResponseMeta(yours) }`;
   * before 2.14.0 there is no `responseMeta`, so keep cache-setting
   * middleware off the base path or serve the token from Nest with
   * `SessionCookies.csrfToken`.
   * The token stays bound to the session or pre-session and the cookie is
   * still required next to it. Whatever your CORS setup lets a page on
   * another origin read, its unsafe requests are refused on the `Origin`
   * allowlist and `Sec-Fetch-Site`, whatever the token, so a read token is
   * useless cross-site. Throws an `AuthConfigError` on a request
   * sent with an unsafe method (where nothing is minted), on a streamed
   * batch (`httpBatchStreamLink`) and on a subscription, whose headers go
   * out before any procedure runs, and on a WebSocket connection, which sets
   * no cookies.
   */
  csrfToken(): { csrfToken: string };
}

/** What `setSession` takes: any `IssuedSession` from a sign-in or a rotation. */
export type SessionToWrite = Pick<IssuedSession<unknown>, 'cookie' | 'deviceCookie' | 'session'>;

/** What else `setSession` writes with the session. */
export interface SessionExtras {
  /**
   * The device a two-factor challenge just remembered
   * (`verifyChallenge(...).trustedDevice`, null when none): its cookie is
   * written with the session's. Only the plugin's result fits the type, so
   * an issued session passed by mistake does not compile.
   */
  readonly trustedDevice?: TrustedDevice | null;
}

/**
 * `ctx.auth` in a procedure marked `writesCookies` (`WritesCookiesMiddleware`
 * on nestjs-trpc). In any other procedure these three do not exist on the
 * type, and at run time they throw an `AuthConfigError` before writing
 * anything (`signOut` before the core signs out).
 */
export interface AuthWriter<U extends AuthUser = AuthUser, A = unknown> extends AuthState<U, A> {
  /**
   * Writes an issued session's cookie and its device cookie, plus a CSRF
   * cookie bound to the new session. After a two-factor challenge, pass the
   * remembered device too: `{ trustedDevice }`. Call it on sign-in and on
   * every rotation (re-authentication, a password change, revoking the other
   * sessions, verifying an address). The token is returned for the response.
   */
  setSession(
    issued: SessionToWrite,
    extras?: SessionExtras,
  ): {
    csrfToken: string;
  };
  /**
   * Signs the request's session out through the core (`auth.logout`), clears
   * its cookie and starts a fresh pre-session with a CSRF token bound to it.
   * The cookies are cleared even when `auth.logout` throws (the core could
   * neither delete the session nor fence it); the error is then rethrown, and
   * tRPC answers it as `INTERNAL_SERVER_ERROR`.
   */
  signOut(): Promise<{ csrfToken: string }>;
  /**
   * After a flow that ended the session itself (`auth.sessions.revokeAll`):
   * writes the blank cookie it returned and starts a fresh pre-session.
   */
  clearSession(cookie: CookieSpec): { csrfToken: string };
}

type Writers = Pick<AuthWriter, 'setSession' | 'signOut' | 'clearSession'>;

/** What the middlewares read about a request; never on the context itself. */
export interface Internals {
  readonly options: ResolvedOptions;
  /** True when the request passes all three CSRF checks as an unsafe request. */
  readonly csrfOk: boolean;
  /**
   * True on a streamed batch (`httpBatchStreamLink`, header
   * `trpc-accept: application/jsonl`): its response headers go out before
   * any procedure runs, so no procedure can set a cookie.
   */
  readonly streamed: boolean;
  /** The real cookie writers, handed out by `writesCookies` only. */
  readonly writers: Writers;
  /**
   * The request's one cookie-writer slot, shared by every procedure of a
   * batch: `writesCookies` claims it, and a second claim is refused.
   */
  readonly slot: { claimed: boolean };
  /**
   * Set when the response carries a session or a cookie: the request had a
   * session token, the adapter wrote a cookie, or a procedure returned
   * `ctx.auth.csrfToken()`. The response is then marked `Cache-Control:
   * private, no-store`, and `authResponseMeta` keeps the app's
   * `responseMeta` from replacing it.
   */
  readonly noStore: { value: boolean };
  /** When the context validated the session, on the core's clock. */
  readonly validatedAt: number;
  /**
   * Validates the request's session token again, without counting as
   * activity, for a subscription that outlives the request's one check.
   * Null when there is no token or the core refuses it now.
   */
  revalidate(): Promise<ValidatedSession<unknown> | null>;
  /** True on a WebSocket connection's context, where no cookie can be written. */
  readonly socket: boolean;
  /**
   * On a WebSocket connection's own context: validates the upgrade's session
   * token for one call, touching when the call is active. Missing on an HTTP
   * context, and on the per-call view it produced (already validated).
   */
  readonly perCall?: ((touch: boolean) => Promise<ValidatedSession<unknown> | null>) | undefined;
}

/** The header value `httpBatchStreamLink` sends; tRPC answers it with a streamed body. */
const STREAMED = 'application/jsonl';

/**
 * Whether tRPC will stream this request's response, decided exactly as
 * tRPC's own `getAcceptHeader` does: the `trpc-accept` header when present
 * (whatever its value), otherwise the standard `Accept` header when any of
 * its comma-separated parts, trimmed, is `application/jsonl`. The comparison
 * is case-sensitive, as tRPC's is.
 */
export function isStreamedRequest(header: (name: string) => string | undefined): boolean {
  const accept = header('accept');

  const chosen =
    header('trpc-accept') ??
    (accept?.split(',').some((part) => part.trim() === STREAMED) ? STREAMED : undefined);

  return chosen === STREAMED;
}

/**
 * Refuses a cookie write on a streamed response, where it would be lost (the
 * fetch adapter) or throw after the flow ran (Node). Run by `writesCookies`
 * before the procedure.
 */
export function refuseStreamedWrite(streamed: boolean): void {
  if (streamed) {
    throw new AuthConfigError(
      'This procedure writes cookies, and a streamed batch (httpBatchStreamLink) sends its ' +
        'headers before any procedure runs. Send it through httpBatchLink or httpLink, for ' +
        'example with splitLink.',
    );
  }
}

/** Refuses a cookie write on a WebSocket connection, which cannot set a cookie after its upgrade. */
export function refuseSocketWrite(socket: boolean): void {
  if (socket) {
    throw new AuthConfigError(
      'This procedure writes cookies, and a WebSocket connection cannot set a cookie after its ' +
        'upgrade. Send it over HTTP (httpLink or httpBatchLink, for example with splitLink).',
    );
  }
}

/**
 * Claims the request's one cookie-writer slot for a procedure marked
 * `writesCookies`, before it runs. Every procedure of a batch shares
 * `ctx.auth`, so two session writers in one batch (two sign-ins, a sign-in
 * and a rotation) would both run, the browser would keep the last cookie, and
 * the other session would stay live in the store with no browser holding it.
 */
export function claimCookieWriter(found: Internals): void {
  if (found.slot.claimed) {
    throw new AuthConfigError(
      'Only one procedure per request can write cookies, and this batch already has one. ' +
        'Send session-writing mutations one per request (httpLink, for example with splitLink).',
    );
  }

  found.slot.claimed = true;
}

const internals = new WeakMap<object, Internals>();

export function internalsOf(state: unknown): Internals | undefined {
  return typeof state === 'object' && state !== null ? internals.get(state) : undefined;
}

function unmarked(): never {
  throw new AuthConfigError(
    'Only a procedure marked writesCookies (WritesCookiesMiddleware on nestjs-trpc) can call ' +
      'setSession, signOut or clearSession: add it in front of the procedure.',
  );
}

/** What an unmarked procedure finds in place of the writers: refusals, before anything runs. */
const refusingWriters: Writers = {
  setSession: unmarked,
  signOut: unmarked,
  clearSession: unmarked,
};

/**
 * `ctx.auth` for a procedure marked `writesCookies`: the same request state,
 * with the writers. A view per procedure, so marking one procedure of a
 * batch never lets another write.
 */
export function writerView(state: AuthState, found: Internals): AuthWriter {
  const view: AuthWriter = { ...state, ...found.writers };

  internals.set(view, found);

  return view;
}

/**
 * `ctx.auth` for one call on a WebSocket connection: the connection's state
 * with the session just validated and a user loaded for this call only. Its
 * internals carry no `perCall`, so a second session check in the same chain
 * (`role` after `authed`) reads this view instead of validating again.
 */
export function callView(
  state: AuthState,
  found: Internals,
  session: ValidatedSession<unknown> | null,
  validatedAt: number,
): AuthState {
  const { users } = found.options.auth.context;
  let user: Promise<AuthUser | null> | undefined;

  const view: AuthState = {
    ...state,
    session,
    user: () => {
      user ??= session ? users.findById(session.userId) : Promise.resolve(null);

      return user;
    },
  };

  internals.set(view, { ...found, validatedAt, perCall: undefined });

  return view;
}

/** A procedure whose meta says `touch: false` never counts as activity. */
const isPassiveMeta = (meta: unknown): boolean =>
  (meta as { touch?: unknown } | null | undefined)?.touch === false;

/**
 * Whether one call on a WebSocket connection counts as activity: the rule of
 * an HTTP request with that one call. A call whose path tRPC did not pass
 * touches unless its meta says `touch: false`.
 */
export function touchesCall(
  options: ResolvedOptions,
  path: string | undefined,
  meta: unknown,
): boolean {
  const { touch } = options;

  if (touch === false || isPassiveMeta(meta)) return false;

  return path === undefined || touch(path);
}

/**
 * Whether the request refreshes the session's last-active time: when any of
 * its calls is active, or when tRPC named no call (an adapter that passes no
 * `info`), as before the option existed.
 */
function touches(options: ResolvedOptions, request: HttpRequest): boolean {
  const { touch } = options;

  if (touch === false) return false;
  if (request.calls.length === 0) return true;

  return request.calls.some(
    (call) => !isPassiveMeta(call.procedure?._def?.meta) && touch(call.path),
  );
}

async function resolveState(
  options: ResolvedOptions,
  request: HttpRequest,
  writeCookie: CookieWriter,
  markNoStore: NoStoreWriter,
): Promise<AuthState> {
  const { auth, csrf } = options;
  const meta = requestMeta(request, options);
  const cookieHeader = request.header('cookie');
  const token = auth.readSessionToken(cookieHeader);

  // A response that carries a session or a cookie is never kept by a shared cache.
  const noStore = { value: false };

  const keepPrivate = (): void => {
    noStore.value = true;
    markNoStore();
  };

  const write: CookieWriter = (spec) => {
    writeCookie(spec);
    keepPrivate();
  };

  // Answered for the session the request carries, whatever the core says of it.
  if (token !== null) keepPrivate();

  // Read before the store is, so the session is known live as of this moment.
  const validatedAt = auth.context.clock.now();

  const validated =
    token === null
      ? null
      : await auth.validateRequest({ token, meta, touch: touches(options, request) });

  const session = validated?.ok ? validated.value : null;

  // Only reached behind a session check, so `token` is the one that validated.
  const revalidate = async (): Promise<ValidatedSession<unknown> | null> => {
    const again = await auth.validateRequest({ token, meta, touch: false });

    return again.ok ? again.value : null;
  };

  const cookies = readCsrfCookies(csrf, cookieHeader);
  // Every cookie set here travels with the session cookie, so takes its SameSite.
  const sameSite = resolveSameSite(options.cookie, request.header('origin'));

  const blankSessionCookie: CookieSpec = {
    name: auth.cookieName,
    value: '',
    attributes: { httpOnly: true, secure: options.secure, sameSite, path: '/', maxAge: 0 },
  };

  // A token the core refused for good is cleared, so the browser stops
  // sending it. One another request may still be adopting is kept.
  if (validated !== null && clearsSessionCookie(validated)) write(blankSessionCookie);

  // Judged as the unsafe request a mutation always is, whatever method carried it.
  const csrfOk = csrfRequestAllowed(csrf, {
    session,
    cookies,
    origin: request.header('origin'),
    secFetchSite: request.header('sec-fetch-site'),
    headerToken: request.header(csrf.headerName),
  });

  const streamed = isStreamedRequest((name) => request.header(name));
  // The token this response sets or keeps as the cookie, on a safe request.
  let handed: string | undefined;

  if (isSafeMethod(request.method)) {
    const handout = handOutCsrfToken(options, { session, cookies, sameSite });

    for (const cookie of handout.cookies) write(cookie);

    handed = handout.token;
  }

  const csrfToken = (): { csrfToken: string } => {
    if (handed === undefined || streamed || request.subscription) {
      throw new AuthConfigError(
        'ctx.auth.csrfToken() needs a query sent with GET through httpLink or httpBatchLink: ' +
          'a request with an unsafe method mints no token, and a streamed batch ' +
          '(httpBatchStreamLink) or a subscription sends its headers before any procedure runs.',
      );
    }

    keepPrivate();

    return { csrfToken: handed };
  };

  let user: Promise<AuthUser | null> | undefined;

  const startPreSession = (): { csrfToken: string } => {
    const fresh = startCsrfPreSession(options, sameSite);

    for (const cookie of fresh.cookies) write(cookie);

    return { csrfToken: fresh.token };
  };

  // The backstop behind the slot: one write per request, whoever calls it.
  let written = false;

  const once = (): void => {
    if (written) {
      throw new AuthConfigError(
        'This request already wrote its session cookie: setSession, signOut and clearSession ' +
          'run at most once per request, together.',
      );
    }

    written = true;
  };

  const writers: Writers = {
    setSession: (issued, extras) => {
      if (written) once();

      // The CSRF cookie goes wherever the session cookie goes.
      const next = bindCsrfToSession(options, issued.session, issued.cookie.attributes.sameSite);
      const remembered = extras?.trustedDevice?.cookie;

      // Checked before any write: a cookie under one of these names would
      // overwrite the session, the device or the CSRF state it goes with.
      if (remembered !== undefined) {
        const taken = [
          issued.cookie.name,
          issued.deviceCookie.name,
          next.cookie.name,
          options.csrf.preSessionCookieName,
        ];

        if (taken.includes(remembered.name)) {
          throw new AuthConfigError(
            `The remembered device cookie cannot be named ${remembered.name}: it would overwrite another auth cookie`,
          );
        }
      }

      once();

      write(issued.cookie);
      write(issued.deviceCookie);

      if (remembered !== undefined) write(remembered);

      write(next.cookie);

      return { csrfToken: next.token };
    },
    signOut: async () => {
      once();

      // The cookies are cleared even when the core could neither delete nor
      // fence the session; the error then goes on to tRPC.
      let cookie = blankSessionCookie;
      let failure: { readonly error: unknown } | null = null;

      try {
        ({ cookie } = await auth.logout({ token, meta }));
      } catch (error) {
        failure = { error };
      }

      write(cookie);

      const fresh = startPreSession();

      if (failure) throw failure.error;

      return fresh;
    },
    clearSession: (cookie) => {
      once();
      write(cookie);

      return startPreSession();
    },
  };

  const base = {
    session,
    meta,
    deviceToken: auth.readDeviceToken(cookieHeader),
    csrfToken,
    user: () => {
      user ??= session ? auth.context.users.findById(session.userId) : Promise.resolve(null);

      return user;
    },
    // Not on the type; here so a call from untyped code gets the reason.
    ...refusingWriters,
  };

  const state: AuthState = base;

  internals.set(state, {
    options,
    csrfOk,
    streamed,
    writers,
    slot: { claimed: false },
    noStore,
    validatedAt,
    revalidate,
    socket: false,
  });

  return state;
}

function onSocket(what: string): never {
  throw new AuthConfigError(
    `${what} cannot run on a WebSocket connection: a socket sets no cookies, and its calls are ` +
      "checked against the upgrade's Origin instead of a CSRF token. Call it over HTTP " +
      '(httpLink or httpBatchLink, for example with splitLink).',
  );
}

/** What a socket's context finds in place of the writers; `writesCookies` refuses before them. */
const socketWriters: Writers = {
  setSession: () => onSocket('setSession'),
  signOut: () => onSocket('signOut'),
  clearSession: () => onSocket('clearSession'),
};

/**
 * The context of one WebSocket connection, built after its upgrade passed
 * the Origin check. Nothing is read from the store here: the session is
 * validated per call, by the middlewares, through `perCall`.
 */
function socketState(options: ResolvedOptions, request: HttpRequest): AuthState {
  const { auth } = options;
  const meta = requestMeta(request, options);
  const cookieHeader = request.header('cookie');
  // Fixed for the connection: a socket never receives a rotated cookie.
  const token = auth.readSessionToken(cookieHeader);

  const validate = async (touch: boolean): Promise<ValidatedSession<unknown> | null> => {
    if (token === null) return null;

    const validated = await auth.validateRequest({ token, meta, touch });

    return validated.ok ? validated.value : null;
  };

  const state: AuthState = {
    session: null,
    meta,
    deviceToken: auth.readDeviceToken(cookieHeader),
    csrfToken: () => onSocket('ctx.auth.csrfToken()'),
    user: () => Promise.resolve(null),
    // Not on the type; here so a call from untyped code gets the reason.
    ...socketWriters,
  };

  internals.set(state, {
    options,
    // The upgrade passed the Origin check, or there would be no connection.
    csrfOk: true,
    streamed: false,
    writers: socketWriters,
    slot: { claimed: false },
    noStore: { value: false },
    validatedAt: auth.context.clock.now(),
    revalidate: () => validate(false),
    socket: true,
    perCall: validate,
  });

  return state;
}

/**
 * Refuses a Node `res` that cannot read and set headers. The socket tRPC's
 * WebSocket adapter (`applyWSSHandler`) passes is one: that adapter builds
 * the context once per connection, while `node` hands out cookies and
 * validates the session once per request, so on a socket a first visit would
 * crash and a signed-in connection would keep its session after a sign-out
 * or a revocation. The socket goes to `ws` instead. A Fastify reply is
 * another (`setHeader` lives on `reply.raw`); Fastify is not supported yet.
 * Thrown before anything is read, so no such request gets a context.
 */
function refuseHeaderlessResponse(res: unknown): void {
  const { getHeader, setHeader } = (res ?? {}) as Partial<NodeContextInput['res']>;

  if (typeof getHeader !== 'function' || typeof setHeader !== 'function') {
    throw new AuthConfigError(
      'createAuthContext(...).node needs a Node HTTP response, and got a response that cannot ' +
        "set headers (for example the WebSocket adapter's socket or a Fastify reply). For " +
        "tRPC's WebSocket adapter use createAuthContext(...).ws(opts): it sets no cookies, " +
        'checks the Origin of the upgrade and validates the session on every call. Fastify is ' +
        'not supported yet.',
    );
  }
}

export interface AuthContextFactory<U extends AuthUser, A = unknown> {
  /**
   * For the fetch adapter: `createContext: (opts) => authContext.fetch(opts)`.
   * A fetch `Request` carries no peer address, so pass it from your server
   * (Bun: `server.requestIP(req)?.address`); without it, and with no trusted
   * hops, every client shares the IP `unknown`.
   */
  fetch(
    input: FetchContextInput,
    peer?: { remoteAddress?: string },
  ): Promise<{
    auth: AuthState<U, A>;
  }>;
  /**
   * For the Node adapters (standalone, Express, nestjs-trpc): `createContext: (opts) => authContext.node(opts)`.
   * A `res` that cannot set headers is refused with an `AuthConfigError`:
   * the WebSocket adapter's socket (use `ws`) or a Fastify reply (Fastify is
   * not supported yet).
   */
  node(input: NodeContextInput): Promise<{ auth: AuthState<U, A> }>;
  /**
   * For tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`):
   * `createContext: (opts) => authContext.ws(opts)`. tRPC calls it once per
   * connection, with the upgrade request; a request that is not a WebSocket
   * upgrade is refused with an `AuthConfigError`.
   *
   * - The upgrade must pass the CSRF `Origin` allowlist and `Sec-Fetch-Site`
   *   checks (a missing `Origin` only with `webSocket.allowMissingOrigin`),
   *   or the connection is refused with `forbidden` before any call runs,
   *   for a first visit too. A WebSocket has no CORS, so this guards reads
   *   as well as mutations; mutations need no CSRF token on a connection
   *   that passed it.
   * - No cookie is set, and `ctx.auth.csrfToken()` and `writesCookies`
   *   procedures refuse: sign in, out and rotate over HTTP, then reconnect.
   * - The session cookie of the upgrade is validated again on every call by
   *   the adapter's middlewares, which hand the procedure the session and
   *   user as they are now. A revoked session refuses the call with
   *   `session_expired` and the socket stays open; a running subscription
   *   ends at its next event check (`revalidateSubscriptions`).
   * - `ctx.auth.meta` (client IP through `trustedHops`, user agent, origin)
   *   comes from the upgrade request, once per connection.
   */
  ws(input: WsContextInput): Promise<{ auth: AuthState<U, A> }>;
}

/**
 * Checks the options once and returns the context creators. Spread the
 * result into your own context: `async (opts) => ({ ...(await authContext.node(opts)), db })`.
 */
export function createAuthContext<U extends AuthUser, A = unknown>(
  options: AuthContextOptions<U, A>,
): AuthContextFactory<U, A> {
  const resolved = resolveOptions(options);

  const create = async (pair: {
    request: HttpRequest;
    write: CookieWriter;
    noStore: NoStoreWriter;
  }): Promise<{ auth: AuthState<U, A> }> => {
    try {
      const state = await resolveState(resolved, pair.request, pair.write, pair.noStore);

      return { auth: state as AuthState<U, A> };
    } catch (error) {
      resolved.auth.context.logger.error('auth-trpc could not resolve the request', {
        error: error instanceof Error ? error.name : typeof error,
      });

      throw internalError();
    }
  };

  return {
    fetch: (input, peer) => create(fromFetch(input, peer?.remoteAddress)),
    node: async (input) => {
      refuseHeaderlessResponse(input.res);

      return create(fromNode(input));
    },
    // A refusal thrown in the executor becomes the promise's rejection.
    ws: (input) =>
      new Promise((resolve) => {
        if (typeof input?.req?.headers !== 'object' || input.req.headers === null) {
          throw new AuthConfigError(
            "createAuthContext(...).ws needs the WebSocket adapter's context options, with the " +
              'upgrade request as req',
          );
        }

        const request = fromUpgrade(input);

        // An HTTP request here would get a context that never sets a cookie
        // and skips the CSRF token: ws belongs on the WebSocket adapter only.
        if (request.header('upgrade')?.toLowerCase() !== 'websocket') {
          throw new AuthConfigError(
            'createAuthContext(...).ws got a request that is not a WebSocket upgrade: use it ' +
              "only as the WebSocket adapter's createContext, and node or fetch for HTTP",
          );
        }

        // Before anything reads the session, whatever cookies the upgrade sent.
        refuseUpgrade(resolved, request);

        resolve({ auth: socketState(resolved, request) as AuthState<U, A> });
      }),
  };
}
