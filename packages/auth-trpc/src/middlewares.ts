/**
 * The middleware bodies, written once and shared by plain tRPC
 * (`createAuthMiddlewares(t)`) and nestjs-trpc (the classes in `nestjs.ts`),
 * so the two can never drift apart.
 *
 * Every check fails closed:
 *
 * - `csrf` refuses a mutation unless the request passed all three CSRF checks
 *   when the context was built. Queries skip it: they must not change state,
 *   and none may carry a secret (`assertNoSecretQueries`).
 * - `authed` refuses unless the core accepted the session and its user still
 *   exists in the store, loaded on this request, so a deleted user is signed
 *   out at once and nothing is read from a cookie or a token. It runs the
 *   CSRF check itself first, so a mutation behind it is checked even where
 *   the `csrf` step was left out of the chain. It refuses an
 *   `enrollment-only` session (the two-factor plugin's `enforcement`, past
 *   the grace window) with `two_factor_enrollment_required`, unless the
 *   procedure's meta says `twoFactorEnrollment: true`, and a session with
 *   pending actions (`auth.accounts.requireAction`) with `action_required`,
 *   unless the meta's `pendingActions` names one of them (or `'*'`).
 * - `freshAuth` and `role` run the `authed` check themselves, so either one
 *   alone still refuses a caller without a session or a forged mutation.
 * - `writesCookies` refuses every call that is not a mutation, and runs the
 *   CSRF check itself, so the cookie writers are reachable only from a
 *   mutation that passed it, whatever else the chain holds.
 * - `guard` is the nestjs-trpc default: CSRF on mutations, and a session for
 *   every procedure whose meta does not say `auth: 'public'`. A public
 *   procedure that also asks for a role or a fresh proof is a configuration
 *   error, refused on every call rather than read one way or the other.
 * - A public procedure (`publicProcedure`, or `auth: 'public'` under the
 *   guard) is not refused for a session with pending actions, but one whose
 *   meta does not serve them gets no session: `ctx.auth.session` is null.
 *
 * Each body is tagged with what it checks, so `describeProcedures` can list a
 * plain tRPC router's procedures with their access rule.
 * - `rateLimited` counts with the core's throttle by the client IP the core
 *   resolved (or, opted in, by the signed-in user), and refuses when the
 *   counter store cannot answer.
 * - On a WebSocket connection (`ws`), where tRPC builds the context once per
 *   connection, every body that reads the session validates it again for
 *   the call and hands the procedure a `ctx.auth` of the session as it is
 *   now, so a revocation refuses the next call on an open socket.
 *
 * A refusal is an `AuthTRPCError` naming only the public code.
 */
import {
  AuthConfigError,
  fail,
  rateLimitIpKey,
  toMilliseconds,
  type AuthUser,
  type Duration,
  type RateLimitRule,
  type ValidatedSession,
} from '@noctcore/auth';
import {
  callView,
  claimCookieWriter,
  internalsOf,
  refuseSocketWrite,
  refuseStreamedWrite,
  touchesCall,
  writerView,
  type AuthState,
  type Internals,
} from './context';
import { internalError, toTRPCError } from './errors';
import { revalidateSubscription } from './subscription';

/** The options of a tRPC middleware call, as far as these bodies read them. */
export interface MiddlewareCall<TResult> {
  readonly ctx: unknown;
  readonly type: string;
  /** The procedure path, which tRPC passes; read for the touch rule on a WebSocket call. */
  readonly path?: string | undefined;
  // `ctx` is optional, as both tRPC and nestjs-trpc type it, so the
  // nestjs-trpc options (`NestTrpcMiddlewareOptions`) pass as a call too.
  next(opts?: { ctx?: object }): Promise<TResult>;
  /** tRPC's signal for the call: aborts when the client leaves. */
  readonly signal?: AbortSignal | undefined;
}

type MetaCall<TResult> = MiddlewareCall<TResult> & { readonly meta?: unknown };

/** What a middleware body checks, for `describeProcedures`. */
export type BodyKind = 'csrf' | 'public' | 'session' | 'rate' | 'cookies';

const kinds = new WeakMap<object, BodyKind>();

function tagged<T extends object>(kind: BodyKind, body: T): T {
  kinds.set(body, kind);

  return body;
}

// A WeakMap answers undefined for a key that is not an object, so any value may be asked.
export const kindOf = (body: unknown): BodyKind | undefined => kinds.get(body as object);

/** What `authed` adds to the context. */
export interface Principal<U extends AuthUser = AuthUser, A = unknown> {
  readonly user: U;
  /** The validated session, with its two-factor standing on this request when enforcement is on. */
  readonly session: ValidatedSession<A>;
}

interface Found {
  readonly state: AuthState;
  readonly internals: Internals;
}

function stateOf(ctx: unknown): Found {
  const state = (ctx as { auth?: unknown } | null | undefined)?.auth;
  const found = internalsOf(state);

  if (!found) {
    throw new AuthConfigError(
      'ctx.auth must be the value createAuthContext(...) returned, passed through unchanged',
    );
  }

  return { state: state as AuthState, internals: found };
}

function checkCsrf(call: { readonly ctx: unknown; readonly type: string }): void {
  if (call.type === 'mutation' && !stateOf(call.ctx).internals.csrfOk) {
    throw toTRPCError(fail('forbidden', 'csrf'));
  }
}

/**
 * The meta keys the adapter reads. Pass it to `initTRPC.meta<...>()` (or
 * intersect it with your own meta type) to have them checked.
 */
export interface AuthProcedureMeta extends RateLimitMeta {
  /** The nestjs-trpc guard: no session needed. CSRF still applies. */
  readonly auth?: 'public';
  /**
   * An `enrollment-only` session (the two-factor plugin's `enforcement`,
   * past the grace window) may call this procedure: mark the enrollment
   * procedures and what a user needs on the way (status, re-authentication,
   * sign out). Every other procedure refuses such a session with
   * `two_factor_enrollment_required`. It opens nothing else.
   */
  readonly twoFactorEnrollment?: boolean;
  /**
   * A session with pending actions (`auth.accounts.requireAction`) may call
   * this procedure when it owes one of these: mark the procedure that
   * finishes it (`change-password`, `verify-email`, your `accept-terms`) and
   * what a user needs on the way (status, re-authentication, sign out).
   * `'*'` stands for any pending action. Every other procedure refuses such
   * a session with `action_required`, and a public procedure without the
   * mark gets no session (`ctx.auth.session` is null). It opens nothing
   * else; `freshAuth` passes on it only for the action it serves.
   */
  readonly pendingActions?: readonly string[];
  /**
   * `false`: a call to this procedure does not count as activity for the
   * session's idle timeout (a poll the page makes on a timer). The session
   * is still validated and the procedure's guards still apply. A batch
   * touches when any of its procedures does.
   */
  readonly touch?: false;
}

const allowsEnrollmentOnly = (meta: unknown): boolean =>
  (meta as AuthProcedureMeta | null | undefined)?.twoFactorEnrollment === true;

/**
 * The pending action of the session this procedure serves, per its meta's
 * `pendingActions`; undefined when it serves none. A meta value that is not a
 * list of names serves none.
 */
function servedAction(session: ValidatedSession<unknown>, meta: unknown): string | undefined {
  const marked: unknown = (meta as AuthProcedureMeta | null | undefined)?.pendingActions;

  if (!Array.isArray(marked)) return undefined;

  const names = marked as readonly unknown[];

  return (session.pendingActions ?? []).find(
    (action) => names.includes(action) || names.includes('*'),
  );
}

interface SessionCall {
  readonly ctx: unknown;
  readonly type: string;
  readonly path?: string | undefined;
  readonly meta?: unknown;
}

/**
 * The request state a body reads. On a WebSocket connection, a view of it
 * with the session validated again for this call (touching by the `touch`
 * rule); a view a body earlier in the chain made is read as it is. A store
 * failure answers `internal`, logging only the error's name.
 */
async function currentState(call: SessionCall): Promise<Found> {
  const found = stateOf(call.ctx);
  const { perCall, options } = found.internals;

  if (!perCall) return found;

  const { auth } = options;
  // Read before the store is, so the session is known live as of this moment.
  const validatedAt = auth.context.clock.now();
  let session: ValidatedSession<unknown> | null;

  try {
    session = await perCall(touchesCall(options, call.path, call.meta));
  } catch (error) {
    auth.context.logger.error('auth-trpc could not validate a WebSocket call', {
      error: error instanceof Error ? error.name : typeof error,
    });

    throw internalError();
  }

  const state = callView(found.state, found.internals, session, validatedAt);

  return { state, internals: stateOf({ auth: state }).internals };
}

/** A session check's outcome: who, and the request state it was read from. */
interface Checked extends Found {
  readonly principal: Principal;
}

/**
 * The CSRF check on a mutation, then the session and its user, then an
 * enrollment-only session only on a procedure whose meta allows it.
 */
async function principalOf(call: SessionCall): Promise<Checked> {
  checkCsrf(call);

  const found = await currentState(call);
  const { state } = found;
  const user = state.session ? await state.user() : null;

  return { ...found, principal: standing(state.session, user, call.meta) };
}

/**
 * The CSRF check on a mutation, then the procedure, with the call's own
 * `ctx.auth` on a WebSocket connection. For the bodies that need no session.
 * On a public procedure (`asPublic`), a session that owes an action the
 * procedure's meta does not serve is handed on as no session.
 */
async function nextAfterCsrf<TResult>(call: MetaCall<TResult>, asPublic = false): Promise<TResult> {
  checkCsrf(call);

  const found = stateOf(call.ctx);
  const current = found.internals.perCall ? await currentState(call) : found;
  const auth = asPublic ? publicView(current, call.meta) : current.state;

  if (auth === found.state) return call.next();

  return call.next({ ctx: { auth } });
}

/**
 * `ctx.auth` for a public procedure: the state as it is, except that a
 * session with pending actions the procedure's meta `pendingActions` does
 * not serve becomes no session (`session` null, `user()` null), as for a
 * visitor. Not refused, since the procedure is public. The cookie writers,
 * `signOut` among them, still act on the request's session cookie.
 */
function publicView({ state, internals }: Found, meta: unknown): AuthState {
  const { session } = state;

  if (!session || (session.pendingActions ?? []).length === 0) return state;
  if (servedAction(session, meta) !== undefined) return state;

  return callView(state, internals, null, internals.validatedAt);
}

/**
 * The session check itself: a session, its user, enrollment-only only where
 * allowed, and pending actions only on a procedure marked for one of them.
 */
function standing(
  session: ValidatedSession<unknown> | null,
  user: AuthUser | null,
  meta: unknown,
): Principal {
  if (!session || !user) throw toTRPCError(fail('session_expired', 'no_session'));

  if (session.twoFactor?.state === 'enrollment-only' && !allowsEnrollmentOnly(meta))
    throw toTRPCError(fail('two_factor_enrollment_required', 'enrollment_only'));

  if ((session.pendingActions ?? []).length > 0 && servedAction(session, meta) === undefined)
    throw toTRPCError(fail('action_required', 'actions_pending'));

  return { user, session };
}

/**
 * Runs the procedure, and on a subscription keeps its events behind the
 * session check for as long as the stream stays open (see `subscription.ts`):
 * the session validated again without a touch, its user loaded, the same
 * refusals as when it opened. A store failure ends the stream with
 * `internal`, logging only the error's name.
 */
async function nextChecked<TResult>(call: MetaCall<TResult>, checked: Checked): Promise<TResult> {
  const { principal, state, internals } = checked;
  // `auth` is the request state itself over HTTP, and the call's view on a socket.
  const result = await call.next({ ctx: { ...principal, auth: state } });

  if (call.type !== 'subscription') return result;

  const { auth, revalidateEvery } = internals.options;

  if (revalidateEvery === false) return result;

  const check = async (): Promise<void> => {
    let session: ValidatedSession<unknown> | null;
    let user: AuthUser | null;

    try {
      session = await internals.revalidate();
      user = session ? await auth.context.users.findById(session.userId) : null;
    } catch (error) {
      auth.context.logger.error('auth-trpc could not revalidate a subscription', {
        error: error instanceof Error ? error.name : typeof error,
      });

      throw internalError();
    }

    standing(session, user, call.meta);
  };

  return revalidateSubscription(result, {
    every: revalidateEvery,
    clock: auth.context.clock,
    checkedAt: internals.validatedAt,
    check,
    signal: call.signal,
  });
}

export const csrfBody = tagged('csrf', async <TResult>(call: MetaCall<TResult>): Promise<TResult> =>
  nextAfterCsrf(call),
);

/**
 * Marks a procedure as open without a session, for `describeProcedures`. CSRF
 * still applies, and a session that owes an action the meta does not serve
 * reaches the procedure as no session.
 */
export const publicBody = tagged(
  'public',
  async <TResult>(call: MetaCall<TResult>): Promise<TResult> => nextAfterCsrf(call, true),
);

export const authedBody = tagged(
  'session',
  async <TResult>(call: MiddlewareCall<TResult>): Promise<TResult> =>
    nextChecked(call, await principalOf(call)),
);

/**
 * Why `writesCookies` refuses each procedure type that is not a mutation. A
 * query skips the CSRF check (it must not change state) and runs on a GET a
 * top-level navigation from another site can send with the `SameSite=Lax`
 * session cookie; a subscription's response is a stream, sent before any
 * cookie could be written.
 */
const NOT_A_MUTATION: ReadonlyMap<string, string> = new Map([
  [
    'query',
    'a query skips the CSRF check and runs on a GET, so a link on another site could make ' +
      'the browser run it with its session cookie',
  ],
  ['subscription', 'its response is a stream, sent before any cookie could be written'],
]);

/**
 * Refuses `writesCookies` on any call that is not a mutation: only a mutation
 * passes the CSRF check, and only its response is sent after the procedure
 * ran. The type comes from tRPC on each call (a middleware is attached before
 * the procedure has a type), so this runs before the procedure, every call.
 */
function refuseNonMutation(type: string): void {
  if (type === 'mutation') return;

  const why = NOT_A_MUTATION.get(type) ?? 'only a mutation passes the CSRF check';

  throw new AuthConfigError(
    `writesCookies cannot mark a procedure of type ${type}: ${why}. Write cookies from a mutation.`,
  );
}

/**
 * The only way to the cookie writers: hands the procedure `ctx.auth` with
 * `setSession`, `signOut` and `clearSession`. It refuses first on a query and
 * a subscription, on a mutation that failed the CSRF check (it runs the check
 * itself, so a bare `t.procedure` is covered), and on a streamed batch, so the
 * core flow (a sign-in, a rotation, a sign-out) never runs forged or when its
 * cookie cannot be set. It also claims the request's one cookie-writer slot: a second marked
 * procedure in the same batch is refused before it runs, so a batch cannot
 * mint a session no browser holds.
 */
export const writesCookiesBody = tagged(
  'cookies',
  async <TResult>(call: MiddlewareCall<TResult>): Promise<TResult> => {
    refuseNonMutation(call.type);
    // The type is always mutation here, so this always enforces: a marked
    // procedure built on a bare `t.procedure` is checked too. The verdict was
    // computed once with the context, so a chain that already checked it pays
    // only a lookup and fails the same way.
    checkCsrf(call);

    const { state, internals } = stateOf(call.ctx);

    refuseStreamedWrite(internals.streamed);
    refuseSocketWrite(internals.socket);
    claimCookieWriter(internals);

    return call.next({ ctx: { auth: writerView(state, internals) } });
  },
);

const isPublicMeta = (meta: unknown): boolean =>
  (meta as { auth?: unknown } | null | undefined)?.auth === 'public';

function refusePublic(meta: unknown, what: string): void {
  if (isPublicMeta(meta)) {
    throw new AuthConfigError(
      `A procedure with meta auth: 'public' cannot also require ${what}: drop one of the two`,
    );
  }
}

/**
 * The nestjs-trpc default, for `globalMiddlewares`: CSRF on every mutation,
 * and a session on every procedure unless its meta says `auth: 'public'`.
 */
export async function guardBody<TResult>(
  call: MiddlewareCall<TResult> & { readonly meta?: unknown },
): Promise<TResult> {
  if (isPublicMeta(call.meta)) return nextAfterCsrf(call, true);

  return nextChecked(call, await principalOf(call));
}

/**
 * Requires a recent credential proof (`auth.requireFreshAuth`, `freshAuthAge`
 * in the core's config). `maxAge` can only make it stricter.
 */
export function freshAuthBody(maxAge?: Duration) {
  const maxAgeMs = maxAge === undefined ? undefined : toMilliseconds(maxAge);

  return tagged('session', async <TResult>(call: MetaCall<TResult>): Promise<TResult> => {
    refusePublic(call.meta, 'a fresh credential proof');

    const checked = await principalOf(call);
    const { principal } = checked;
    const { auth } = checked.internals.options;
    const serves = servedAction(principal.session, call.meta);

    const fresh = auth.requireFreshAuth(
      principal.session,
      serves === undefined ? undefined : { action: serves },
    );

    const withinMaxAge =
      maxAgeMs === undefined ||
      auth.context.clock.now() - principal.session.authenticatedAt <= maxAgeMs;

    if (!fresh.ok || !withinMaxAge) throw toTRPCError(fail('fresh_auth_required', 'stale'));

    return nextChecked(call, checked);
  });
}

/** Requires at least one of `roles`, read through the `roles` option on every call. */
export function roleBody(roles: readonly string[]) {
  if (roles.length === 0) throw new AuthConfigError('role() needs at least one role');

  return tagged('session', async <TResult>(call: MetaCall<TResult>): Promise<TResult> => {
    refusePublic(call.meta, 'a role');

    const checked = await principalOf(call);
    const { options } = checked.internals;

    if (!options.roles) {
      throw new AuthConfigError('role() needs the `roles` option of createAuthContext');
    }

    const held = await options.roles(checked.principal.user);

    if (!roles.some((role) => held.includes(role))) throw toTRPCError(fail('forbidden', 'role'));

    return nextChecked(call, checked);
  });
}

const NAME = /^[a-z0-9][a-z0-9_.-]*$/iu;

export const DEFAULT_RATE_LIMIT: RateLimitRule = { limit: 10, window: '1m' };

/**
 * Who a rate limit counts: `ip`, the client IP the core resolved; `user`, the
 * signed-in user (the stored session's user id), with the client IP for a
 * call that has no session the core accepted.
 */
export type RateLimitKeyBy = 'ip' | 'user';

/** A fixed-window rule for `rateLimited`, keyed by the client IP unless `keyBy` says `user`. */
export interface TrpcRateLimitRule extends RateLimitRule {
  /** Default `ip`. */
  readonly keyBy?: RateLimitKeyBy;
}

/**
 * The procedure meta `rateLimited` reads: `rateLimit: 'exempt'` skips every
 * `rateLimited` on the procedure, including one on the base procedure it was
 * built from. Add it to your meta type: `initTRPC.meta<RateLimitMeta>()`.
 */
export interface RateLimitMeta {
  readonly rateLimit?: 'exempt';
}

const KEY_BY: ReadonlySet<unknown> = new Set<RateLimitKeyBy>(['ip', 'user']);

/** A window in milliseconds, or `NaN` when it is not a duration. */
function windowMilliseconds(window: unknown): number {
  try {
    return toMilliseconds(window as Duration);
  } catch {
    return Number.NaN;
  }
}

/**
 * Checks a rule's limit, window and `keyBy` when the middleware is made,
 * rather than on the first call. A `NaN` or zero limit (`Number(undefined)`
 * from the environment) would refuse every call, and a string limit would
 * be compared as a number by coercion.
 */
function checkRule<R extends TrpcRateLimitRule>(rule: R, what: string): R {
  if (typeof rule !== 'object' || rule === null)
    throw new AuthConfigError(`${what} must be a { limit, window } rule`);

  if (typeof rule.limit !== 'number' || !Number.isSafeInteger(rule.limit) || rule.limit < 1)
    throw new AuthConfigError(`${what}: limit must be a whole number of at least 1`);

  if (!(windowMilliseconds(rule.window) > 0))
    throw new AuthConfigError(`${what}: window must be a duration longer than zero`);

  if (rule.keyBy !== undefined && !KEY_BY.has(rule.keyBy)) {
    throw new AuthConfigError(`${what}: keyBy must be 'ip' or 'user'`);
  }

  return rule;
}

/**
 * The named tiers of `createAuthMiddlewares(t, { rateLimits })`, checked at
 * boot. A Map, so a name such as `constructor` never reads the prototype.
 */
export function resolveRateLimitTiers(
  tiers: Readonly<Record<string, TrpcRateLimitRule>> | null | undefined,
): ReadonlyMap<string, TrpcRateLimitRule> {
  const resolved = new Map<string, TrpcRateLimitRule>();

  if (tiers !== undefined && tiers !== null && typeof tiers !== 'object')
    throw new AuthConfigError('rateLimits must be an object of named rules');

  // Left out or null: no tiers.
  for (const [tier, rule] of Object.entries(tiers ?? {})) {
    if (!NAME.test(tier)) throw new AuthConfigError(`Invalid rate limit tier name: ${tier}`);

    resolved.set(tier, checkRule(rule, `Rate limit tier ${tier}`));
  }

  return resolved;
}

/**
 * The rule a `rateLimited(name, pick)` call counts with: a tier named by
 * `pick` (unknown: refused when the middleware is made), the rule `pick` is,
 * else the tier named `name`, else the `default` tier, else 10 a minute.
 */
export function pickRateLimitRule(
  tiers: ReadonlyMap<string, TrpcRateLimitRule>,
  name: string,
  pick: TrpcRateLimitRule | string | undefined,
): TrpcRateLimitRule {
  if (typeof pick === 'string') {
    const found = tiers.get(pick);

    if (!found) throw new AuthConfigError(`Unknown rate limit tier: ${pick}`);

    return found;
  }

  return pick ?? tiers.get(name) ?? tiers.get('default') ?? DEFAULT_RATE_LIMIT;
}

const isExemptMeta = (meta: unknown): boolean =>
  (meta as RateLimitMeta | null | undefined)?.rateLimit === 'exempt';

/** The core's `keyedHash` purpose for the user part of a counter key. */
const USER_KEY_PURPOSE = 'auth-trpc/rate-limit-user';

/**
 * The caller part of a counter key. A user is named by the core's keyed hash
 * (an HMAC under a key derived from the server secret) of the user id the
 * core stored with the session, never anything the client sent, under
 * `user:`, which no client IP (an address or `unknown`) can start with. So
 * the user and IP buckets never collide, a reader of the counter store cannot
 * link a key to a guessable user id without the secret, and a cookie the core
 * refused counts by IP like any anonymous call.
 */
function callerOf(
  state: AuthState,
  internals: Internals,
  keyBy: RateLimitKeyBy | undefined,
): string {
  const userId = keyBy === 'user' ? state.session?.userId : undefined;

  if (!userId) {
    const { throttle } = internals.options.auth.context;

    return throttle.ipKey ? throttle.ipKey(state.meta.ip) : rateLimitIpKey(state.meta.ip);
  }

  return `user:${internals.options.auth.context.keyedHash(USER_KEY_PURPOSE, userId)}`;
}

/**
 * Counts each call in a fixed window under a key of its own, so it never
 * shares a budget with a core door: `trpc:<name>:<ip>` by default, and
 * `trpc:<name>:user:<hmac>` for a signed-in caller when `keyBy` is `user`.
 * A procedure whose meta says `rateLimit: 'exempt'` is not counted. The core
 * flows already limit their own doors; use this on your procedures.
 */
export function rateLimitedBody(name: string, rule: TrpcRateLimitRule = DEFAULT_RATE_LIMIT) {
  if (!NAME.test(name)) throw new AuthConfigError(`Invalid rate limit name: ${name}`);

  checkRule(rule, `Rate limit ${name}`);

  return tagged('rate', async <TResult>(call: MetaCall<TResult>): Promise<TResult> => {
    if (isExemptMeta(call.meta)) return call.next();

    const { state, internals } = stateOf(call.ctx);
    const { auth } = internals.options;
    const { limit, window } = rule;
    let hit;

    try {
      hit = await auth.context.throttle.hit(
        `trpc:${name}:${callerOf(state, internals, rule.keyBy)}`,
        {
          limit,
          window,
        },
      );
    } catch (error) {
      // Fail closed: no answer from the counter store is not a pass.
      auth.context.logger.error('auth-trpc rate limit could not count the call', {
        limit: name,
        error: error instanceof Error ? error.name : typeof error,
      });

      throw internalError();
    }

    if (!hit.allowed) {
      if (hit.firstRefusal) {
        await auth.context.emit(
          { type: 'rate_limit.exceeded', reason: `trpc:${name}` },
          state.meta,
        );
      }

      throw toTRPCError(
        fail('rate_limited', `rate_limited:trpc:${name}`, {
          retryAfterSeconds: hit.retryAfterSeconds,
        }),
      );
    }

    return call.next();
  });
}
