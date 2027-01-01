/**
 * Server Actions, wrapped so none can be called without the checks.
 *
 * A Server Action is a public POST endpoint: anyone who learns its id can
 * call it with any arguments, from any page. So the wrapper runs, before the
 * action body and on every call:
 *
 * 1. the CSRF check (`csrf.ts`): the Origin allowlist and `Sec-Fetch-Site`,
 *    plus the double-submit token from the form unless the action opted out
 *    with `csrf: 'origin'`;
 * 2. the session, through the core (`validateRequest`, the epoch fence) and
 *    the user, loaded from the store on this call;
 * 3. the guards (`state.ts`): enrollment-only, the role, fresh auth.
 *
 * A refusal is returned as `{ ok: false, code }`, never thrown, so the
 * action's caller (a form with `useActionState`, a client call) decides what
 * to show. A session the core refused for good gets its cookie cleared. A
 * store failure is logged by its error name only and answered with
 * `internal`. Errors the action body throws (Next's `redirect()` included)
 * pass through untouched, except a failed `signOut`: its cookies are already
 * cleared, and it is answered with `internal` too, so they reach the browser.
 */
import { AuthConfigError, type AuthUser, type RequestMeta } from '@noctcore/auth';
import { csrfAllowed, formToken, sameSiteFor, type CsrfMode } from './csrf';
import type { ResolvedOptions } from './options';
import { actionScope, type RequestScope } from './scope';
import {
  assertGuardOptions,
  guard,
  refuse,
  resolveState,
  servedAction,
  type GuardOptions,
  type Refusal,
  type RequestState,
  type SignedIn,
} from './state';
import { blankSessionCookie, isFailedSignOut, sessionWriter, type SessionWriter } from './writers';

export interface EntryOptions extends GuardOptions {
  /**
   * `required` (the default) refuses a caller without a session with
   * `session_expired`; `optional` lets one through with `signedIn: null`
   * (sign-in, registration, a password reset), and hands a session that
   * owes an action `allowActions` does not name on as `signedIn: null` too.
   * The CSRF check runs either way.
   */
  readonly session?: 'required' | 'optional';
  /**
   * `token` (the default) also requires the double-submit token; `origin`
   * checks the Origin allowlist and `Sec-Fetch-Site` only.
   */
  readonly csrf?: CsrfMode;
  /**
   * Never set here: `apiKey` makes a route an API key route
   * (`ApiKeyRouteOptions`), which takes none of the options above. Declared
   * so the compiler refuses the two mixed in one object.
   */
  readonly apiKey?: undefined;
}

/** What a guarded action or route body gets. */
export interface EntryContext<
  U extends AuthUser,
  S extends 'required' | 'optional',
  A = unknown,
> extends SessionWriter {
  /**
   * The caller. Null only on an `optional` entry with nobody signed in, or
   * whose session owes an action the entry's `allowActions` does not name.
   */
  readonly signedIn: S extends 'optional' ? SignedIn<U, A> | null : SignedIn<U, A>;
  /** Client IP through the trusted hops, user agent and origin: pass it to the flows. */
  readonly meta: RequestMeta;
  /**
   * The trusted-device token from its cookie, for
   * `auth.login({ deviceToken: readDeviceToken() })`, or null without one. A
   * credential, so the context holds no property with it: it is kept outside
   * the object, where neither a serializer nor reflection can reach it.
   */
  readonly readDeviceToken: () => string | null;
}

export type SessionMode<O extends EntryOptions | undefined> = O extends {
  readonly session: 'optional';
}
  ? 'optional'
  : 'required';

/**
 * Runs the checks on one request and returns the context for the body, or
 * the refusal. Shared by the action and the route wrappers. `safe` skips the
 * CSRF verdict, for a Route Handler's GET, HEAD and OPTIONS.
 */
export async function checkEntry<U extends AuthUser, A>(
  scope: RequestScope,
  options: ResolvedOptions,
  entry: EntryOptions,
  token: unknown,
  safe = false,
): Promise<
  | {
      readonly ok: true;
      readonly state: RequestState<U, A>;
      readonly signedIn: SignedIn<U, A> | null;
    }
  | { readonly ok: false; readonly refusal: Refusal; readonly state?: RequestState<U, A> }
> {
  let state: RequestState<U, A>;

  try {
    const sessionToken = options.auth.readSessionToken(scope.cookieHeader);

    if (!safe && !csrfAllowed(scope, options, { mode: entry.csrf, sessionToken, token }))
      return { ok: false, refusal: refuse('forbidden') };

    state = await resolveState<U, A>(scope, options);

    // An optional entry is public: a session that owes an action the entry
    // does not allow reaches it as nobody signed in, never refused, as a
    // public Nest route or tRPC procedure does. `signOut` reads the cookie.
    const optional =
      entry.session === 'optional' &&
      (state.signedIn === null ||
        servedAction(state.signedIn.session, entry.allowActions) === null);

    if (optional) return { ok: true, state, signedIn: null };

    const verdict = await guard(state.signedIn, options, entry);

    return verdict.ok
      ? { ok: true, state, signedIn: verdict.value }
      : { ok: false, refusal: verdict, state };
  } catch (error) {
    // Only the error's name: a store error can carry the session key.
    options.auth.context.logger.error('Could not check the request', {
      error: error instanceof Error ? error.name : typeof error,
    });

    return { ok: false, refusal: refuse('internal') };
  }
}

/** Each context's trusted-device token, held outside the object itself. */
const deviceTokens = new WeakMap<object, string | null>();

/**
 * The context a body gets. The trusted-device token is a credential the core
 * keeps in an HttpOnly cookie, so the context carries no property with it,
 * not even a hidden one: a body that returns, serializes, clones or walks the
 * whole context (`Response.json(ctx)`, `{ ...ctx }`, `Reflect.ownKeys`) never
 * finds it. `readDeviceToken()` reads it from a WeakMap keyed on the context.
 */
export function entryContext(
  scope: RequestScope,
  options: ResolvedOptions,
  state: RequestState<AuthUser, unknown>,
  signedIn: SignedIn<AuthUser, unknown> | null,
): EntryContext<AuthUser, 'optional'> {
  const context: EntryContext<AuthUser, 'optional'> = {
    ...sessionWriter(scope, options, state),
    signedIn,
    meta: state.meta,
    readDeviceToken: () => deviceTokens.get(context) ?? null,
  };

  deviceTokens.set(context, state.deviceToken);

  return context;
}

/**
 * The guard options, `apiKey` on an action (a route-only option), plus one
 * combination that would run the body for the least privileged caller: an `optional` session lets an anonymous caller
 * through, so a role or fresh-auth requirement on it would refuse only the
 * signed-in users. Thrown where the action or route is defined.
 */
export function assertEntryOptions(entry: EntryOptions, options: ResolvedOptions): void {
  // An action has no Authorization header to read a key from: only route() takes one.
  if (Object.hasOwn(entry, 'apiKey') ? entry.apiKey !== undefined : 'apiKey' in entry)
    throw new AuthConfigError('apiKey is a route() option: a Server Action cannot take an API key');

  assertGuardOptions(entry, options);

  if (entry.session === 'optional' && (entry.role !== undefined || entry.freshAuth !== undefined)) {
    throw new AuthConfigError(
      'An optional session cannot require a role or fresh authentication: a caller without one would get through',
    );
  }
}

/** Clears the session cookie the core refused for good, where the response can still say so. */
export function clearRefusedCookie(
  scope: RequestScope,
  options: ResolvedOptions,
  state: RequestState | undefined,
): void {
  if (state?.clearCookie === true)
    scope.setCookie(blankSessionCookie(options, sameSiteFor(scope, options)));
}

export function createAction<U extends AuthUser, A>(options: ResolvedOptions) {
  return function action<
    Args extends readonly unknown[],
    R,
    const O extends EntryOptions | undefined = undefined,
  >(
    body: (context: EntryContext<U, SessionMode<O>, A>, ...args: Args) => R | Promise<R>,
    entry?: O,
  ): (...args: Args) => Promise<R | Refusal> {
    const checks: EntryOptions = entry ?? {};

    assertEntryOptions(checks, options);

    return async (...args: Args) => {
      const scope = await actionScope();
      const token = formToken(args, options.csrf.fieldName);
      const checked = await checkEntry<U, A>(scope, options, checks, token);

      clearRefusedCookie(scope, options, checked.state);

      if (!checked.ok) return checked.refusal;

      const context = entryContext(scope, options, checked.state, checked.signedIn) as EntryContext<
        U,
        SessionMode<O>,
        A
      >;

      try {
        return await body(context, ...args);
      } catch (error) {
        if (!answersFailedSignOut(options, checked.state, error)) throw error;

        return refuse('internal');
      }
    };
  };
}

/**
 * True, and logged by the error's name only, when `error` is a sign-out of
 * this request that failed after clearing the cookies: answered `internal`,
 * so the cleared cookies go out with the answer.
 */
export function answersFailedSignOut(
  options: ResolvedOptions,
  state: RequestState,
  error: unknown,
): boolean {
  if (!isFailedSignOut(state, error)) return false;

  options.auth.context.logger.error('Could not sign out; the cookies were cleared', {
    error: error instanceof Error ? error.name : typeof error,
  });

  return true;
}
