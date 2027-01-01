/**
 * Who is signed in on one request, and whether they may go on.
 *
 * - The session is validated through the core only (`readSessionToken` and
 *   `validateRequest`, so the epoch fence applies), and the user is loaded
 *   from the store on the same request, so a deleted user is signed out at
 *   once and roles are never read from a cookie.
 * - Nothing here trusts an identity the client wrote: the user id comes
 *   from the stored session.
 * - A guard answers with a result, never a thrown HTTP error: the app
 *   decides whether a refusal is a redirect, a 401 or a message.
 */
import {
  AuthConfigError,
  clearsSessionCookie,
  isActionName,
  sha256Hex,
  toMilliseconds,
  type AuthUser,
  type CsrfSessionRef,
  type Duration,
  type RequestMeta,
  type ValidatedSession,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';
import { requestMeta, type RequestView } from './scope';

/** A signed-in caller: the session the core accepted and its user, loaded on this request. */
export interface SignedIn<U extends AuthUser = AuthUser, A = unknown> {
  /**
   * The validated session, for the core's flows. It never carries the cookie
   * token, and its `id` (the store key) is not enumerable, so it never
   * serializes into a page.
   */
  readonly session: ValidatedSession<A>;
  readonly user: U;
}

/** Why a guard refused. Only these codes ever reach the caller. */
export type RefusalCode =
  | 'session_expired'
  | 'forbidden'
  | 'fresh_auth_required'
  | 'two_factor_enrollment_required'
  | 'action_required'
  | 'internal';

export interface Refusal {
  readonly ok: false;
  readonly code: RefusalCode;
}

/** A guard's answer: the caller, or why not. */
export type GuardResult<T> = { readonly ok: true; readonly value: T } | Refusal;

export interface GuardOptions {
  /** One role, or a list of which the user needs any one. Needs the `roles` option. */
  readonly role?: string | readonly string[];
  /**
   * Requires a recent proof of the password: `true` uses the core's
   * `session.requireFreshAuth` window, a duration (`'5m'`) narrows it.
   */
  readonly freshAuth?: true | Duration;
  /**
   * Lets an `enrollment-only` session through (the two-factor plugin's
   * `enforcement`, past its grace window), for the pages and actions that
   * enroll a factor. Refused with `two_factor_enrollment_required` elsewhere.
   */
  readonly allowEnrollment?: boolean;
  /**
   * The pending actions (`auth.accounts.requireAction`) this page or action
   * serves, or `['*']` for any: a session that owes an action reaches only
   * a guard that lists one of them, and is refused with `action_required`
   * everywhere else, except on an `optional` action or route, which gets it
   * as `signedIn: null`. A fresh-auth check on such a guard is checked for
   * the action it serves.
   */
  readonly allowActions?: readonly string[];
}

/** What the adapter resolved about one request. */
export interface RequestState<U extends AuthUser = AuthUser, A = unknown> {
  /** The session token from the cookie, or null. Never handed to app code. */
  readonly token: string | null;
  /** The caller, or null when signed out, refused, or the user no longer exists. */
  readonly signedIn: SignedIn<U, A> | null;
  /** True when the core refused the token for good, so a response that can clears its cookie. */
  readonly clearCookie: boolean;
  readonly meta: RequestMeta;
  /** The trusted-device token from its cookie, for `auth.login({ deviceToken })`. */
  readonly deviceToken: string | null;
}

export const refuse = (code: RefusalCode): Refusal => ({ ok: false, code });

/**
 * The CSRF binding of a request: the session cookie when it carries one
 * (the store keys a session by the SHA-256 of its token, so this is the
 * session's id), the pre-session otherwise. A session cookie the core
 * refuses still binds to itself, a value only this browser holds, so the
 * presence-only proxy and the server agree on the binding without the
 * proxy reading the store.
 */
export function csrfBinding(token: string | null): CsrfSessionRef | null {
  return token === null ? null : { id: sha256Hex(token) };
}

export async function resolveState<U extends AuthUser, A>(
  scope: RequestView,
  options: ResolvedOptions,
): Promise<RequestState<U, A>> {
  const { auth } = options;
  const meta = requestMeta(scope, options.trustedHops);
  const token = auth.readSessionToken(scope.cookieHeader);
  const deviceToken = auth.readDeviceToken(scope.cookieHeader);

  if (token === null) return { token, signedIn: null, clearCookie: false, meta, deviceToken };

  const result = await auth.validateRequest({ token, meta });
  // The options hold the auth untyped; `createNextAuth` inferred `A` from it.
  const session = result.ok ? (result.value as ValidatedSession<A>) : null;
  const user = session ? ((await auth.context.users.findById(session.userId)) as U | null) : null;

  return {
    token,
    signedIn: session && user ? { session: hideId(session), user } : null,
    clearCookie: clearsSessionCookie(result),
    meta,
    deviceToken,
  };
}

/**
 * A role check without the `roles` option, or a fresh-auth window that is
 * not a duration, is a mistake in the app, not a refusal: it throws an
 * `AuthConfigError` where the guard is defined (a wrapped action or route)
 * or first called, never a result a page could treat as "signed out".
 */
export function assertGuardOptions(checks: GuardOptions, options: ResolvedOptions): void {
  if (checks.role !== undefined) {
    const list: unknown = typeof checks.role === 'string' ? [checks.role] : checks.role;

    if (
      !Array.isArray(list) ||
      list.length === 0 ||
      !list.every((role) => typeof role === 'string')
    ) {
      throw new AuthConfigError('role must be a role name or a non-empty list of role names');
    }

    if (options.roles === undefined)
      throw new AuthConfigError('A role check needs the `roles` option of createNextAuth');
  }

  if (checks.freshAuth !== undefined && !(windowMilliseconds(checks.freshAuth) > 0))
    throw new AuthConfigError('freshAuth must be true or a duration longer than zero');

  if (checks.allowActions === undefined) return;

  const list: unknown = checks.allowActions;

  if (
    !Array.isArray(list) ||
    list.length === 0 ||
    !list.every((action) => action === '*' || isActionName(action))
  )
    throw new AuthConfigError("allowActions must be a non-empty list of action names or '*'");
}

/** A fresh-auth window in milliseconds (`true` counts as open-ended), or NaN when it is not a duration. */
function windowMilliseconds(window: true | Duration): number {
  if (window === true) return Number.POSITIVE_INFINITY;

  try {
    return toMilliseconds(window);
  } catch {
    return Number.NaN;
  }
}

/**
 * The session with its `id` kept off the enumerable properties. The id is
 * the store key (server-side only, like the token's hash it is), and React
 * serializes only enumerable properties into the RSC payload, so a page that
 * hands the whole session to a Client Component still never sends it. The
 * core's flows read `session.id` as before.
 */
function hideId<A>(session: ValidatedSession<A>): ValidatedSession<A> {
  const view = { ...session };

  Object.defineProperty(view, 'id', { value: session.id, enumerable: false });

  return view;
}

/**
 * The pending action an entry's `allowActions` serves: undefined for a
 * session that owes none, null for one whose actions it does not serve.
 */
export function servedAction(
  session: ValidatedSession<unknown>,
  allowActions: readonly string[] | undefined,
): string | null | undefined {
  const pending = session.pendingActions ?? [];

  if (pending.length === 0) return undefined;

  const allowed = allowActions ?? [];

  return pending.find((action) => allowed.includes(action) || allowed.includes('*')) ?? null;
}

/**
 * The guard's checks, in order: a session, enrollment-only, pending
 * actions, the role, then fresh auth.
 */
export async function guard<U extends AuthUser, A>(
  signedIn: SignedIn<U, A> | null,
  options: ResolvedOptions,
  checks: GuardOptions,
): Promise<GuardResult<SignedIn<U, A>>> {
  if (!signedIn) return refuse('session_expired');

  const { session, user } = signedIn;

  if (session.twoFactor?.state === 'enrollment-only' && checks.allowEnrollment !== true)
    return refuse('two_factor_enrollment_required');

  const serves = servedAction(session, checks.allowActions);

  if (serves === null) return refuse('action_required');

  if (checks.role !== undefined) {
    const wanted = typeof checks.role === 'string' ? [checks.role] : checks.role;
    // Checked before the session is read (`assertGuardOptions`), so this is set.
    const roles = await (options.roles as NonNullable<ResolvedOptions['roles']>)(user);

    if (!wanted.some((role) => roles.includes(role))) return refuse('forbidden');
  }

  if (checks.freshAuth !== undefined) {
    const { auth } = options;

    const fresh = auth.requireFreshAuth(
      session,
      serves === undefined ? undefined : { action: serves },
    );

    const withinMaxAge =
      auth.context.clock.now() - session.authenticatedAt <= windowMilliseconds(checks.freshAuth);

    if (!fresh.ok || !withinMaxAge) return refuse('fresh_auth_required');
  }

  return { ok: true, value: signedIn };
}
