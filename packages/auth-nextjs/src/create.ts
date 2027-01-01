/**
 * `createNextAuth`: every helper of the adapter, bound to one set of options
 * checked at startup. Create it once, in a server-only module of the app
 * (`lib/auth.ts`), and import the helpers from there.
 *
 * Reading the session (`getSession`, `requireSession`, `requireRole`,
 * `csrfToken`) works in Server Components, Server Actions and Route
 * Handlers. Each read awaits `connection()`, so a page that calls one is
 * rendered per request and never prerendered or cached with one user's data
 * for another; the session is validated once per request (React's `cache`)
 * however many components ask.
 */
import { cache } from 'react';
import { connection } from 'next/server.js';
import type { AuthUser, RequestMeta } from '@noctcore/auth';
import { createAction } from './action';
import { handOut } from './csrf';
import { resolveOptions, type NextAuthOptions } from './options';
import { createPresenceProxy, type PresenceProxyOptions } from './proxy';
import { createRoute } from './route';
import { headersFromNext, requestMeta as buildRequestMeta, viewFromNextHeaders } from './scope';
import {
  assertGuardOptions,
  guard,
  refuse,
  resolveState,
  type GuardOptions,
  type GuardResult,
  type RequestState,
  type SignedIn,
} from './state';

/**
 * Leave the type arguments out: the user type and the session attributes
 * are inferred from `input.auth`, so `SignedIn.session` fits the same
 * instance's flows. Naming `U` alone would reset the attributes to `unknown`.
 */
export function createNextAuth<U extends AuthUser = AuthUser, A = unknown>(
  input: NextAuthOptions<U, A>,
) {
  const options = resolveOptions(input);
  const { logger } = options.auth.context;

  /** The request's state, resolved once per request; null when the store failed (logged). */
  const readState = cache(async (): Promise<RequestState<U, A> | null> => {
    await connection();

    const scope = await viewFromNextHeaders();

    try {
      return await resolveState<U, A>(scope, options);
    } catch (error) {
      // Only the error's name: a store error can carry the session key.
      logger.error('Could not read the session', {
        error: error instanceof Error ? error.name : typeof error,
      });

      return null;
    }
  });

  async function requireSession(checks: GuardOptions = {}): Promise<GuardResult<SignedIn<U, A>>> {
    assertGuardOptions(checks, options);

    const state = await readState();

    if (state === null) return refuse('internal');

    return guard(state.signedIn, options, checks);
  }

  return {
    /**
     * The signed-in caller, or null when there is none, the core refused the
     * session, the user no longer exists, or the store could not be read
     * (logged). `requireSession` tells these apart. It applies no guard: a
     * session that owes an action (`session.pendingActions`) or is
     * enrollment-only (`session.twoFactor`) is returned as it is, and only
     * `requireSession` (or a guarded action or route) confines it.
     */
    async getSession(): Promise<SignedIn<U, A> | null> {
      return (await readState())?.signedIn ?? null;
    },

    /**
     * The caller, or why not: `session_expired`, `forbidden`,
     * `fresh_auth_required`, `two_factor_enrollment_required`,
     * `action_required` or `internal`.
     * Never throws a refusal: the page decides, typically with
     * `if (!result.ok) redirect('/login')`.
     */
    requireSession,

    /** `requireSession` with a role (or any one of a list); needs the `roles` option. */
    requireRole(
      role: string | readonly string[],
      checks: Omit<GuardOptions, 'role'> = {},
    ): Promise<GuardResult<SignedIn<U, A>>> {
      return requireSession({ ...checks, role });
    },

    /**
     * Request metadata (client IP through `trustedHops`, user agent and
     * origin) for a Server Component, built from `headers()` with the same
     * rule `action()` and `route()` use. Awaits `connection()` so a page that
     * calls it renders per request and is never prerendered.
     */
    async requestMeta(): Promise<RequestMeta> {
      await connection();

      return buildRequestMeta(await headersFromNext(), options.trustedHops);
    },

    /**
     * The CSRF token to render into a form (a hidden input named
     * `csrfFieldName`) for a guarded Server Action. It is the token the
     * browser already holds in its CSRF cookie, which the proxy hands out:
     * null when the cookie is missing or stale (the proxy did not run on
     * this request), and a form posted without a token is refused.
     */
    async csrfToken(): Promise<string | null> {
      await connection();

      const handout = handOut(await viewFromNextHeaders(), options);

      return handout.cookies.length === 0 ? handout.token : null;
    },

    /** The form field a guarded Server Action reads the CSRF token from. */
    csrfFieldName: options.csrf.fieldName,

    /** The header a guarded Route Handler reads the CSRF token from. */
    csrfHeaderName: options.csrf.headerName,

    /** Wraps a Server Action so it cannot be called without the CSRF check and the session guard. */
    action: createAction<U, A>(options),

    /** Wraps a Route Handler so it cannot be called without the CSRF check and the session guard. */
    route: createRoute<U, A>(options),

    /**
     * The proxy for `proxy.ts`: a session cookie presence check that
     * redirects to `signIn`, plus the CSRF handout. Never a security check.
     */
    presenceProxy: (config: PresenceProxyOptions) => createPresenceProxy(options, config),
  };
}

/** What `createNextAuth` returns. */
export type NextAuth<U extends AuthUser = AuthUser, A = unknown> = ReturnType<
  typeof createNextAuth<U, A>
>;
