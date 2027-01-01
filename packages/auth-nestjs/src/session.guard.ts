/**
 * The session guard, registered globally by `AuthModule`. Closed by default:
 * a route without `@Public()` answers 401 unless the request carries a session
 * the core accepts and whose user still exists.
 *
 * Order, on every route:
 *
 * 0. an unsafe method must have passed `CsrfMiddleware` (or been exempted by
 *    it). Which routes Nest hands to a middleware depends on its version and
 *    on the global prefix, so the guard does not trust that mapping: an
 *    unsafe request the middleware never saw is refused with its fixed 403;
 * 1. the session, through the core only (`validateRequest`), shared with the
 *    CSRF middleware so it is validated once;
 * 2. the user, loaded from the store on this request, so a deleted user is
 *    signed out at once and roles are never read from a cookie or token;
 * 3. an `enrollment-only` session (the two-factor plugin's `enforcement`,
 *    past the grace window) only on a route marked `@TwoFactorEnrollment()`,
 *    refused elsewhere with 403 `two_factor_enrollment_required`;
 * 4. a session with pending actions (`auth.accounts.requireAction`, read
 *    from the store on this request by validation) only on a route marked
 *    `@PendingAction()` for one of them, refused elsewhere with 403
 *    `action_required`;
 * 5. `@RequireRole()`, only after all of the above;
 * 6. `@RequireFreshAuth()`, passed by a session with pending actions only
 *    for the action the route serves.
 *
 * `@Public()` lets a request through without a session, and skips steps 3
 * to 6, only on a route with no role or fresh-auth requirement; a route with
 * one always needs a session (and `AuthModule` refuses to boot with such a
 * route, so the mistake is caught early). Steps 1 and 2 still run on a public
 * route: a session the request carries is resolved and its user loaded, so
 * `@CurrentSession()` and `@CurrentUser()` name the caller when there is one.
 * Flows that refuse another account's session (an email verification link, for
 * one) depend on that. A session with pending actions is the exception: a
 * public route not marked `@PendingAction()` for one of them is not refused
 * (it is public) but gets no session, so `@CurrentSession()` and
 * `@CurrentUser()` are null there, as for a visitor. `SessionCookies.signOut`
 * reads the cookie, so a public sign-out still ends that session.
 *
 * Only HTTP is supported. A GraphQL resolver, a WebSocket gateway or a
 * microservice handler is refused unless it is `@Public()`, so a transport
 * the module cannot read a session from never gets through by accident.
 *
 * A request that carries a session token gets a response marked
 * `Cache-Control: private, no-store` until its headers go out, over any
 * `Cache-Control` the route, an interceptor or a middleware sets later
 * (`noStoreForSession`), and every cookie the module writes does the same.
 *
 * A refusal carries a fixed body naming only the public error code: never the
 * session id, the token or the user's email. A store failure is logged by its
 * error name only and answered with a fixed 500.
 */
import {
  HttpException,
  Inject,
  Injectable,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  isSafeMethod,
  type AuthErrorCode,
  type AuthUser,
  type StoredSession,
  type ValidatedSession,
} from '@noctcore/auth';
import type { ResolvedOptions } from './options';
import { markedActions } from './routes';
import {
  csrfPassed,
  noStoreForSession,
  rawRequest,
  rawResponse,
  sessionState,
  setPrincipal,
  type RawRequest,
  type RawResponse,
} from './request';
import {
  AUTH_OPTIONS,
  FRESH_AUTH_KEY,
  PUBLIC_KEY,
  ROLES_KEY,
  TWO_FACTOR_ENROLLMENT_KEY,
} from './tokens';

function refuse(status: number, code: AuthErrorCode | 'internal'): HttpException {
  return new HttpException({ error: { code } }, status);
}

type Target = ReturnType<ExecutionContext['getHandler']> | ReturnType<ExecutionContext['getClass']>;

@Injectable()
export class SessionGuard implements CanActivate {
  constructor(
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(AUTH_OPTIONS) private readonly options: ResolvedOptions,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets: Target[] = [context.getHandler(), context.getClass()];
    const isPublic = this.reflector.getAllAndOverride<boolean | undefined>(PUBLIC_KEY, targets);

    const requirements = targets.some(
      (target) =>
        this.reflector.get(ROLES_KEY, target) !== undefined ||
        this.reflector.get(FRESH_AUTH_KEY, target) !== undefined,
    );

    const open = isPublic === true && !requirements;

    if (context.getType() !== 'http') return open;

    const http = context.switchToHttp();
    const req = rawRequest(http.getRequest());

    if (!isSafeMethod(req.method ?? 'GET') && !csrfPassed(req)) throw refuse(403, 'forbidden');

    try {
      return await this.check(req, rawResponse(http.getResponse()), targets, open);
    } catch (error) {
      if (error instanceof HttpException) throw error;

      // Only the error's name: a store error can carry the session key.
      this.options.auth.context.logger.error('Session guard could not check the request', {
        error: error instanceof Error ? error.name : typeof error,
      });

      throw refuse(500, 'internal');
    }
  }

  private async check(
    req: RawRequest,
    res: RawResponse,
    targets: readonly Target[],
    open: boolean,
  ) {
    const state = await sessionState(req, this.options);

    // Answered for a session, so never kept by a shared cache, on an exempt path too.
    noStoreForSession(res, state);

    const user = state.session
      ? await this.options.auth.context.users.findById(state.session.userId)
      : null;

    const session = user ? state.session : null;

    if (open) {
      // Public, so never refused; but a session that owes an action the
      // route does not serve reaches it as no session, as a visitor would.
      const confined = session !== null && this.servedAction(targets, session) === null;

      setPrincipal(
        req,
        confined ? { ...state, session: null, user: null } : { ...state, session, user },
      );

      return true;
    }

    setPrincipal(req, { ...state, session, user });

    if (!session || !user) throw refuse(401, 'session_expired');

    this.checkEnrollmentOnly(targets, session);

    const serves = this.checkPendingActions(targets, session);

    for (const target of targets) await this.checkRoles(target, user);

    for (const target of targets) this.checkFreshness(target, session, serves);

    return true;
  }

  /**
   * A session with pending actions reaches only a route marked
   * `@PendingAction()` (on it or its controller) for one of them. Returns the
   * pending action the route serves, for the fresh-auth check; undefined for
   * a session that owes none.
   */
  private checkPendingActions(
    targets: readonly Target[],
    session: ValidatedSession<unknown>,
  ): string | undefined {
    const serves = this.servedAction(targets, session);

    if (serves === null) throw refuse(403, 'action_required');

    return serves;
  }

  /**
   * The pending action a route marked `@PendingAction()` (on it or its
   * controller) serves: undefined for a session that owes none, null for
   * one whose actions the route does not serve.
   */
  private servedAction(
    targets: readonly Target[],
    session: ValidatedSession<unknown>,
  ): string | null | undefined {
    const pending = session.pendingActions ?? [];

    if (pending.length === 0) return undefined;

    const marked = markedActions(this.reflector, targets);

    return pending.find((action) => marked.includes(action) || marked.includes('*')) ?? null;
  }

  /** An enrollment-only session reaches only a route marked `@TwoFactorEnrollment()` (or its controller). */
  private checkEnrollmentOnly(
    targets: readonly Target[],
    session: ValidatedSession<unknown>,
  ): void {
    if (session.twoFactor?.state !== 'enrollment-only') return;

    const marked = targets.some(
      (target) =>
        this.reflector.get<boolean | undefined>(TWO_FACTOR_ENROLLMENT_KEY, target) === true,
    );

    if (!marked) throw refuse(403, 'two_factor_enrollment_required');
  }

  private async checkRoles(target: Target, user: AuthUser): Promise<void> {
    const required = this.reflector.get<readonly string[] | undefined>(ROLES_KEY, target);

    if (required === undefined) return;

    // AuthModule refuses to boot with @RequireRole() and no `roles` option;
    // should one slip through anyway, the user has no roles.
    const roles = this.options.roles ? await this.options.roles(user) : [];

    if (!required.some((role) => roles.includes(role))) throw refuse(403, 'forbidden');
  }

  private checkFreshness(
    target: Target,
    session: StoredSession<unknown>,
    serves: string | undefined,
  ): void {
    const maxAge = this.reflector.get<number | true | undefined>(FRESH_AUTH_KEY, target);

    if (maxAge === undefined) return;

    const { auth } = this.options;

    const fresh = auth.requireFreshAuth(
      session,
      serves === undefined ? undefined : { action: serves },
    );

    const withinMaxAge =
      maxAge === true || auth.context.clock.now() - session.authenticatedAt <= maxAge;

    if (!fresh.ok || !withinMaxAge) throw refuse(403, 'fresh_auth_required');
  }
}
