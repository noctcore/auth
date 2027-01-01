/**
 * @noctcore/auth-nestjs: a NestJS module for @noctcore/auth.
 *
 * - `AuthModule.forRoot` / `forRootAsync` provide the `createAuth` result under
 *   `AUTH`, register `SessionGuard` globally (closed by default, `@Public()` to
 *   open a route) and run `CsrfMiddleware` before every route.
 * - `@CurrentUser()`, `@CurrentSession()` and `@AuthMeta()` read what the guard
 *   resolved; `@RequireRole()` and `@RequireFreshAuth()` narrow a route;
 *   `@TwoFactorEnrollment()` and `@PendingAction()` mark the routes a confined
 *   session may still reach.
 * - `csrfGate(app)` runs the same CSRF check as Express middleware in
 *   `main.ts`, ahead of the body parsers, so a refused request is never parsed.
 * - `SessionCookies` writes a new or ended session with its CSRF token.
 * - `configureTrustProxy` and `trustedHopsFromEnv` read `TRUST_PROXY` and refuse
 *   to start in production without it.
 * - `describeRoutes` lists every route with its access rule, for a test.
 * - `@ReturnTo(options)` reads `?returnTo=` and checks it with the core's
 *   `safeReturnTo` rules, so a handler never redirects to the raw value.
 *
 * Express is the supported platform, for HTTP controllers. GraphQL, WebSocket
 * and microservice handlers are refused unless `@Public()`.
 */
export { AuthModule, type AuthModuleAsyncOptions } from './auth.module';
export { csrfGate, type CsrfGateHandler } from './csrf-gate';
export { CsrfMiddleware } from './csrf.middleware';
export {
  AuthMeta,
  CurrentSession,
  CurrentUser,
  PendingAction,
  Public,
  RequireFreshAuth,
  RequireRole,
  TwoFactorEnrollment,
} from './decorators';
export type { AuthModuleOptions, CsrfOptions, NestAuth, TouchRequest } from './options';
export { ReturnTo, type ReturnToParamOptions } from './return-to';
export { describeRoutes, type RouteAccess } from './routes';
export { SessionCookies } from './session-cookies';
export { SessionGuard } from './session.guard';
export { AUTH } from './tokens';
export { configureTrustProxy, trustedHopsFromEnv, type TrustProxyEnv } from './trust-proxy';
