/**
 * @noctcore/auth-trpc: tRPC middlewares for @noctcore/auth.
 *
 * - `createAuthContext` checks the options once and returns the context
 *   creators for the fetch, Node and WebSocket adapters: `ctx.auth` holds the
 *   session the core accepted, the request meta and the cookie writers.
 * - `createAuthMiddlewares(t)` returns `csrf`, `authed`, `freshAuth`, `role`,
 *   `rateLimited` and `writesCookies`, plus `publicProcedure` (CSRF on mutations) and
 *   `protectedProcedure` (CSRF and a valid session).
 * - `assertProceduresGuarded(router)` fails on a procedure built with neither.
 * - A response that carries a session or a cookie is marked `Cache-Control:
 *   private, no-store`, over the app's own cache headers: on the Node
 *   adapters as the headers go out, on the fetch adapter through
 *   `authResponseMeta(responseMeta)`, which drops the cache headers the
 *   app's `responseMeta` returns on such a response.
 * - The nestjs-trpc classes run the same bodies; `AuthGuardMiddleware` is the
 *   closed-by-default global for nestjs-trpc.
 * - `toTRPCError` and `authErrorFormatter` map refusals to tRPC errors
 *   without leaking account state, and keep stacks, submitted values and
 *   internal messages out of the errors tRPC and the adapter raise.
 * - Zod input and output schemas for the auth procedures, and
 *   `assertNoSecretQueries` to keep secrets out of URLs.
 * - `returnToInput(options)`, a schema that checks a return location with
 *   the core's `safeReturnTo` rules, so a procedure never sees the raw value.
 */
export {
  createAuthContext,
  type AuthContextFactory,
  type AuthState,
  type AuthWriter,
  type SessionExtras,
  type SessionToWrite,
} from './context';
export {
  createAuthMiddlewares,
  type AuthContext,
  type AuthContextOf,
  type AuthMiddlewareOptions,
  type AuthMiddlewares,
  type AuthProcedureBuilder,
  type AuthRoot,
} from './create-middlewares';
export {
  assertProceduresGuarded,
  describeProcedures,
  type ProcedureAccess,
} from './describe-procedures';
export {
  AUTH_ERROR_TRPC_CODES,
  AuthTRPCError,
  authErrorFormatter,
  toTRPCError,
  type AuthErrorShape,
  type PublicAuthError,
  type PublicInputIssue,
} from './errors';
export {
  DEFAULT_RATE_LIMIT,
  type AuthProcedureMeta,
  type Principal,
  type RateLimitKeyBy,
  type RateLimitMeta,
  type TrpcRateLimitRule,
} from './middlewares';
export {
  AuthGuardMiddleware,
  AuthedMiddleware,
  CsrfMiddleware,
  FreshAuthMiddleware,
  RateLimitMiddleware,
  RoleMiddleware,
  WritesCookiesMiddleware,
  type NestTrpcMiddleware,
  type NestTrpcMiddlewareClass,
  type NestTrpcMiddlewareOptions,
} from './nestjs';
export {
  MAX_TRUSTED_HOPS,
  type AuthContextOptions,
  type CsrfOptions,
  type TrpcAuth,
  type WebSocketOptions,
} from './options';
export type { FetchContextInput, NodeContextInput, WsContextInput } from './request';
export { authResponseMeta } from './response-meta';
export { returnToInput } from './return-to';
export {
  acceptedOutput,
  changePasswordInput,
  csrfTokenOutput,
  inspectPasswordResetInput,
  loginInput,
  loginOutput,
  reauthenticateInput,
  registerInput,
  requestPasswordResetInput,
  resendEmailVerificationInput,
  resetInspectionOutput,
  resetPasswordInput,
  resetTicketOutput,
  revokedOutput,
  revokeSessionInput,
  sessionListOutput,
  sessionSummaryOutput,
  userOutput,
  verificationRequestOutput,
  verifyEmailCodeInput,
  verifyEmailLinkInput,
  verifyPasswordResetCodeInput,
} from './schemas';
export {
  assertNoSecretQueries,
  findSecretQueries,
  type SecretQueryFinding,
} from './secret-queries';
