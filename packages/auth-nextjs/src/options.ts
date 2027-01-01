/**
 * The adapter's settings, checked once when `createNextAuth` runs, so a weak
 * CSRF secret, an empty origin allowlist or a nonsense hop count stops the
 * app at startup instead of letting it run with a check that quietly passes
 * everything.
 */
import {
  AuthConfigError,
  productionCheckOnBoot,
  type ProductionCheckSetting,
  resolveCsrfSettings,
  resolveSameSite,
  type AuthResult,
  type AuthUser,
  type Clock,
  type CookieSpec,
  type CsrfSettings,
  type RequestMeta,
  type SessionCookieConfig,
  type StoredSession,
  type ValidatedSession,
} from '@noctcore/auth';
import type { VerifiedApiKey, VerifyApiKeyInput } from '@noctcore/auth/api-keys';

/** The API keys plugin's flows an API key route calls (`auth.apiKeys` when the plugin is installed). */
export interface NextApiKeyFlows {
  /**
   * The scopes the plugin's allowlist holds. A route defined with a scope
   * outside it throws; an auth that does not expose the list is not checked.
   */
  readonly allowedScopes?: readonly string[];
  verify(input: VerifyApiKeyInput): Promise<AuthResult<VerifiedApiKey>>;
  requireScope(
    verified: VerifiedApiKey,
    scope: string,
    meta?: RequestMeta,
  ): Promise<AuthResult<void>>;
}

/**
 * The part of a `createAuth` result the adapter uses. Any `createAuth(...)`
 * result fits, whatever its user type, session attributes or plugins.
 */
export interface NextAuthCore<U extends AuthUser = AuthUser, A = unknown> {
  readonly cookieName: string;
  /** Name of the trusted-device cookie (`__Host-device` when secure). Missing on a hand-made stand-in: derived from `cookieName`. */
  readonly deviceCookieName?: string;
  readSessionToken(cookieHeader: string | null | undefined): string | null;
  readDeviceToken(cookieHeader: string | null | undefined): string | null;
  validateRequest(input: {
    token: string | null | undefined;
    meta?: RequestMeta;
  }): Promise<AuthResult<ValidatedSession<A>>>;
  requireFreshAuth(
    session: StoredSession<A>,
    options?: { readonly action?: string },
  ): AuthResult<void>;
  logout(input: { token: string | null | undefined; meta: RequestMeta }): Promise<{
    cookie: CookieSpec;
  }>;
  /**
   * The API keys plugin's flows, there when `createAuth` installed
   * `apiKeys(...)`. Only a route defined with the `apiKey` option calls
   * them; such a route throws an `AuthConfigError` where it is defined when
   * they are missing.
   */
  readonly apiKeys?: NextApiKeyFlows;
  /**
   * The two-factor plugin's flows, when `createAuth` installed `twoFactor(...)`.
   * Read only for `trustedDeviceCookieName` so `setCookie` refuses overwriting it.
   */
  readonly twoFactor?: { readonly trustedDeviceCookieName?: string };
  readonly context: {
    readonly users: { findById(id: string): Promise<U | null> };
    readonly clock: Clock;
    readonly logger: {
      error(message: string, context?: Record<string, unknown>): void;
    };
    /**
     * The session cookie config. The CSRF, pre-session and blank session
     * cookies take their `SameSite` from it, per request `Origin`, exactly as
     * the session cookie does. Missing (a hand-made stand-in): `Lax`.
     */
    readonly cookie?: SessionCookieConfig;
  };
}

export interface NextCsrfOptions {
  /**
   * Signs the double-submit token. At least 32 bytes each, and not the auth
   * secret. Current secret first, previous ones after it during a rollover.
   */
  readonly secrets: readonly (string | Uint8Array)[];
  /** Origins allowed to send unsafe requests and Server Actions, such as `https://app.example`. */
  readonly allowedOrigins: readonly string[];
  /** Accept `Sec-Fetch-Site: same-site` too, for sibling subdomains you trust. Default false. */
  readonly allowSameSite?: boolean;
  /**
   * Exact origins allowed to send unsafe requests from another site (a
   * desktop shell on its own scheme). The double-submit token is still
   * required. Default none.
   */
  readonly crossSiteOrigins?: readonly string[];
  /** Header a Route Handler reads the token from. Default `x-csrf-token`. */
  readonly headerName?: string;
  /** Form field a Server Action reads the token from. Default `csrf_token`. */
  readonly fieldName?: string;
}

export interface NextAuthOptions<U extends AuthUser = AuthUser, A = unknown> {
  /**
   * The `createAuth(...)` result. Its user type and session attributes are
   * inferred from it, so the sessions the helpers return go straight back
   * into its flows (`auth.sessions.list(session)`) without a cast.
   */
  readonly auth: NextAuthCore<U, A>;
  /**
   * How many reverse proxies in front of Next.js append to
   * `X-Forwarded-For` (a CDN, a load balancer), 0 when the server is exposed
   * directly. Next.js gives an app no socket address: it writes the peer
   * address into `X-Forwarded-For` only when the request carries none, so
   * with 0 a client that sends its own header chooses the IP the rate limits
   * see. Setting `trustedHops` larger than the real number of proxies that
   * append also lets a client choose its IP (stepping into client-written
   * entries or clamping to the leftmost entry). See the Build guide,
   * "Use with Next.js".
   */
  readonly trustedHops: number;
  readonly csrf: NextCsrfOptions;
  /**
   * The production readiness check (`checkProduction` in the core), run at
   * boot when `NODE_ENV` is `production`. Left out, its findings are
   * logged through the auth's logger and the app starts (the default
   * logger drops them: pass a `logger` to `createAuth` to see them). `true` or
   * `{ accept: [...] }` turns on the boot assertion: an error-level finding
   * whose id is not in `accept` stops the start with a message naming it.
   * `false` skips the check. See "Going to production" in the docs.
   */
  readonly productionCheck?: ProductionCheckSetting;
  /**
   * The user's roles, for `requireRole` and the `role` guard option. Called
   * with the user just loaded from the store, so a role change takes effect
   * on the next request.
   */
  readonly roles?: (user: U) => readonly string[] | Promise<readonly string[]>;
}

/** The options after the startup checks. */
export interface ResolvedOptions {
  readonly auth: NextAuthCore;
  readonly trustedHops: number;
  readonly roles: ((user: AuthUser) => readonly string[] | Promise<readonly string[]>) | undefined;
  /** True when the session cookie is `__Host-` prefixed, so the adapter's cookies are Secure too. */
  readonly secure: boolean;
  /** The session cookie config the adapter's cookies take their `SameSite` from. */
  readonly cookie: SessionCookieConfig;
  readonly csrf: CsrfSettings & { readonly fieldName: string };
}

/**
 * The most proxy hops the adapter will trust. Real deployments run one to
 * three; a larger number is far more likely a typo than a chain, and would
 * trust entries a client wrote.
 */
export const MAX_TRUSTED_HOPS = 16;

const FIELD = /^[A-Za-z0-9_-]+$/u;

export function resolveOptions<U extends AuthUser, A>(
  options: NextAuthOptions<U, A>,
): ResolvedOptions {
  const { auth, csrf, trustedHops } = options;

  if (!auth || typeof auth.validateRequest !== 'function') {
    throw new AuthConfigError('createNextAuth needs the createAuth(...) result as `auth`');
  }

  if (options.roles !== undefined && typeof options.roles !== 'function')
    throw new AuthConfigError('roles must be a function of the user');

  // Next.js gives the app no socket to check a proxy list against, so only a count.
  if (!Number.isInteger(trustedHops) || trustedHops < 0 || trustedHops > MAX_TRUSTED_HOPS) {
    throw new AuthConfigError(
      `trustedHops must be a whole number of proxies from 0 to ${MAX_TRUSTED_HOPS}`,
    );
  }

  // The session cookie is `__Host-` prefixed exactly when it is Secure, and
  // the CSRF cookies follow it, so one setting decides all three.
  const secure = auth.cookieName.startsWith('__Host-');
  const resolvedCsrf = resolveCsrfSettings(csrf, secure);
  const fieldName: unknown = csrf.fieldName ?? 'csrf_token';

  if (typeof fieldName !== 'string' || !FIELD.test(fieldName))
    throw new AuthConfigError('csrf.fieldName must be letters, digits, `_` and `-`');

  // The adapter's cookies are Secure exactly when the session cookie is, so
  // SameSite resolves against that: `None` without Secure is refused here for
  // a fixed value, and by `resolveSameSite` (before any cookie is built) for
  // a function.
  const cookie: SessionCookieConfig = { ...auth.context.cookie, secure };

  if (typeof cookie.sameSite !== 'function') resolveSameSite(cookie, undefined);

  // After the settings above are checked, so a broken one is refused by name first.
  productionCheckOnBoot(auth, options.productionCheck, {
    trustedHops,
    csrf,
    logger: auth.context.logger,
  });

  return {
    auth,
    trustedHops,
    roles: options.roles as ResolvedOptions['roles'],
    secure,
    cookie,
    csrf: { ...resolvedCsrf, fieldName },
  };
}
