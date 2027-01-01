/**
 * API key routes: `route(handler, { apiKey: { scope } })`, a Route Handler
 * for a script, a CLI or a bot that sends a key from the API keys plugin
 * (`@noctcore/auth/api-keys`) in the `Authorization` header instead of a
 * session cookie.
 *
 * The key is checked by the plugin's own `verify` and `requireScope`, so its
 * rules hold unchanged: the key only from the `Authorization` header (a key
 * in the URL or a cookie, or the header sent twice, refuses the request),
 * the expiry, the failure windows, and the scope asked of `permits` for the
 * owner as the user store has them now.
 *
 * Why the CSRF check is skipped, and why that is safe: CSRF works because a
 * browser attaches cookies to a request any page makes. A route in this mode
 * never reads the session cookie or the trusted-device cookie
 * (`readSessionToken`, `readDeviceToken` and `validateRequest` are never
 * called), sets no cookie, and hands the body no session writer, so a cookie
 * gives a request nothing here. The one credential it accepts is the
 * `Authorization` header, which a browser never attaches on its own: a page
 * on another site can only send one it already knows, and then it holds the
 * key anyway. A request with both a session cookie and a key is the key
 * owner's; the cookie is not looked at. The cookie header still reaches
 * `verify`, which refuses a request that carries a key in a cookie.
 *
 * Every method exported through `route()` needs the key (GET, HEAD and
 * OPTIONS too; Next.js answers OPTIONS itself for a method the app does not
 * export). A refusal carries
 * the plugin's public code only, never its reason: 401 `invalid_token` with
 * `WWW-Authenticate: Bearer` for a missing, malformed, unknown, wrong,
 * expired or revoked key, a deleted or disabled owner, or a key outside the
 * header; 403 `forbidden` for a scope the key lacks or `permits` refuses;
 * 429 `rate_limited` with `Retry-After` when a failure window is full; 500
 * `internal` (logged by the error's name only) when a store throws.
 *
 * Guide: Build, "Use with Next.js" (API key routes); Learn, "API keys".
 */
import {
  AuthConfigError,
  toPublicError,
  type AuthFailure,
  type AuthUser,
  type RequestMeta,
} from '@noctcore/auth';
import type { VerifiedApiKey } from '@noctcore/auth/api-keys';
import type { NextApiKeyFlows, ResolvedOptions } from './options';
import { requestMeta } from './scope';

/** The options of a Route Handler that takes an API key and no session. */
export interface ApiKeyRouteOptions {
  readonly apiKey: {
    /**
     * The scope every request must hold, checked with the plugin's
     * `requireScope` (the key's scopes and `permits` for the owner now).
     * Required: a key route without a scope would serve every valid key.
     */
    readonly scope: string;
  };
}

/** What an API key route's body gets. No session, no cookie writer, no device token. */
export interface ApiKeyContext<U extends AuthUser = AuthUser> {
  /**
   * The key `verify` accepted on this request, already checked for the
   * route's scope. Hand it to `auth.apiKeys.requireScope` for any further
   * scope the body needs.
   */
  readonly apiKey: VerifiedApiKey & { readonly user: U };
  /** Client IP through the trusted hops, user agent and origin: pass it to the flows. */
  readonly meta: RequestMeta;
}

/** Why an API key route refused. Only these codes ever reach the caller. */
export type ApiKeyRefusalCode = 'invalid_token' | 'forbidden' | 'rate_limited' | 'internal';

const STATUS: Record<ApiKeyRefusalCode, number> = {
  invalid_token: 401,
  forbidden: 403,
  rate_limited: 429,
  internal: 500,
};

/** The session options an API key route cannot take: each one reads or guards a session. */
const SESSION_OPTIONS = [
  'session',
  'csrf',
  'role',
  'freshAuth',
  'allowEnrollment',
  'allowActions',
] as const;

/**
 * True when the route asked for the API key mode. Only an own property counts:
 * an inherited `apiKey` (on a prototype, a prototype getter or a polluted
 * `Object.prototype`) throws `AuthConfigError` at definition instead of
 * turning the route into a key route or silently falling back to a session
 * route.
 */
export function isApiKeyEntry(entry: object): entry is ApiKeyRouteOptions {
  if (!Object.hasOwn(entry, 'apiKey')) {
    if ('apiKey' in entry) {
      throw new AuthConfigError(
        'apiKey must be an own property of the route options, not inherited from a prototype',
      );
    }

    return false;
  }

  return (entry as { apiKey?: unknown }).apiKey !== undefined;
}

/**
 * Thrown where the route is defined: a key route without a scope, with a
 * scope the API keys plugin does not list, with a session option next to it
 * (it would never be read, so it could only mislead), or on an auth without
 * the API keys plugin. Returns the scope, read once from an own property here:
 * the route checks this copy on every request, so changing the options object
 * later, or a polluted prototype, changes nothing.
 */
export function assertApiKeyEntry(entry: ApiKeyRouteOptions, options: ResolvedOptions): string {
  // Object() so a missing or non-object `apiKey` reads as no own `scope`, not as a TypeError.
  const config = Object(entry.apiKey) as { scope?: unknown };
  const scope: unknown = Object.hasOwn(config, 'scope') ? config.scope : undefined;

  if (typeof scope !== 'string' || scope === '')
    throw new AuthConfigError('apiKey needs the scope every request must hold: { scope: string }');

  for (const name of SESSION_OPTIONS) {
    if (
      Object.hasOwn(entry, name) &&
      (entry as unknown as Readonly<Record<string, unknown>>)[name] !== undefined
    ) {
      throw new AuthConfigError(
        `An API key route reads no session and skips the CSRF check, so it cannot take \`${name}\``,
      );
    }
  }

  const flows = options.auth.apiKeys;

  if (typeof flows?.verify !== 'function' || typeof flows.requireScope !== 'function')
    throw new AuthConfigError('An API key route needs the apiKeys plugin in createAuth');

  if (flows.allowedScopes !== undefined && !flows.allowedScopes.includes(scope))
    throw new AuthConfigError(
      `apiKey scope "${scope}" is not in the apiKeys plugin's scopes, so every request would be refused with 403`,
    );

  return scope;
}

/**
 * The refusal an API key route answers with: the public code alone (never
 * the reason), with the headers a bearer API sends. A code outside the four
 * above answers `invalid_token`.
 */
function refusal(code: string, retryAfterSeconds?: number): Response {
  const known: ApiKeyRefusalCode = Object.hasOwn(STATUS, code)
    ? (code as ApiKeyRefusalCode)
    : 'invalid_token';

  const headers = new Headers();

  if (known === 'invalid_token') headers.set('www-authenticate', 'Bearer');

  if (known === 'rate_limited' && retryAfterSeconds !== undefined)
    headers.set('retry-after', String(retryAfterSeconds));

  return Response.json({ error: { code: known } }, { status: STATUS[known], headers });
}

function answer(failure: AuthFailure): Response {
  const { code, retryAfterSeconds } = toPublicError(failure);

  return refusal(code, retryAfterSeconds);
}

/**
 * Checks the key on one request: `verify`, then `requireScope` for the
 * route's scope. Reads the request's headers and URL and nothing of the
 * session.
 */
export async function checkApiKey<U extends AuthUser>(
  request: Request,
  options: ResolvedOptions,
  scope: string,
): Promise<
  | { readonly ok: true; readonly context: ApiKeyContext<U> }
  | { readonly ok: false; readonly response: Response }
> {
  const flows = options.auth.apiKeys as NextApiKeyFlows;

  // The meta reads headers only; the view holds no cookie to read.
  const view = {
    header: (name: string) => request.headers.get(name) ?? undefined,
    cookieHeader: null,
  };

  const meta = requestMeta(view, options.trustedHops);

  try {
    const verified = await flows.verify({ headers: request.headers, url: request.url, meta });

    if (!verified.ok) return { ok: false, response: answer(verified) };

    const allowed = await flows.requireScope(verified.value, scope, meta);

    if (!allowed.ok) return { ok: false, response: answer(allowed) };

    // The key's owner comes from the same user store `createNextAuth` inferred `U` from.
    const apiKey = verified.value as ApiKeyContext<U>['apiKey'];

    return { ok: true, context: { apiKey, meta } };
  } catch (error) {
    // Only the error's name: a store error can carry the key id or more.
    options.auth.context.logger.error('Could not check the API key', {
      error: error instanceof Error ? error.name : typeof error,
    });

    return { ok: false, response: refusal('internal') };
  }
}
