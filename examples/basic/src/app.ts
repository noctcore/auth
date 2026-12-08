/**
 * A small JSON API on node:http that uses every piece a real app needs:
 * Prisma for users and tokens, Redis for sessions and rate limits, Argon2id,
 * the session cookie, and CSRF protection (Origin allowlist, Sec-Fetch-Site
 * when the browser sends it, and a signed double-submit token bound to the
 * session, or before sign-in to a random per-browser pre-session id), and
 * the trusted-device cookie, set with every new session, that lets the
 * owner's correct password through an account lock.
 *
 * Routes:
 *   GET  /api/csrf          issue a CSRF token (cookie + body)
 *   POST /api/register      { email, password }
 *   POST /api/login         { email, password, rememberMe? }
 *   POST /api/verify-email  { code }                 signed in
 *   GET  /api/me                                      signed in
 *   GET  /api/sessions                                signed in
 *   POST /api/logout
 *
 * Organisations, with the membership guards (`@noctcore/auth/membership`):
 *   POST   /api/orgs                                  signed in; the caller becomes its owner
 *   POST   /api/orgs/:org/members/:user   { role }   change a role (owners for the owner role)
 *   DELETE /api/orgs/:org/members/:user              remove a member (owners for an owner)
 *
 * Sign-in through an OpenID Connect provider (`@noctcore/auth/oauth`), when
 * `oidc` is configured, as `idp`; and through Google, GitHub and Discord, as
 * `google`, `github` and `discord`, each when its credentials are in
 * `providers`. For each provider id:
 *   GET  /api/oauth/:id/authorize?returnTo=    redirect to the provider (sets the state cookie)
 *   GET  /api/oauth/:id/callback               the provider sends the browser back here
 *   POST /api/oauth/:id/link                   signed in, fresh: { url } to send the browser to
 *   POST /api/oauth/:id/unlink                 signed in, fresh
 *   GET  /api/oauth/accounts                   signed in: the linked providers
 *
 * Signing a CLI in through the browser (`@noctcore/auth/device-code`), with
 * an API key as the credential (`@noctcore/auth/api-keys`). The two CLI
 * routes take no cookie, so they skip the CSRF check; the browser routes
 * keep it. `src/device-cli.ts` is the CLI side.
 *   POST /api/device/code     { client_id, device_name, scope? }       the CLI starts
 *   POST /api/device/token    { client_id, device_code }               the CLI polls
 *   POST /api/device/lookup   { user_code }                            signed in: what asks
 *   POST /api/device/approve  { user_code, started_on_my_device, second_factor? }   signed in, fresh
 *   POST /api/device/deny     { user_code }                            signed in
 *   GET  /api/keys/whoami     Authorization: Bearer <key>              the key's owner and scopes
 *
 * There is no route that adds someone by user id: adding a user who never
 * asked to join is app policy, and this example leaves it out. A full app
 * lets members join through an invitation they accept
 * (`@noctcore/auth/invitations`); this example does not wire one.
 */
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  clientIp,
  createAuth,
  createCsrfToken,
  enforceNoStore,
  parseCookieHeader,
  serializeCookie,
  toPublicError,
  verifyCsrfToken,
  verifyFetchSite,
  verifyRequestOrigin,
  type AuthFailure,
  type CookieSpec,
  type Duration,
  type Mailer,
  type RequestMeta,
  type StoredSession,
} from '@noctcore/auth';
import { apiKeys } from '@noctcore/auth/api-keys';
import { argon2id } from '@noctcore/auth/argon2';
import { deviceCode } from '@noctcore/auth/device-code';
import { membership } from '@noctcore/auth/membership';
import { discord, github, google, oauth, oidc, type OAuthProvider } from '@noctcore/auth/oauth';
import {
  PrismaApiKeyStore,
  PrismaMembershipStore,
  PrismaProviderAccountStore,
  prismaStores,
} from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import type { Redis } from 'ioredis';
import type { PrismaClient } from './generated/prisma/client';

export interface AppOptions {
  readonly prisma: PrismaClient;
  readonly redis: Redis;
  readonly mailer: Mailer;
  /** The app's own origin, e.g. https://app.example. */
  readonly origin: string;
  /** At least 32 bytes: code HMACs and trusted-device tokens. */
  readonly secret: string;
  /** At least 32 bytes, and different from `secret`: signs CSRF tokens only. */
  readonly csrfSecret: string;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** Key prefix in Redis, so several apps can share one. */
  readonly redisPrefix?: string;
  /** An OpenID Connect provider to sign in with, as `idp`. Leave out to run without one. */
  readonly oidc?: {
    readonly issuer: string;
    readonly clientId: string;
    readonly clientSecret: string;
    /** Registered with the provider: https, or http on localhost for development. */
    readonly redirectUri: string;
    /** The fetch the plugin sends discovery, keys and the code exchange through. Default: the global one. */
    readonly fetch?: typeof fetch;
  };
  /** The device-code poll interval. Default 5 seconds; the tests use 1. */
  readonly deviceInterval?: Duration;
  /** Google, GitHub and Discord, each on when its credentials are given. */
  readonly providers?: {
    readonly google?: ProviderCredentials;
    readonly github?: ProviderCredentials;
    readonly discord?: ProviderCredentials;
    /** The fetch every provider's requests go through, `oidc`'s too. Default: `oidc.fetch`, else the global one. */
    readonly fetch?: typeof fetch;
  };
}

/** What a provider's developer console gives you, and the callback URL you registered there. */
export interface ProviderCredentials {
  readonly clientId: string;
  readonly clientSecret: string;
  /** `<origin>/api/oauth/<id>/callback`: https, or http on localhost for development. */
  readonly redirectUri: string;
}

const STATUS: Record<string, number> = {
  invalid_credentials: 401,
  session_expired: 401,
  rate_limited: 429,
  account_locked: 423,
  fresh_auth_required: 403,
  forbidden: 403,
  oauth_account_in_use: 409,
  last_sign_in_method: 409,
  self_target: 403,
  last_admin: 409,
  captcha_unavailable: 503,
  invalid_token: 400,
  second_factor_required: 403,
  invalid_second_factor: 403,
};

/** What a CLI may ask for; each must also be on the API key allowlist. */
const CLI_SCOPES = ['repo:read', 'repo:write'];

/** The device-code routes the CLI calls: no cookie is read, so no CSRF check applies. */
const CLI_ROUTES: ReadonlySet<string> = new Set([
  'POST /api/device/code',
  'POST /api/device/token',
]);

/** /api/oauth/:provider/:action */
const OAUTH = /^\/api\/oauth\/([a-z0-9-]{1,32})\/(authorize|callback|link|unlink)$/u;

/** /api/orgs/:org/members/:user */
const MEMBERS = /^\/api\/orgs\/([0-9a-f]{16})\/members\/([^/]+)$/u;

/** The decoded path segment, or null for a malformed escape such as a lone `%`. */
function decodeSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

export function createApp(options: AppOptions) {
  if (options.secret === options.csrfSecret)
    throw new Error('Use separate secrets for auth and CSRF');

  const secret = new TextEncoder().encode(options.secret);
  const csrfSecret = new TextEncoder().encode(options.csrfSecret);

  const { users, tokens } = prismaStores({
    delegate: options.prisma.user,
    tokenDelegate: options.prisma.authToken,
  });

  const { sessions, counters } = redisStores(options.redis, {
    prefix: options.redisPrefix ?? 'example:',
  });

  // Who belongs to which organisation, written only through this store.
  const members = new PrismaMembershipStore({
    client: options.prisma,
    member: options.prisma.authMember,
    scope: options.prisma.authMemberScope,
  });

  // Every provider goes through the same plugin and the same linking rules.
  const named = options.providers ?? {};

  const providers: OAuthProvider[] = [
    ...(options.oidc
      ? [
          oidc({
            id: 'idp',
            issuer: options.oidc.issuer,
            clientId: options.oidc.clientId,
            clientSecret: options.oidc.clientSecret,
            redirectUri: options.oidc.redirectUri,
          }),
        ]
      : []),
    ...(named.google ? [google(named.google)] : []),
    ...(named.github ? [github(named.github)] : []),
    ...(named.discord ? [discord(named.discord)] : []),
  ];

  const oauthFetch = named.fetch ?? options.oidc?.fetch;

  // Provider accounts, keyed on the provider and its subject, never the address.
  const oauthPlugin = providers.length
    ? oauth({
        store: new PrismaProviderAccountStore({
          client: options.prisma,
          account: options.prisma.authProviderAccount,
          owner: options.prisma.authProviderAccountOwner,
        }),
        providers,
        returnTo: { allowed: ['/app/', '/settings'] },
        ...(oauthFetch ? { http: { fetch: oauthFetch } } : {}),
      })
    : null;

  // Keys for CLIs, made only through a device login here. Every signed-in
  // user may hold the CLI scopes; a real app asks its own permission model.
  const keys = apiKeys({
    store: new PrismaApiKeyStore(options.prisma.authApiKey),
    prefix: 'example',
    scopes: CLI_SCOPES,
    permits: ({ scope }) => CLI_SCOPES.includes(scope),
    isActive: 'no-disabled-accounts',
  });

  const auth = createAuth({
    stores: { users, tokens, sessions, counters },
    password: { hasher: argon2id(), breachCheck: false },
    session: { cookie: { secure: options.secureCookies } },
    secret,
    urls: { resetPassword: (token) => `${options.origin}/reset-password#${token}` },
    mailer: options.mailer,
    plugins: [
      membership({
        store: members,
        // The last owner or admin of an organisation can be neither demoted nor removed.
        adminRoles: ['owner', 'admin'],
        canManage: ({ actor, action, from, to }) => {
          // Nobody is added by user id here (see the route list above).
          if (action === 'add') return false;

          if (actor.role === 'owner') return true;

          // An admin manages members and admins, never an owner or the owner role.
          return actor.role === 'admin' && from !== 'owner' && to !== 'owner';
        },
        // Roles are read from the store on every request and never copied into
        // sessions, so a role change has no session to revoke.
      }),
      ...(oauthPlugin ? [oauthPlugin] : []),
      keys,
      // Listed after the keys plugin it mints through.
      deviceCode({
        store: tokens,
        verificationUri: `${options.origin}/device`,
        clients: { 'example-cli': { name: 'Example CLI' } },
        scopes: CLI_SCOPES,
        credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
        ...(options.deviceInterval === undefined ? {} : { interval: options.deviceInterval }),
      }),
    ],
  });

  // The plugin is optional here, so its flows are typed by hand.
  type OAuthFlows = ReturnType<NonNullable<NonNullable<typeof oauthPlugin>['flows']>>;
  const oauthFlows = oauthPlugin ? (auth as unknown as { oauth: OAuthFlows }).oauth : null;

  const csrfCookieName = options.secureCookies ? '__Host-csrf' : 'csrf';
  const preSessionCookieName = options.secureCookies ? '__Host-presession' : 'presession';
  const PRE_SESSION = /^[0-9a-f]{32}$/u;

  /** A random id per logged-out browser, so a CSRF token minted in one browser fails in every other. */
  function newPreSession(): { id: string; spec: CookieSpec } {
    const id = randomBytes(16).toString('hex');

    return {
      id,
      spec: {
        name: preSessionCookieName,
        value: id,
        attributes: { httpOnly: true, secure: options.secureCookies, sameSite: 'lax', path: '/' },
      },
    };
  }

  /** Signed in: bound to the session. Signed out: bound to the browser's pre-session id. */
  function binding(
    session: StoredSession<unknown> | null,
    preSession: string | null,
  ): string | null {
    if (session) return `session:${session.id}`;

    return preSession ? `pre:${preSession}` : null;
  }

  function csrfCookie(bound: string): { spec: CookieSpec; token: string } {
    const token = createCsrfToken(csrfSecret, bound);

    return {
      token,
      spec: {
        name: csrfCookieName,
        value: token,
        // Readable by the page, which echoes it in the X-CSRF-Token header.
        attributes: { httpOnly: false, secure: options.secureCookies, sameSite: 'lax', path: '/' },
      },
    };
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', options.origin);
    const method = req.method ?? 'GET';
    const cookies = parseCookieHeader(req.headers.cookie);

    const meta: RequestMeta = {
      ip:
        clientIp({
          remoteAddress: req.socket.remoteAddress,
          forwardedFor: req.headers['x-forwarded-for'],
          trustedHops: 0,
        }) ?? 'unknown',
      userAgent: req.headers['user-agent'] ?? '',
      ...(req.headers.origin ? { origin: req.headers.origin } : {}),
    };

    const sessionToken = cookies.get(auth.cookieName) ?? null;

    const validated = sessionToken
      ? await auth.validateRequest({ token: sessionToken, meta })
      : null;

    const session = validated?.ok ? validated.value : null;
    const cookiePreSession = cookies.get(preSessionCookieName);

    const preSession =
      cookiePreSession && PRE_SESSION.test(cookiePreSession) ? cookiePreSession : null;

    // CSRF, for every unsafe method: the Origin must be ours, Sec-Fetch-Site
    // must say same-origin whenever the browser sends it, and the
    // double-submit token must match the cookie and be bound to this session
    // (or, signed out, to this browser's pre-session id).
    if (method !== 'GET' && method !== 'HEAD' && !CLI_ROUTES.has(`${method} ${url.pathname}`)) {
      const secFetchSite = req.headers['sec-fetch-site'];

      const originOk = verifyRequestOrigin({
        method,
        origin: req.headers.origin,
        allowedOrigins: [options.origin],
      });

      const siteOk =
        secFetchSite === undefined ||
        verifyFetchSite({ method, secFetchSite: String(secFetchSite) });

      const bound = binding(session, preSession);

      const tokenOk =
        bound !== null &&
        verifyCsrfToken({
          cookieToken: cookies.get(csrfCookieName),
          headerToken: header(req, 'x-csrf-token'),
          binding: bound,
          secrets: [csrfSecret],
        });

      if (!originOk || !siteOk || !tokenOk) return send(res, 403, { error: { code: 'forbidden' } });
    }

    const route = `${method} ${url.pathname}`;
    const body = method === 'POST' ? await readJson(req) : {};

    switch (route) {
      case 'GET /api/csrf': {
        const fresh = session || preSession ? null : newPreSession();
        const csrf = csrfCookie(binding(session, preSession ?? fresh?.id ?? null) ?? '');

        return send(
          res,
          200,
          { csrfToken: csrf.token },
          fresh ? [fresh.spec, csrf.spec] : [csrf.spec],
        );
      }

      case 'POST /api/register': {
        const result = await auth.register({
          email: str(body['email']),
          password: str(body['password']),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return send(res, 202, { status: 'check-your-email' });
      }

      case 'POST /api/login': {
        const result = await auth.login({
          email: str(body['email']),
          password: str(body['password']),
          rememberMe: body['rememberMe'] === true,
          deviceToken: auth.readDeviceToken(req.headers.cookie),
          meta,
        });

        if (!result.ok) return failure(res, result);

        if (result.value.kind === 'challenge') {
          return send(res, 200, {
            challenge: result.value.challenge,
            methods: result.value.methods,
          });
        }

        return signedIn(res, result.value.session.cookie, result.value.session.session, {}, [
          result.value.session.deviceCookie,
        ]);
      }

      case 'POST /api/verify-email': {
        if (!session)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        const result = await auth.verifyEmailCode({ session, code: str(body['code']), meta });

        if (!result.ok) return failure(res, result);
        if (!result.value.session) return send(res, 200, { verified: true });

        return signedIn(
          res,
          result.value.session.cookie,
          result.value.session.session,
          { verified: true },
          [result.value.session.deviceCookie],
        );
      }

      case 'GET /api/me': {
        if (!session)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        const user = await users.findById(session.userId);

        if (!user)
          return failure(res, { ok: false, code: 'session_expired', reason: 'user_missing' });

        return send(res, 200, { user });
      }

      case 'GET /api/sessions': {
        if (!session)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        return send(res, 200, { sessions: await auth.sessions.list(session) });
      }

      // Signs out one device by the `handle` the session list showed (never a store key).
      case 'POST /api/sessions/revoke': {
        if (!session)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        const result = await auth.sessions.revoke({ session, handle: str(body['handle']), meta });

        if (!result.ok) return failure(res, result);

        // `result.value.sessionId` is the store key: server-side only.
        return send(res, 200, { revoked: result.value.revoked });
      }

      case 'POST /api/logout': {
        const { cookie } = await auth.logout({ token: sessionToken, meta });
        // Signed out again: a fresh pre-session id, and a token bound to it.
        const fresh = newPreSession();
        const csrf = csrfCookie(binding(null, fresh.id) ?? '');

        return send(res, 200, { csrfToken: csrf.token }, [cookie, fresh.spec, csrf.spec]);
      }

      case 'POST /api/orgs': {
        if (!session)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        // A server-made id: nobody can claim an organisation that already exists.
        const orgId = randomBytes(8).toString('hex');

        await members.addMember({ scope: orgId, userId: session.userId, role: 'owner' });

        return send(res, 201, { orgId });
      }

      case 'GET /api/oauth/accounts': {
        if (!session || !oauthFlows)
          return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

        const result = await oauthFlows.accounts(session);

        return result.ok ? send(res, 200, { accounts: result.value }) : failure(res, result);
      }

      case 'POST /api/device/code': {
        const result = await auth.deviceCode.start({
          clientId: str(body['client_id']),
          deviceName: str(body['device_name']),
          scopes: str(body['scope']).split(' ').filter(Boolean),
          meta,
        });

        if (!result.ok) return failure(res, result);

        // RFC 8628 names; no verification_uri_complete, so the code is never in a link.
        return send(res, 200, {
          device_code: result.value.deviceCode,
          user_code: result.value.userCode,
          verification_uri: result.value.verificationUri,
          expires_in: result.value.expiresIn,
          interval: result.value.interval,
        });
      }

      case 'POST /api/device/token': {
        const result = await auth.deviceCode.poll({
          clientId: str(body['client_id']),
          deviceCode: str(body['device_code']),
          meta,
        });

        if (!result.ok)
          return send(res, 400, {
            error: result.error,
            ...(result.interval === undefined ? {} : { interval: result.interval }),
          });

        const credential = result.value;

        if (credential.kind !== 'api-key') return send(res, 500, { error: 'server_error' });

        return send(res, 200, {
          access_token: credential.token,
          token_type: 'Bearer',
          scope: credential.key.scopes.join(' '),
        });
      }

      case 'POST /api/device/lookup':
      case 'POST /api/device/approve':
      case 'POST /api/device/deny':
        return handleDevice(res, url.pathname, body, session, meta);

      case 'GET /api/keys/whoami': {
        const key = await auth.apiKeys.verify({
          headers: req.headersDistinct,
          url: url.href,
          meta,
        });

        if (!key.ok) return failure(res, key);

        return send(res, 200, { email: key.value.user.email, scopes: key.value.scopes });
      }

      default:
        if (OAUTH.test(url.pathname)) return handleOAuth(req, res, url, method, session, meta);

        return handleMembers(res, url, method, body, session, meta);
    }
  }

  /**
   * The OAuth routes. The callback is a top-level navigation from the
   * provider, so it answers with a redirect: to the checked return path on
   * success, to the sign-in page with the error code otherwise, clearing the
   * state cookie either way.
   */
  async function handleOAuth(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
    session: StoredSession<Record<string, never>> | null,
    meta: RequestMeta,
  ): Promise<void> {
    const [, provider = '', action = ''] = OAUTH.exec(url.pathname) ?? [];

    if (!oauthFlows) return send(res, 404, { error: { code: 'not_found' } });

    if (method === 'GET' && action === 'authorize') {
      const result = await oauthFlows.authorize({
        provider,
        returnTo: url.searchParams.get('returnTo'),
        meta,
      });

      if (!result.ok) return found(res, `/sign-in?error=${result.code}`);

      return found(res, result.value.url, [result.value.cookie]);
    }

    if (method === 'GET' && action === 'callback') {
      const result = await oauthFlows.callback({
        provider,
        params: url.searchParams,
        cookieHeader: req.headers.cookie,
        session,
        meta,
      });

      const clear = result.clearStateCookie;

      if (!result.ok) return found(res, `/sign-in?error=${result.code}`, [clear]);

      const outcome = result.value;

      // A second factor is due. This example wires no second factor, so this
      // never happens here. An app with the two-factor plugin sends the
      // browser to its second-factor page with the challenge in the fragment
      // (never a query, so no server log or Referer sees it) and `returnTo`
      // carried along, then finishes with `twoFactor.verifyChallenge`; the
      // Generic OIDC guide shows the whole route.
      if (outcome.kind === 'challenge')
        return found(
          res,
          `/sign-in?error=second_factor_required&returnTo=${encodeURIComponent(outcome.returnTo)}`,
          [clear],
        );

      if (outcome.kind === 'linked') return found(res, outcome.returnTo, [clear]);

      // A new session means a new CSRF binding.
      const csrf = csrfCookie(binding(outcome.session.session, null) ?? '');

      return found(res, outcome.returnTo, [
        clear,
        outcome.session.cookie,
        outcome.session.deviceCookie,
        csrf.spec,
      ]);
    }

    if (!session) return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

    if (method === 'POST' && action === 'link') {
      const result = await oauthFlows.authorizeLink({ session, provider, meta });

      return result.ok
        ? send(res, 200, { url: result.value.url }, [result.value.cookie])
        : failure(res, result);
    }

    if (method === 'POST' && action === 'unlink') {
      const result = await oauthFlows.unlink({ session, provider, meta });

      return result.ok ? send(res, 200, { unlinked: true }) : failure(res, result);
    }

    return send(res, 404, { error: { code: 'not_found' } });
  }

  /**
   * The browser side of a device login: what the code asks for, then approve
   * or deny. The approval answers a confirmation only; the key goes to the
   * CLI's next poll.
   */
  async function handleDevice(
    res: ServerResponse,
    path: string,
    body: Record<string, unknown>,
    session: StoredSession<Record<string, never>> | null,
    meta: RequestMeta,
  ): Promise<void> {
    if (!session) return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

    const userCode = str(body['user_code']);

    if (path === '/api/device/lookup') {
      const result = await auth.deviceCode.lookup({ session, userCode, meta });

      return result.ok ? send(res, 200, { login: result.value }) : failure(res, result);
    }

    if (path === '/api/device/deny') {
      const result = await auth.deviceCode.deny({ session, userCode, meta });

      return result.ok ? send(res, 200, { denied: true }) : failure(res, result);
    }

    // The page asks "I started this on my own device" as its own unchecked box.
    if (body['started_on_my_device'] !== true)
      return send(res, 400, { error: { code: 'confirmation_required' } });

    const secondFactor = str(body['second_factor']);

    const result = await auth.deviceCode.approve({
      session,
      userCode,
      startedOnMyDevice: true,
      ...(secondFactor ? { secondFactor } : {}),
      meta,
    });

    return result.ok ? send(res, 200, { approved: true }) : failure(res, result);
  }

  /** The member routes. The flows refuse self-targets and the last admin, and revoke on change. */
  async function handleMembers(
    res: ServerResponse,
    url: URL,
    method: string,
    body: Record<string, unknown>,
    session: StoredSession<Record<string, never>> | null,
    meta: RequestMeta,
  ): Promise<void> {
    const match = MEMBERS.exec(url.pathname);

    if (!match) return send(res, 404, { error: { code: 'not_found' } });
    if (!session) return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });

    const scope = match[1] ?? '';
    const userId = decodeSegment(match[2] ?? '');

    if (userId === null) return send(res, 400, { error: { code: 'invalid_request' } });

    if (method === 'POST') {
      const result = await auth.membership.changeRole({
        session,
        scope,
        userId,
        role: str(body['role']),
        meta,
      });

      return result.ok ? send(res, 200, { member: result.value }) : failure(res, result);
    }

    if (method === 'DELETE') {
      const result = await auth.membership.remove({ session, scope, userId, meta });

      return result.ok ? send(res, 200, { removed: true }) : failure(res, result);
    }

    return send(res, 404, { error: { code: 'not_found' } });
  }

  /** A new session means a new CSRF binding: hand out both. */
  function signedIn(
    res: ServerResponse,
    cookie: CookieSpec,
    session: StoredSession<unknown>,
    extra: object = {},
    more: CookieSpec[] = [],
  ) {
    const csrf = csrfCookie(binding(session, null) ?? '');

    return send(res, 200, { ...extra, csrfToken: csrf.token }, [cookie, csrf.spec, ...more]);
  }

  const server: Server = createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      process.stderr.write(
        `request failed: ${error instanceof Error ? error.stack : String(error)}\n`,
      );

      if (!res.headersSent) send(res, 500, { error: { code: 'internal' } });
    });
  });

  return { server, auth };
}

function failure(res: ServerResponse, result: AuthFailure) {
  const error = toPublicError(result);

  const headers: Record<string, string> = error.retryAfterSeconds
    ? { 'retry-after': String(error.retryAfterSeconds) }
    : {};

  return send(res, STATUS[error.code] ?? 400, { error }, [], headers);
}

function send(
  res: ServerResponse,
  status: number,
  body: unknown,
  cookies: CookieSpec[] = [],
  headers: Record<string, string> = {},
) {
  // Every answer here is about a session or sets a cookie: private, no-store,
  // whatever a caller passes in `headers` (the core's `enforceNoStore`).
  enforceNoStore(res);

  res.writeHead(status, {
    'content-type': 'application/json',
    'referrer-policy': 'no-referrer',
    ...headers,
    ...(cookies.length ? { 'set-cookie': cookies.map(serializeCookie) } : {}),
  });

  res.end(JSON.stringify(body));
}

/**
 * A 302. Every location handed in is fixed, the provider's authorization URL
 * the plugin built and checked, or a return path the plugin checked against
 * its allowlist when the flow started (never a value read from the callback).
 */
function found(res: ServerResponse, location: string, cookies: CookieSpec[] = []) {
  enforceNoStore(res);

  res.writeHead(302, {
    location,
    'referrer-policy': 'no-referrer',
    ...(cookies.length ? { 'set-cookie': cookies.map(serializeCookie) } : {}),
  });

  res.end();
}

function header(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];

  return Array.isArray(value) ? value[0] : value;
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const type = (req.headers['content-type'] ?? '').split(';')[0]?.trim().toLowerCase();

  if (type !== 'application/json') return {};

  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of req) {
    size += (chunk as Buffer).length;

    if (size > 16_384) return {};

    chunks.push(chunk as Buffer);
  }

  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));

    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
