/**
 * A JSON API on node:http that uses every plugin a real app needs: Prisma for
 * users and tokens, Redis for sessions and rate limits, Argon2id, the session
 * cookie, CSRF protection, and the trusted-device cookie, set with every new
 * session, that lets the owner's correct password through an account lock.
 *
 * This file builds the app and runs each request through the same three steps:
 * parse it (cookies, client address, session), check CSRF on an unsafe method,
 * hand it to the route that matches. Each feature is one file in `routes/` that
 * lists its own routes, so a reader can copy one:
 *
 *   csrf.ts                  GET  /api/csrf, and the CSRF checks
 *   routes/sign-up.ts        POST /api/register
 *   routes/sign-in.ts        POST /api/login, /api/logout, /api/reauthenticate,
 *                            GET /api/me, /api/sessions, POST /api/sessions/revoke
 *   routes/verify-email.ts   POST /api/verify-email (code), GET /verify-email and
 *                            POST /api/verify-email/link (link)
 *   routes/password-reset.ts POST /api/password/forgot, GET /reset-password,
 *                            POST /api/password/reset
 *   routes/two-factor.ts     /api/2fa/*, POST /api/login/second-factor
 *   routes/oauth.ts          /api/oauth/:id/*
 *   routes/api-keys.ts       GET /api/keys/whoami
 *   routes/device-code.ts    /api/device/*
 *   routes/orgs.ts           /api/orgs and its members
 *   routes/invitations.ts    /api/orgs/:org/invitations, /api/invitations/*, GET /invite
 *   routes/email-change.ts   /api/email/change/*, GET /revert-email-change
 *
 * The plugins and their rules are wired in `auth.ts`.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  clientIp,
  parseCookieHeader,
  productionCheckOnBoot,
  type RequestMeta,
} from '@noctcore/auth';
import { buildAuth } from './auth';
import { createCsrf, csrfRoutes } from './csrf';
import { notFound, readJson, send } from './http';
import type { AppOptions } from './options';
import { apiKeyRoutes } from './routes/api-keys';
import { deviceCodeRoutes } from './routes/device-code';
import { emailChangeRoutes } from './routes/email-change';
import { invitationRoutes } from './routes/invitations';
import { oauthRoutes } from './routes/oauth';
import { orgRoutes } from './routes/orgs';
import { passwordResetRoutes } from './routes/password-reset';
import { signInRoutes } from './routes/sign-in';
import { signUpRoutes } from './routes/sign-up';
import { twoFactorRoutes } from './routes/two-factor';
import { verifyEmailRoutes } from './routes/verify-email';
import type { App, RequestContext, Route } from './types';

export type { AppOptions, ProviderCredentials } from './options';

export function createApp(options: AppOptions) {
  if (options.secret === options.csrfSecret)
    throw new Error('Use separate secrets for auth and CSRF');

  const { auth, users, members, oauthFlows } = buildAuth(options);

  // The "Going to production" items the code can see: this app's proxy
  // count and its CSRF origin and secret beside the auth's own settings.
  productionCheckOnBoot(auth, options.productionCheck, {
    trustedHops: options.trustedHops ?? 0,
    csrf: { allowedOrigins: [options.origin], secrets: [options.csrfSecret] },
    logger: auth.context.logger,
  });

  const csrf = createCsrf(options);
  const app: App = { options, auth, users, members, oauthFlows, csrf };

  const routes: Route[] = [
    ...csrfRoutes(app),
    ...signUpRoutes(app),
    ...signInRoutes(app),
    ...verifyEmailRoutes(app),
    ...passwordResetRoutes(app),
    ...twoFactorRoutes(app),
    ...oauthRoutes(app),
    ...apiKeyRoutes(app),
    ...deviceCodeRoutes(app),
    ...orgRoutes(app),
    ...invitationRoutes(app),
    ...emailChangeRoutes(app),
  ];

  function find(method: string, path: string): { route: Route; match: string[] } | null {
    for (const route of routes) {
      if (route.method !== method) continue;

      const match =
        typeof route.path === 'string'
          ? route.path === path
            ? [path]
            : null
          : route.path.exec(path);

      if (match) return { route, match };
    }

    return null;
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
          trustedHops: options.trustedHops ?? 0,
        }) ?? 'unknown',
      userAgent: req.headers['user-agent'] ?? '',
      ...(req.headers.origin ? { origin: req.headers.origin } : {}),
    };

    const sessionToken = cookies.get(auth.cookieName) ?? null;

    const validated = sessionToken
      ? await auth.validateRequest({ token: sessionToken, meta })
      : null;

    const incoming: Omit<RequestContext, 'body'> = {
      req,
      res,
      url,
      method,
      cookies,
      sessionToken,
      session: validated?.ok ? validated.value : null,
      meta,
    };

    const hit = find(method, url.pathname);

    // CSRF, for every unsafe method, a route that does not exist included.
    // Only a route that reads no cookie (the two device-code CLI routes) opts out.
    if (
      method !== 'GET' &&
      method !== 'HEAD' &&
      hit?.route.csrf !== false &&
      !csrf.allows(incoming)
    )
      return send(res, 403, { error: { code: 'forbidden' } });

    if (!hit) return notFound(res);

    // The body is read only for a request that passed the CSRF check.
    const rc: RequestContext = {
      ...incoming,
      body: method === 'POST' ? await readJson(req) : {},
    };

    return hit.route.handler(rc, hit.match);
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
